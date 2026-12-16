#!/usr/bin/env python3
# Copyright 2026 "Google LLC"
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Build the unified Cluster Toolkit Reports Dashboard HTML.

Combines four live/historical views into a single self-contained interactive
HTML report (`reports_dashboard.html`) using only the Python 3 standard library:
  1. Overview — cross-report KPIs and quick launch cards.
  2. External PRs (5+ Days Old) — multi-day snapshot history, full paginated
     live CI check runs, inline Daily Chat Alert, direct Excel workbook export,
     and a 5-tab Deep PR Inspector with Overview, CI checks, commits, changed
     files, nested inline code-review comments, and conversation comments.
  3. Code Scanning — full historical CodeQL alert reconstruction (open, fixed,
     and dismissed timestamps) for any calendar report date.
  4. Security Vulnerabilities — dependency-graph SBOM scanned against OSV.dev
     with deduplicated CVE/GHSA/GO advisories and repo security advisories.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import gemini_auto_verify  # noqa: E402
import stale_pr_collector as collector  # noqa: E402

DEFAULT_REPO = "GoogleCloudPlatform/cluster-toolkit"
DEFAULT_TZ = "Asia/Kolkata"
MIN_PR_AGE_DAYS = 0
STALE_PR_MIN_DAYS = 14
MAX_PR_AGE_DAYS = 100
TEMPLATE_PATH = SCRIPT_DIR / "reports_dashboard_template.html"
PLACEHOLDER = "__REPORTS_DATA_JSON__"

DEFAULT_REQUIRED_CHECKS: dict[str, list[str]] = {
    "develop": [
        "cla/google",
        "multi-approvers / multi-approvers",
        "PR-validation (hpc-toolkit-dev)",
        "pre-commit",
        "pre-commit-highest-dependencies",
        "PR-Go-1-26-build-test (hpc-toolkit-dev)",
    ],
    "main": [
        "cla/google",
        "multi-approvers / multi-approvers",
        "PR-validation (hpc-toolkit-dev)",
        "pre-commit",
        "pre-commit-highest-dependencies",
        "PR-Go-1-26-build-test (hpc-toolkit-dev)",
        "pr-label-validation",
    ],
}


def fmt_std_ts(now_local: dt.datetime) -> str:
    """Format a datetime into standardized YYYY-MM-DD HH:MM UTC+HH:MM format."""
    off = now_local.strftime("%z")
    tz_lbl = f"UTC{off[:3]}:{off[3:]}" if len(off) == 5 else (now_local.tzname() or "UTC")
    return f"{now_local.strftime('%Y-%m-%d %H:%M')} {tz_lbl}"


def sanitize_snapshots(snapshots: list[dict]) -> list[dict]:
    """Normalize legacy labels, enforce 0-100d PR window, and tag New (<14d) vs Stale (14-100d)."""
    cleaned = copy.deepcopy(snapshots)
    for sn in cleaned:
        if "Manual Report" in (sn.get("source") or ""):
            sn["source"] = "Team Baseline Report"
        if isinstance(sn.get("rows"), list):
            kept: list[dict] = []
            for r in sn["rows"]:
                days_open = r.get("days_open")
                if days_open is not None:
                    age = int(days_open or 0)
                    if age < MIN_PR_AGE_DAYS or age > MAX_PR_AGE_DAYS:
                        continue
                    r["pr_bucket"] = (
                        "New PR" if age < STALE_PR_MIN_DAYS else "Stale PR"
                    )
                else:
                    r.setdefault("pr_bucket", "Stale PR")
                kept.append(r)
            sn["rows"] = kept
    return cleaned


TOKEN_FILE = Path.home() / ".config" / "stale-pr-report" / "github_token"


def load_gh_token() -> str:
    """Resolve a GitHub token from env, token file, or non-interactive git credentials."""
    for env_key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            return val
    if TOKEN_FILE.exists():
        try:
            tok = TOKEN_FILE.read_text(encoding="utf-8").strip()
            if tok:
                return tok
        except OSError:
            pass
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "credential", "fill"],
            input="protocol=https\nhost=github.com\n\n",
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=5,
        )
        for line in proc.stdout.splitlines():
            if line.startswith("password="):
                return line.split("=", 1)[1].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def http_json_paginated(
    url: str, headers: dict[str, str], max_pages: int = 10
) -> list[dict]:
    """Fetch paginated GitHub REST list endpoints following Link: rel='next'."""
    out: list[dict] = []
    next_url: str | None = url
    pages = 0
    while next_url and pages < max_pages:
        pages += 1
        req = urllib.request.Request(next_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=30) as resp:
            batch = json.loads(resp.read().decode("utf-8"))
            if isinstance(batch, list):
                out.extend(batch)
            link = resp.headers.get("Link") or ""
            next_url = None
            for part in link.split(","):
                if 'rel="next"' in part:
                    next_url = part.split(";")[0].strip().strip("<>")
                    break
    return out


def _norm_pkg_name(ecosystem: str, name: str) -> str:
    """Normalize package names (PEP 503 for PyPI/pip, exact lowercase otherwise)."""
    cleaned = (name or "").strip().lower()
    if (ecosystem or "").strip().lower() in {"pypi", "pip"}:
        return re.sub(r"[-_.]+", "-", cleaned)
    return cleaned


def verify_ghsa_for_package(
    ghsa_adv: dict | None, ecosystem: str, pkg_name: str
) -> tuple[bool, str | None, str | None]:
    """Verify a GitHub Security Advisory matches an SBOM package like Dependabot.

    Rejects withdrawn or unreviewed advisories and Go/ecosystem subpackage
    mismatches (e.g., `pkg/zstd` vs root module `pkg`), and returns GitHub's
    authoritative severity and patched version string when matched.
    """
    if not isinstance(ghsa_adv, dict) or not ghsa_adv:
        return True, None, None
    if ghsa_adv.get("withdrawn_at"):
        return False, None, None
    adv_type = (ghsa_adv.get("type") or "").strip().lower()
    if adv_type and adv_type != "reviewed":
        return False, None, None

    target_norm = _norm_pkg_name(ecosystem, pkg_name)
    vulns = ghsa_adv.get("vulnerabilities") or []
    matched_fixes: list[str] = []
    gh_pkgs: list[str] = []
    for item in vulns:
        pkg = item.get("package") or {}
        p_norm = _norm_pkg_name(pkg.get("ecosystem") or "", pkg.get("name") or "")
        if p_norm:
            gh_pkgs.append(p_norm)
            if p_norm == target_norm:
                fpv = (item.get("first_patched_version") or "").strip()
                if fpv and fpv not in matched_fixes:
                    matched_fixes.append(fpv)
    if gh_pkgs and target_norm not in gh_pkgs:
        return False, None, None

    sev_raw = (ghsa_adv.get("severity") or "").strip().lower()
    sev_map = {
        "critical": "Critical",
        "high": "High",
        "moderate": "Medium",
        "medium": "Medium",
        "low": "Low",
    }
    gh_sev = sev_map.get(sev_raw)
    gh_fix = ", ".join(matched_fixes) if matched_fixes else None
    return True, gh_sev, gh_fix


def fetch_dependabot_alerts(
    repo: str, gh_headers: dict[str, str]
) -> tuple[list[dict], list[dict]] | None:
    """Tier 1: Fetch authoritative Dependabot alerts directly from GitHub API.

    Returns (open_rows, all_rows) when authorized (requires `security_events`
    classic scope, fine-grained `Dependabot alerts: Read`, or GitHub Actions
    `security-events: read`), or None if HTTP 403/404.
    """
    eco_map = {
        "pip": "PyPI",
        "pypi": "PyPI",
        "go": "Go",
        "golang": "Go",
        "npm": "npm",
        "actions": "GitHub Actions",
        "githubactions": "GitHub Actions",
    }
    sev_ord = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

    try:
        raw_open = http_json_paginated(
            f"https://api.github.com/repos/{repo}/dependabot/alerts?state=open&per_page=100",
            gh_headers,
        )
    except Exception:  # pylint: disable=broad-except
        return None

    raw_closed: list[dict] = []
    for st_name in ("fixed", "dismissed", "auto_dismissed"):
        try:
            raw_closed.extend(
                http_json_paginated(
                    f"https://api.github.com/repos/{repo}/dependabot/alerts?state={st_name}&per_page=100",
                    gh_headers,
                    max_pages=4,
                )
            )
        except Exception:  # pylint: disable=broad-except
            pass

    def to_row(alert: dict) -> dict:
        dep = alert.get("dependency") or {}
        pkg = dep.get("package") or {}
        adv = alert.get("security_advisory") or {}
        vuln = alert.get("security_vulnerability") or {}
        raw_sev = (vuln.get("severity") or adv.get("severity") or "medium").lower()
        sev = "Medium" if raw_sev == "moderate" else raw_sev.title()
        if sev not in sev_ord:
            sev = "Medium"
        cve = adv.get("cve_id") or ""
        ghsa = adv.get("ghsa_id") or ""
        canonical = cve or ghsa or f"Dependabot-#{alert.get('number')}"
        aliases = sorted({x for x in (cve, ghsa) if x})
        eco_raw = (pkg.get("ecosystem") or "").lower()
        fixed = (vuln.get("first_patched_version") or {}).get("identifier") or "Check advisory"
        created_iso = (alert.get("created_at") or "")[:10]
        closed_iso = (alert.get("fixed_at") or alert.get("dismissed_at") or "")[:10]
        return {
            "id": canonical,
            "dependabot_number": alert.get("number"),
            "primary_osv_id": ghsa or canonical,
            "cve": cve,
            "ghsa": ghsa,
            "aliases": aliases,
            "ecosystem": eco_map.get(eco_raw, pkg.get("ecosystem") or "Other"),
            "package": pkg.get("name") or "",
            "manifest_path": dep.get("manifest_path") or "",
            "relationship": (dep.get("relationship") or "").title(),
            "installed_version": vuln.get("vulnerable_version_range") or "vulnerable",
            "fixed_version": fixed,
            "severity": sev,
            "cvss": (adv.get("cvss") or {}).get("score"),
            "summary": (adv.get("summary") or f"Vulnerability {canonical}").strip(),
            "details": (adv.get("description") or "").strip()[:500],
            "published_on": (adv.get("published_at") or created_iso)[:10],
            "created_iso": created_iso,
            "closed_iso": closed_iso,
            "state": (alert.get("state") or "open").lower(),
            "url": alert.get("html_url")
            or (f"https://github.com/advisories/{ghsa}" if ghsa else ""),
            "source": "GitHub Dependabot API",
        }

    open_rows = sorted(
        [to_row(a) for a in raw_open],
        key=lambda x: (
            sev_ord.get(x["severity"], 9),
            x["ecosystem"],
            x["package"],
            -(x.get("dependabot_number") or 0),
        ),
    )
    all_rows = sorted(
        open_rows + [to_row(a) for a in raw_closed],
        key=lambda x: (
            x["state"] != "open",
            sev_ord.get(x["severity"], 9),
            -(x.get("dependabot_number") or 0),
        ),
    )
    return open_rows, all_rows


def http_json(url: str, headers: dict[str, str], body: dict | None = None):
    """Perform a read-only GET or JSON POST request and decode the JSON body."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method="POST" if body is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def is_bot(user_obj: dict | None) -> bool:
    """Return True if a GitHub user object represents a bot account."""
    if not user_obj:
        return True
    login = (user_obj.get("login") or "").lower()
    utype = (user_obj.get("type") or "").lower()
    return utype == "bot" or login.endswith("[bot]") or "gemini-code-assist" in login


def is_gemini(user_obj: dict | None) -> bool:
    """Return True if a GitHub user object is Gemini Code Assist."""
    return bool(user_obj and "gemini-code-assist" in (user_obj.get("login") or "").lower())


def clean_text(body: str, max_len: int = 600, strip_checklist: bool = False) -> str:
    """Strip HTML comments and excess blank lines and bound length cleanly."""
    if not body:
        return ""
    text = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    if strip_checklist:
        text = re.split(r"(?i)#+\s*submission checklist", text)[0]
    out_lines: list[str] = []
    blank = False
    for ln in text.splitlines():
        if not ln.strip():
            if not blank and out_lines:
                out_lines.append("")
            blank = True
        else:
            out_lines.append(ln.strip())
            blank = False
    collapsed = "\n".join(out_lines).strip()
    if len(collapsed) > max_len:
        return collapsed[: max_len - 1].rstrip() + "…"
    return collapsed


def parse_cvss_score(vuln: dict) -> tuple[str, float | None]:
    """Normalize OSV severity strings and optional numeric CVSS scores."""
    db_spec = vuln.get("database_specific") or {}
    sev_str = (db_spec.get("severity") or "").upper()
    if sev_str == "MODERATE":
        sev_str = "MEDIUM"
    score: float | None = None
    for item in vuln.get("severity") or []:
        try:
            score = float(str(item.get("score") or ""))
        except ValueError:
            pass
    if not sev_str and score is not None:
        if score >= 9.0:
            sev_str = "CRITICAL"
        elif score >= 7.0:
            sev_str = "HIGH"
        elif score >= 4.0:
            sev_str = "MEDIUM"
        else:
            sev_str = "LOW"
    if sev_str not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        sev_str = "MEDIUM"
    return sev_str.title(), score


def extract_fixed_version(vuln: dict, pkg_name: str) -> str:
    """Extract up to three fixed package versions from OSV affected ranges."""
    fixed: list[str] = []
    for aff in vuln.get("affected") or []:
        pname = ((aff.get("package") or {}).get("name") or "").lower()
        if pname and pkg_name.lower() not in pname and pname not in pkg_name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed") and ev["fixed"] not in fixed:
                    fixed.append(ev["fixed"])
    return ", ".join(fixed[:3]) if fixed else "Check advisory"


def fetch_security_snapshot(
    repo: str,
    gh_headers: dict[str, str],
    tz: ZoneInfo,
    cached_security: dict | None = None,
) -> dict:
    """Fetch Code Scanning history, repo advisories, and SBOM/OSV CVEs."""
    now_local = dt.datetime.now(tz)
    now_date = now_local.date()

    cs_fallback: dict | None = None
    cs_live_ok = True
    # Only the default branch (main) is read from GitHub. GitHub stopped scanning
    # develop, so its alerts there are stale; develop comes from the dashboard's
    # own CodeQL scan instead (see codeql_develop_scan.py).
    try:
        cs_main = http_json(
            f"https://api.github.com/repos/{repo}/code-scanning/alerts?state=open&ref=refs/heads/main&per_page=100",
            gh_headers,
        )
        cs_fixed = http_json(
            f"https://api.github.com/repos/{repo}/code-scanning/alerts?state=fixed&per_page=100",
            gh_headers,
        )
        cs_dismissed = http_json(
            f"https://api.github.com/repos/{repo}/code-scanning/alerts?state=dismissed&per_page=100",
            gh_headers,
        )
        analyses = http_json(
            f"https://api.github.com/repos/{repo}/code-scanning/analyses?per_page=10",
            gh_headers,
        )
    except Exception as exc:  # pylint: disable=broad-except
        print(
            f"[warn] Code Scanning API unavailable ({exc}); keeping cached CodeQL alerts.",
            file=sys.stderr,
        )
        cs_live_ok = False
        cs_main, cs_fixed, cs_dismissed, analyses = [], [], [], []
        if cached_security and cached_security.get("code_scanning"):
            cs_fallback = cached_security["code_scanning"]

    main_nums = {a["number"] for a in cs_main}
    by_num: dict[int, dict] = {}
    for bucket in (cs_fixed, cs_dismissed, cs_main):
        for alert in bucket:
            by_num[alert["number"]] = alert

    sev_map = {
        "critical": "Critical",
        "high": "High",
        "error": "High",
        "medium": "Medium",
        "warning": "Medium",
        "low": "Low",
        "note": "Low",
    }

    def parse_iso(raw: str | None) -> tuple[str, str]:
        if not raw:
            return "", ""
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(tz)
        iso = parsed.strftime("%Y-%m-%d")
        return iso, iso

    all_cs: list[dict] = []
    for num in sorted(by_num.keys(), reverse=True):
        alert = by_num[num]
        rule = alert.get("rule") or {}
        tool = alert.get("tool") or {}
        inst = alert.get("most_recent_instance") or {}
        loc = inst.get("location") or {}
        raw_sev = (
            rule.get("security_severity_level") or rule.get("severity") or "medium"
        ).lower()
        c_iso, c_disp = parse_iso(alert.get("created_at"))
        f_iso, f_disp = parse_iso(alert.get("fixed_at"))
        d_iso, d_disp = parse_iso(alert.get("dismissed_at"))
        closed_iso = f_iso or d_iso or ""
        days_open = 0
        if c_iso:
            end_d = dt.date.fromisoformat(closed_iso) if closed_iso else now_date
            days_open = max(0, (end_d - dt.date.fromisoformat(c_iso)).days)
        path = loc.get("path") or ""
        sl, el = loc.get("start_line"), loc.get("end_line")
        line_str = f"L{sl}-{el}" if (sl and el and el != sl) else (f"L{sl}" if sl else "")
        if path.startswith("community/front-end/ofe"):
            area = "OFE Web UI"
        elif path.startswith("tools/"):
            area = "Tools / Tests"
        elif path.startswith("modules/"):
            area = "Modules"
        elif path.startswith(("pkg/", "cmd/")):
            area = "Core CLI"
        else:
            area = path.split("/")[0] if "/" in path else "Repo"
        branches = ["main"] if num in main_nums else []
        if not branches:
            branches = [(inst.get("ref") or "").replace("refs/heads/", "") or "main"]
        all_cs.append(
            {
                "number": num,
                "alert_id": f"#{num}",
                "url": alert.get("html_url") or "",
                "severity": sev_map.get(raw_sev, "Medium"),
                "tool": tool.get("name") or "CodeQL",
                "rule_id": rule.get("id") or "",
                "rule_name": rule.get("description") or rule.get("name") or "",
                "rule_help": (rule.get("full_description") or "").strip(),
                "cwes": [
                    t.replace("external/cwe/cwe-", "CWE-")
                    for t in (rule.get("tags") or [])
                    if t.startswith("external/cwe/cwe-")
                ],
                "file": path,
                "line": line_str,
                "area": area,
                "branches": ", ".join(branches),
                "message": (
                    (inst.get("message") or {}).get("text")
                    or rule.get("description")
                    or ""
                ).strip(),
                "created_iso": c_iso,
                "created_on": c_disp,
                "closed_iso": closed_iso,
                "closed_on": f_disp or d_disp or "",
                "dismissed_reason": alert.get("dismissed_reason") or "",
                "days_open": days_open,
                "state": (alert.get("state") or "open").lower(),
            }
        )
    open_cs = [r for r in all_cs if r["state"] == "open"]

    advisories_raw = http_json(
        f"https://api.github.com/repos/{repo}/security-advisories?per_page=100",
        gh_headers,
    )
    repo_advisories = []
    for adv in advisories_raw:
        sev = (adv.get("severity") or "medium").title()
        repo_advisories.append(
            {
                "id": adv.get("cve_id") or adv.get("ghsa_id") or "Advisory",
                "ghsa_id": adv.get("ghsa_id") or "",
                "cve_id": adv.get("cve_id") or "",
                "severity": "Medium" if sev == "Moderate" else sev,
                "state": adv.get("state") or "published",
                "summary": adv.get("summary") or "",
                "url": adv.get("html_url") or "",
                "published_on": (adv.get("published_at") or adv.get("created_at") or "")[:10],
            }
        )

    sbom = http_json(
        f"https://api.github.com/repos/{repo}/dependency-graph/sbom",
        gh_headers,
    ).get("sbom", {})
    eco_map = {
        "golang": "Go",
        "pypi": "PyPI",
        "githubactions": "GitHub Actions",
        "npm": "npm",
    }
    # Preserve per-manifest SPDXID entries so multi-manifest alerts match GitHub Dependabot 1-to-1.
    pkg_entries: list[dict] = []
    unique_purls_set: set[str] = set()
    for pkg in sbom.get("packages") or []:
        ver = pkg.get("versionInfo")
        if not ver:
            continue
        for ref in pkg.get("externalRefs") or []:
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator") or ""
                if purl.startswith("pkg:"):
                    unique_purls_set.add(purl)
                    eco_raw = purl.split(":")[1].split("/")[0]
                    pkg_entries.append(
                        {
                            "spdx_id": pkg.get("SPDXID") or purl,
                            "purl": purl,
                            "name": pkg.get("name") or "",
                            "version": ver,
                            "ecosystem": eco_map.get(eco_raw, eco_raw),
                        }
                    )
                break

    sev_ord = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    vuln_all_rows: list[dict] = []
    vuln_source = "GitHub Dependabot API"

    dep_result = fetch_dependabot_alerts(repo, gh_headers)
    if dep_result is not None:
        vuln_rows, vuln_all_rows = dep_result
    else:
        vuln_source = "GitHub SBOM + GHSA Advisory DB"
        osv_headers = {"Content-Type": "application/json", "User-Agent": "ctk-sec/1.0"}
        unique_purls = sorted(unique_purls_set)
        purl_to_vids: dict[str, list[str]] = {}
        unique_vids: set[str] = set()
        for i in range(0, len(unique_purls), 200):
            chunk = unique_purls[i : i + 200]
            res = http_json(
                "https://api.osv.dev/v1/querybatch",
                osv_headers,
                body={"queries": [{"package": {"purl": u}} for u in chunk]},
            )
            for purl, item in zip(chunk, res.get("results") or []):
                vids = [vuln["id"] for vuln in (item.get("vulns") or [])]
                if vids:
                    purl_to_vids[purl] = vids
                    unique_vids.update(vids)

        vuln_details: dict[str, dict] = {}

        def fetch_osv(vid: str) -> tuple[str, dict | None]:
            try:
                url = f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vid)}"
                return vid, http_json(url, {"User-Agent": "ctk-sec/1.0"})
            except Exception:  # pylint: disable=broad-except
                return vid, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            for vid, det in pool.map(fetch_osv, sorted(unique_vids)):
                if det:
                    vuln_details[vid] = det

        # Fetch official GitHub Global Advisory records for every candidate GHSA-* so
        # package scope (e.g. Go subpackages), withdrawn status, and severity match GitHub 1-to-1.
        candidate_ghsas: set[str] = set()
        for det in vuln_details.values():
            for alias in [det.get("id") or ""] + list(det.get("aliases") or []):
                if str(alias).startswith("GHSA-"):
                    candidate_ghsas.add(str(alias))

        ghsa_records: dict[str, dict] = {}

        def fetch_ghsa(ghsa_id: str) -> tuple[str, dict | None]:
            try:
                url = f"https://api.github.com/advisories/{urllib.parse.quote(ghsa_id)}"
                return ghsa_id, http_json(url, gh_headers)
            except Exception:  # pylint: disable=broad-except
                return ghsa_id, None

        if candidate_ghsas:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                for ghsa_id, adv in pool.map(fetch_ghsa, sorted(candidate_ghsas)):
                    if isinstance(adv, dict):
                        ghsa_records[ghsa_id] = adv

        # Match GitHub Dependabot: require a reviewed GitHub Advisory (GHSA-*) whose
        # exact package matches the SBOM entry, and deduplicate per (GHSA, SPDXID).
        dedup_map: dict[tuple[str, str], dict] = {}
        sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
        for entry in pkg_entries:
            for vid in purl_to_vids.get(entry["purl"], []):
                det = vuln_details.get(vid) or {}
                if det.get("withdrawn"):
                    continue
                aliases = [vid] + list(det.get("aliases") or [])
                ghsas = sorted({a for a in aliases if a.startswith("GHSA-")})
                if not ghsas:
                    continue
                ghsa_id = ghsas[0]
                ghsa_adv = ghsa_records.get(ghsa_id)
                ok_pkg, gh_sev, gh_fix = verify_ghsa_for_package(
                    ghsa_adv, entry["ecosystem"], entry["name"]
                )
                if not ok_pkg:
                    continue
                cves = sorted({a for a in aliases if a.startswith("CVE-")})
                if ghsa_adv and ghsa_adv.get("cve_id") and ghsa_adv["cve_id"] not in cves:
                    cves.insert(0, ghsa_adv["cve_id"])
                canonical = cves[0] if cves else ghsa_id
                key = (ghsa_id, entry["spdx_id"])
                osv_sev, score = parse_cvss_score(det)
                sev = gh_sev or osv_sev
                fixed_ver = gh_fix or extract_fixed_version(det, entry["name"])
                summary = (
                    ((ghsa_adv or {}).get("summary") or "").strip()
                    or (det.get("summary") or "").strip()
                )
                if not summary:
                    lines = (det.get("details") or "").strip().splitlines()
                    summary = (
                        lines[0][:160]
                        if lines
                        else f"Vulnerability {canonical} in {entry['name']}"
                    )
                adv_url = f"https://github.com/advisories/{ghsa_id}"

                existing = dedup_map.get(key)
                if not existing:
                    dedup_map[key] = {
                        "id": canonical,
                        "primary_osv_id": vid,
                        "cve": cves[0] if cves else "",
                        "ghsa": ghsa_id,
                        "aliases": sorted(set(aliases)),
                        "ecosystem": entry["ecosystem"],
                        "package": entry["name"],
                        "installed_version": entry["version"],
                        "fixed_version": fixed_ver,
                        "severity": sev,
                        "cvss": score,
                        "summary": summary,
                        "details": (det.get("details") or "").strip()[:500],
                        "published_on": (
                            ((ghsa_adv or {}).get("published_at") or "")
                            or (det.get("published") or "")
                        )[:10],
                        "url": adv_url,
                        "source": vuln_source,
                    }
                else:
                    existing["aliases"] = sorted(set(existing["aliases"] + aliases))
                    if gh_sev:
                        existing["severity"] = gh_sev
                    elif sev_rank.get(sev, 0) > sev_rank.get(existing["severity"], 0):
                        existing["severity"] = sev
                    if existing["fixed_version"] == "Check advisory" and fixed_ver != "Check advisory":
                        existing["fixed_version"] = fixed_ver
                    if not existing["cve"] and cves:
                        existing["cve"] = cves[0]
                        existing["id"] = cves[0]

        vuln_rows = sorted(
            dedup_map.values(),
            key=lambda x: (
                sev_ord.get(x["severity"], 9),
                x["ecosystem"],
                x["package"],
                x["id"],
            ),
        )

    latest_at = analyses[0].get("created_at", "") if analyses else ""
    cs_section = cs_fallback or {
        "open_count": len(open_cs),
        "main_open_count": len(cs_main),
        "dismissed_count": sum(1 for r in all_cs if r["state"] == "dismissed"),
        "fixed_count": sum(1 for r in all_cs if r["state"] == "fixed"),
        "latest_analysis_at": (
            latest_at[:16].replace("T", " ") + " UTC" if latest_at else ""
        ),
        # Only a successful live read counts as fresh; an empty fallback must not
        # look newer than real data another publisher fetched earlier.
        "fetched_at": (
            dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            if cs_live_ok
            else ""
        ),
        "source": "GitHub Code Scanning API (CodeQL)",
        "alerts": open_cs,
        "all_alerts": all_cs,
    }
    return {
        "repo": repo,
        "generated_at": fmt_std_ts(now_local),
        "generated_date": now_local.strftime("%Y-%m-%d"),
        "code_scanning": cs_section,
        "vulnerabilities": {
            "open_count": len(vuln_rows),
            "sbom_packages_scanned": len(unique_purls_set),
            "source": vuln_source,
            "repo_advisories": repo_advisories,
            "alerts": vuln_rows,
            "all_alerts": vuln_all_rows,
        },
    }


def _fmt_check_duration(started_at: str | None, completed_at: str | None) -> str:
    """Format elapsed duration between ISO-8601 check timestamps (e.g. '7m 5s')."""
    if not started_at or not completed_at:
        return ""
    try:
        s_dt = dt.datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        e_dt = dt.datetime.fromisoformat(completed_at.replace("Z", "+00:00"))
        secs = int((e_dt - s_dt).total_seconds())
        if secs < 0:
            return ""
        if secs < 60:
            return f"{secs}s"
        mins, rem = divmod(secs, 60)
        if mins < 60:
            return f"{mins}m {rem}s" if rem else f"{mins}m"
        hrs, mrem = divmod(mins, 60)
        return f"{hrs}h {mrem}m"
    except ValueError:
        return ""


def _fmt_check_description(
    bucket: str, status: str, conclusion: str, duration: str, output: dict | None
) -> str:
    """Build a GitHub PR Checks-style description string (e.g. 'Failed in 7m 5s')."""
    out = output or {}
    title = (out.get("title") or "").strip()
    summary = (out.get("summary") or "").strip()
    note = ""
    if title and title.lower() not in {"summary", "check run", "build"}:
        note = title
    elif summary and "<div" not in summary.lower() and "<table" not in summary.lower():
        first_line = summary.splitlines()[0].strip()
        if first_line and not first_line.startswith(("See http", "http")):
            note = first_line[:110]

    dur_tail = f" in {duration}" if duration else ""
    if bucket == "failed":
        verb = (conclusion or "failed").replace("_", " ").capitalize()
        base = f"{verb}{dur_tail}" if verb.lower() != "failure" else f"Failed{dur_tail}"
        return f"{base} — {note}" if note else base
    if bucket == "passed":
        base = f"Successful{dur_tail}"
        return f"{note} ({duration})" if (note and duration) else (note or base)
    if bucket == "pending":
        if status == "queued":
            return note or "Queued — Waiting for runner or /gcbrun approval"
        if status == "in_progress":
            return note or "In progress…"
        return note or "Pending — Waiting for status to be reported"
    lbl = (conclusion or "neutral").replace("_", " ").capitalize()
    return f"{lbl} — {note}" if note else f"{lbl}{dur_tail}"


def fetch_all_pr_checks(
    repo: str, head_sha: str, gh_headers: dict[str, str]
) -> dict:
    """Fetch ALL paginated live CI check runs and commit statuses in GitHub PR Checks format."""
    checks: dict = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "pending": 0,
        "neutral": 0,
        "failed_names": [],
        "runs": [],
    }
    if not head_sha:
        return checks

    latest_runs: dict[tuple[str, str], dict] = {}
    page = 1
    fetched = 0
    while page <= 10:
        try:
            cr = http_json(
                f"https://api.github.com/repos/{repo}/commits/{head_sha}/check-runs"
                f"?per_page=100&page={page}",
                gh_headers,
            )
        except Exception:  # pylint: disable=broad-except
            break
        batch = cr.get("check_runs") or []
        total_count = int(cr.get("total_count") or 0)
        fetched += len(batch)
        for run in batch:
            name = (run.get("name") or "Check").strip()
            app_name = ((run.get("app") or {}).get("name") or "Checks").strip()
            key = (app_name.lower(), name.lower())
            prev = latest_runs.get(key)
            if prev is None or int(run.get("id") or 0) >= int(prev.get("id") or 0):
                latest_runs[key] = run
        if len(batch) < 100 or (total_count and fetched >= total_count):
            break
        page += 1

    seen_names: set[str] = set()
    for run in latest_runs.values():
        name = (run.get("name") or "Check").strip()
        seen_names.add(name.lower())
        app_name = ((run.get("app") or {}).get("name") or "Checks").strip()
        st_s = (run.get("status") or "").lower()
        conc = (run.get("conclusion") or "").lower()
        if st_s != "completed":
            bkt = "pending"
        elif conc == "success":
            bkt = "passed"
        elif conc in {"failure", "timed_out", "action_required", "startup_failure"}:
            bkt = "failed"
        else:
            bkt = "neutral"
        checks[bkt] += 1
        if bkt == "failed":
            checks["failed_names"].append(name)
        duration = _fmt_check_duration(run.get("started_at"), run.get("completed_at"))
        desc = _fmt_check_description(bkt, st_s, conc, duration, run.get("output"))
        checks["runs"].append(
            {
                "name": name,
                "app": app_name,
                "bucket": bkt,
                "status": st_s or "completed",
                "conclusion": conc or st_s or "pending",
                "duration": duration,
                "description": desc,
                "completed_at": (
                    run.get("completed_at") or run.get("started_at") or ""
                )[:10],
                "url": run.get("html_url") or run.get("details_url") or "",
                "details_url": run.get("details_url") or run.get("html_url") or "",
            }
        )

    try:
        st_res = http_json(
            f"https://api.github.com/repos/{repo}/commits/{head_sha}/status?per_page=100",
            gh_headers,
        )
        for st_item in st_res.get("statuses") or []:
            ctx = (st_item.get("context") or "Status").strip()
            if ctx.lower() in seen_names:
                continue
            seen_names.add(ctx.lower())
            s_state = (st_item.get("state") or "").lower()
            if s_state == "success":
                bkt = "passed"
            elif s_state in {"failure", "error"}:
                bkt = "failed"
            elif s_state == "pending":
                bkt = "pending"
            else:
                bkt = "neutral"
            checks[bkt] += 1
            if bkt == "failed":
                checks["failed_names"].append(ctx)
            st_desc = (st_item.get("description") or "").strip() or s_state.capitalize()
            checks["runs"].append(
                {
                    "name": ctx,
                    "app": "Commit Status",
                    "bucket": bkt,
                    "status": "completed" if bkt != "pending" else "in_progress",
                    "conclusion": s_state or "pending",
                    "duration": "",
                    "description": st_desc,
                    "completed_at": (
                        st_item.get("updated_at") or st_item.get("created_at") or ""
                    )[:10],
                    "url": st_item.get("target_url") or "",
                    "details_url": st_item.get("target_url") or "",
                }
            )
    except Exception:  # pylint: disable=broad-except
        pass

    b_ord = {"failed": 0, "pending": 1, "neutral": 2, "passed": 3}
    checks["runs"].sort(key=lambda x: (b_ord.get(x["bucket"], 9), x["name"].lower()))
    checks["failed_names"].sort()
    checks["total"] = len(checks["runs"])
    return checks


def fetch_required_checks_map(
    repo: str,
    branches: set[str],
    gh_headers: dict[str, str],
    cached: dict[str, list[str]] | None = None,
) -> dict[str, list[str]]:
    """Fetch required status check contexts per target branch from GitHub Rulesets."""
    result: dict[str, list[str]] = {
        k: list(v) for k, v in (cached or DEFAULT_REQUIRED_CHECKS).items()
    }
    target_branches = {b.strip() for b in branches if b and b.strip()} | {
        "develop",
        "main",
    }
    for branch in sorted(target_branches):
        encoded = urllib.parse.quote(branch, safe="")
        try:
            rules = http_json(
                f"https://api.github.com/repos/{repo}/rules/branches/{encoded}",
                gh_headers,
            )
        except Exception:  # pylint: disable=broad-except
            continue
        if not isinstance(rules, list):
            continue
        ctxs: list[str] = []
        seen: set[str] = set()
        for rule in rules:
            if not isinstance(rule, dict) or rule.get("type") != "required_status_checks":
                continue
            params = rule.get("parameters") or {}
            for item in params.get("required_status_checks") or []:
                ctx = (item.get("context") or "").strip()
                if ctx and ctx.lower() not in seen:
                    seen.add(ctx.lower())
                    ctxs.append(ctx)
        if ctxs:
            result[branch] = ctxs
    return result


def annotate_required_checks(
    checks: dict, required_contexts: list[str] | set[str]
) -> dict:
    """Tag each check run with `required`, sort Required first, and summarize required failures."""
    req_lower = {c.strip().lower() for c in required_contexts if c and c.strip()}
    runs = checks.get("runs") or []
    req_total = 0
    req_failed = 0
    req_passed = 0
    req_pending = 0
    req_failed_names: list[str] = []
    for run in runs:
        name = (run.get("name") or "").strip()
        is_req = name.lower() in req_lower
        run["required"] = is_req
        if is_req:
            req_total += 1
            bkt = run.get("bucket")
            if bkt == "failed":
                req_failed += 1
                req_failed_names.append(name)
            elif bkt == "passed":
                req_passed += 1
            elif bkt == "pending":
                req_pending += 1
    b_ord = {"failed": 0, "pending": 1, "neutral": 2, "passed": 3}
    runs.sort(
        key=lambda x: (
            b_ord.get(x.get("bucket", ""), 9),
            0 if x.get("required") else 1,
            (x.get("name") or "").lower(),
        )
    )
    req_failed_names.sort()
    checks["required_total"] = req_total
    checks["required_failed"] = req_failed
    checks["required_passed"] = req_passed
    checks["required_pending"] = req_pending
    checks["required_failed_names"] = req_failed_names
    return checks


def fetch_newest_and_deep_prs(
    repo: str,
    latest_snap_rows: list[dict],
    gh_headers: dict[str, str],
    tz: ZoneInfo,
) -> tuple[dict, dict, dict]:
    """Fetch eligible (>= 5d) external PRs, live CI checks, comments, and Gemini verification."""
    rev_map = collector.load_reviewer_map(SCRIPT_DIR / "reviewer_map.json")
    client = collector.GitHubClient(reviewer_map=rev_map)
    now_local = dt.datetime.now(tz)

    pulls = client.list_open_pulls(repo)
    newest_rows: list[dict] = []
    for pr_item in sorted(pulls, key=lambda x: x["number"], reverse=True):
        if pr_item.get("draft") or collector.is_bot(pr_item.get("user")):
            continue
        labels = {lbl["name"].lower() for lbl in (pr_item.get("labels") or [])}
        if "external" not in labels:
            continue
        cdt = collector.parse_gh_ts(pr_item.get("created_at"))
        if not cdt:
            continue
        age_days = (now_local.date() - cdt.astimezone(tz).date()).days
        if age_days < MIN_PR_AGE_DAYS or age_days >= STALE_PR_MIN_DAYS:
            continue
        row = collector.analyze_pr(
            client, repo, pr_item, now_local, tz, allow_extra_calls=True
        )
        row["daily_change"] = "New PR"
        row["pr_bucket"] = "New PR"
        newest_rows.append(row)
    newest_rows.sort(key=lambda r: -r["number"])

    pr_nums = sorted(
        {
            r["number"]
            for r in latest_snap_rows
            if r.get("days_open") is None
            or MIN_PR_AGE_DAYS <= int(r.get("days_open") or 0) <= MAX_PR_AGE_DAYS
        }
        | {r["number"] for r in newest_rows}
    )

    def fmt_name(login: str) -> str:
        return rev_map.get((login or "").lower(), login or "")

    def fetch_one(num: int) -> tuple[str, dict, dict]:
        pr = http_json(f"https://api.github.com/repos/{repo}/pulls/{num}", gh_headers)
        head = pr.get("head") or {}
        head_sha = head.get("sha") or ""
        commits_raw = http_json(
            f"https://api.github.com/repos/{repo}/pulls/{num}/commits?per_page=100",
            gh_headers,
        )
        reviews_raw = http_json(
            f"https://api.github.com/repos/{repo}/pulls/{num}/reviews?per_page=100",
            gh_headers,
        )
        inline_raw = http_json(
            f"https://api.github.com/repos/{repo}/pulls/{num}/comments?per_page=100",
            gh_headers,
        )
        issue_raw = http_json(
            f"https://api.github.com/repos/{repo}/issues/{num}/comments?per_page=100",
            gh_headers,
        )
        files_raw = http_json_paginated(
            f"https://api.github.com/repos/{repo}/pulls/{num}/files?per_page=100",
            gh_headers,
            max_pages=3,
        )

        checks = fetch_all_pr_checks(repo, head_sha, gh_headers)

        verify_entry = gemini_auto_verify.evaluate_pr_verification(
            repo=repo,
            pr=pr,
            commits_raw=commits_raw,
            reviews_raw=reviews_raw,
            inline_raw=inline_raw,
            pr_files_raw=files_raw,
            checks=checks,
            tz=tz,
            fetch_compare_fn=lambda base_sha, tip_sha: http_json(
                f"https://api.github.com/repos/{repo}/compare/{base_sha}...{tip_sha}",
                gh_headers,
            ),
            fetch_commit_fn=lambda commit_sha: http_json(
                f"https://api.github.com/repos/{repo}/commits/{commit_sha}",
                gh_headers,
            ),
            now_local=now_local,
        )

        commits = [
            {
                "sha": (c.get("sha") or "")[:7],
                "message": ((c.get("commit") or {}).get("message") or "").splitlines()[0][:110],
                "author": fmt_name(
                    (c.get("author") or {}).get("login")
                    or ((c.get("commit") or {}).get("author") or {}).get("name")
                    or ""
                ),
                "date": (
                    (((c.get("commit") or {}).get("committer") or {}).get("date"))
                    or (((c.get("commit") or {}).get("author") or {}).get("date"))
                    or ""
                )[:10],
                "url": c.get("html_url") or "",
            }
            for c in commits_raw[-6:][::-1]
        ]

        reviews = [
            {
                "id": rv.get("id"),
                "reviewer": fmt_name((rv.get("user") or {}).get("login") or ""),
                "login": (rv.get("user") or {}).get("login") or "",
                "state": (rv.get("state") or "COMMENTED").upper(),
                "date": (rv.get("submitted_at") or "")[:10],
                "body": clean_text(rv.get("body") or "", 600),
                "url": rv.get("html_url") or "",
            }
            for rv in reviews_raw
            if not is_bot(rv.get("user"))
        ][-15:][::-1]

        review_comments: list[dict] = []
        gemini_comments: list[dict] = []
        for ic in inline_raw:
            user = ic.get("user")
            body = clean_text(ic.get("body") or "", 600)
            if not body:
                continue
            item = {
                "id": ic.get("id"),
                "review_id": ic.get("pull_request_review_id"),
                "in_reply_to_id": ic.get("in_reply_to_id"),
                "author": (
                    "Gemini Code Assist"
                    if is_gemini(user)
                    else fmt_name((user or {}).get("login") or "")
                ),
                "login": (user or {}).get("login") or "",
                "date": (ic.get("created_at") or "")[:10],
                "path": ic.get("path") or "",
                "line": ic.get("line") or ic.get("original_line") or None,
                "body": body,
                "url": ic.get("html_url") or "",
            }
            if is_gemini(user):
                gemini_comments.append(item)
            elif not is_bot(user):
                review_comments.append(item)

        comments = [
            {
                "author": fmt_name((cm.get("user") or {}).get("login") or ""),
                "login": (cm.get("user") or {}).get("login") or "",
                "date": (cm.get("created_at") or "")[:10],
                "body": clean_text(cm.get("body") or "", 600),
                "url": cm.get("html_url") or "",
            }
            for cm in issue_raw
            if not is_bot(cm.get("user")) and clean_text(cm.get("body") or "", 600)
        ][-20:][::-1]

        files = sorted(
            [
                {
                    "filename": f.get("filename") or "",
                    "status": f.get("status") or "modified",
                    "additions": f.get("additions") or 0,
                    "deletions": f.get("deletions") or 0,
                }
                for f in files_raw
            ],
            key=lambda x: -(x["additions"] + x["deletions"]),
        )[:15]

        return (
            str(num),
            {
                "head_branch": head.get("label") or head.get("ref") or "",
                "base_branch": (pr.get("base") or {}).get("ref") or "develop",
                "body_summary": clean_text(
                    pr.get("body") or "", 650, strip_checklist=True
                ),
                "assignees": [
                    fmt_name(a.get("login") or "")
                    for a in (pr.get("assignees") or [])
                    if a.get("login")
                ],
                "labels": [
                    lbl.get("name") or ""
                    for lbl in (pr.get("labels") or [])
                    if lbl.get("name")
                ],
                "total_commits": pr.get("commits") or len(commits_raw),
                "total_files": pr.get("changed_files") or len(files_raw),
                "additions": pr.get("additions") or 0,
                "deletions": pr.get("deletions") or 0,
                "review_comments_count": pr.get("review_comments") or 0,
                "issue_comments_count": pr.get("comments") or 0,
                "checks": checks,
                "commits": commits,
                "reviews": reviews,
                "review_comments": review_comments[-30:][::-1],
                "gemini_comments": gemini_comments[-10:][::-1],
                "comments": comments,
                "files": files,
            },
            verify_entry,
        )

    deep: dict[str, dict] = {}
    gemini_verify: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for pr_key, details, verify_entry in pool.map(fetch_one, pr_nums):
            deep[pr_key] = details
            gemini_verify[pr_key] = verify_entry

    newest_payload = {
        "generated_at": fmt_std_ts(now_local),
        "date": now_local.strftime("%Y-%m-%d"),
        "rows": newest_rows,
    }
    return newest_payload, deep, gemini_verify


def build_reports_dashboard(
    output_dir: Path,
    repo: str = DEFAULT_REPO,
    sheet_url: str = "",
    excel_url: str = "",
    refresh_live: bool = True,
    tz_name: str = DEFAULT_TZ,
    out_path: Path | None = None,
    github_summary_path: Path | None = None,
) -> Path:
    """Assemble and write the self-contained `reports_dashboard.html` file."""
    tz = ZoneInfo(tz_name)
    history_dir = output_dir / "history"
    cache_dir = output_dir / "reports_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    snaps = sanitize_snapshots(
        [
            json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(history_dir.glob("????-??-??.json"))
        ]
    )
    latest_rows = snaps[-1].get("rows", []) if snaps else []

    sec_cache = cache_dir / "security_snapshot.json"
    newest_cache = cache_dir / "newest_prs.json"
    deep_cache = cache_dir / "pr_deep_details.json"
    verify_cache = cache_dir / "gemini_verify.json"
    req_checks_cache = cache_dir / "required_checks.json"

    security = (
        json.loads(sec_cache.read_text(encoding="utf-8"))
        if sec_cache.exists()
        else {}
    )
    newest_prs = (
        json.loads(newest_cache.read_text(encoding="utf-8"))
        if newest_cache.exists()
        else {"rows": []}
    )
    pr_details = (
        json.loads(deep_cache.read_text(encoding="utf-8"))
        if deep_cache.exists()
        else {}
    )
    gemini_verify = (
        json.loads(verify_cache.read_text(encoding="utf-8"))
        if verify_cache.exists()
        else {}
    )
    required_checks: dict[str, list[str]] = (
        json.loads(req_checks_cache.read_text(encoding="utf-8"))
        if req_checks_cache.exists()
        else {k: list(v) for k, v in DEFAULT_REQUIRED_CHECKS.items()}
    )
    # Latest CodeQL scan of develop (written by codeql_develop_scan.py in the
    # scheduled job, or merged from the published page by shared_state.py).
    codeql_develop_cache = cache_dir / "codeql_develop.json"
    codeql_develop: dict | None = None
    if codeql_develop_cache.exists():
        try:
            codeql_develop = json.loads(codeql_develop_cache.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            codeql_develop = None

    if refresh_live:
        token = load_gh_token()
        gh_headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "ctk-reports-dashboard/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            gh_headers["Authorization"] = f"Bearer {token}"
        try:
            security = fetch_security_snapshot(
                repo, gh_headers, tz, cached_security=security
            )
            sec_cache.write_text(
                json.dumps(security, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception as exc:  # pylint: disable=broad-except
            print(
                f"[warn] Live security fetch failed, using cache: {exc}",
                file=sys.stderr,
            )
        try:
            newest_prs, fresh_details, fresh_verify = fetch_newest_and_deep_prs(
                repo, latest_rows, gh_headers, tz
            )
            pr_details = {**pr_details, **fresh_details}
            gemini_verify = {**gemini_verify, **fresh_verify}
            newest_cache.write_text(
                json.dumps(newest_prs, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            deep_cache.write_text(
                json.dumps(pr_details, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            verify_cache.write_text(
                json.dumps(gemini_verify, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception as exc:  # pylint: disable=broad-except
            print(
                f"[warn] Live PR details fetch failed, using cache: {exc}",
                file=sys.stderr,
            )
        try:
            branches = {
                str(d.get("base_branch") or "develop") for d in pr_details.values()
            } | {str(r.get("base_branch") or "develop") for r in latest_rows}
            required_checks = fetch_required_checks_map(
                repo, branches, gh_headers, cached=required_checks
            )
            req_checks_cache.write_text(
                json.dumps(required_checks, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception as exc:  # pylint: disable=broad-except
            print(
                f"[warn] Required status checks fetch failed, using cache: {exc}",
                file=sys.stderr,
            )

    default_req_list = (
        required_checks.get("develop") or DEFAULT_REQUIRED_CHECKS["develop"]
    )
    for details in pr_details.values():
        if isinstance(details, dict) and isinstance(details.get("checks"), dict):
            base_br = str(details.get("base_branch") or "develop")
            req_ctxs = required_checks.get(base_br) or default_req_list
            annotate_required_checks(details["checks"], req_ctxs)

    payload = {
        "sheetUrl": sheet_url or os.environ.get("SHEET_SHARE_URL", ""),
        "excelUrl": excel_url or os.environ.get("EXCEL_DOWNLOAD_URL", ""),
        "requiredChecks": required_checks,
        "codeqlDevelop": codeql_develop,
        "snapshots": snaps,
        "newestPrs": newest_prs,
        "prDetails": pr_details,
        "security": security,
        "geminiVerify": gemini_verify,
    }
    tpl = TEMPLATE_PATH.read_text(encoding="utf-8")
    if PLACEHOLDER not in tpl:
        raise RuntimeError(f"Missing placeholder {PLACEHOLDER} in {TEMPLATE_PATH}")
    safe_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).replace(
        "</", "<\\/"
    )
    out_html = out_path or (output_dir / "reports_dashboard.html")
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(tpl.replace(PLACEHOLDER, safe_json, 1), encoding="utf-8")

    if github_summary_path:
        snap_date = snaps[-1].get("date", "latest") if snaps else "latest"
        cs_open = int((security.get("code_scanning") or {}).get("open_count") or 0)
        vuln_sec = security.get("vulnerabilities") or {}
        vuln_open = int(
            vuln_sec.get("open_count")
            if vuln_sec.get("open_count") is not None
            else (vuln_sec.get("total_open") or 0)
        )
        new_pr_cnt = sum(
            1
            for r in latest_rows
            if (r.get("pr_bucket") or ("New PR" if int(r.get("days_open") or 99) < STALE_PR_MIN_DAYS else "Stale PR")) == "New PR"
        )
        stale_pr_cnt = len(latest_rows) - new_pr_cnt
        summary_lines = [
            f"\n### Unified Cluster Toolkit Reports Summary ({snap_date})\n\n",
            "| Report | Current Open Count |\n",
            "| --- | ---: |\n",
            f"| New PRs (< 14d) | {new_pr_cnt} |\n",
            f"| Stale PRs (14–100d) | {stale_pr_cnt} |\n",
            f"| Code Scanning Alerts (CodeQL) | {cs_open} |\n",
            f"| Security Vulnerabilities (SBOM + OSV) | {vuln_open} |\n",
        ]
        github_summary_path.parent.mkdir(parents=True, exist_ok=True)
        with github_summary_path.open("a", encoding="utf-8") as fh:
            fh.write("".join(summary_lines))

    return out_html


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line options for building the unified reports dashboard."""
    parser = argparse.ArgumentParser(
        description="Build the unified Cluster Toolkit Reports HTML dashboard."
    )
    parser.add_argument("--repo", default=DEFAULT_REPO, help="Target owner/repo")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(os.environ.get("REPORT_OUTPUT_DIR", "./cluster_toolkit_reports")),
        help="Directory containing history/ and reports_cache/",
    )
    parser.add_argument(
        "--sheet-url",
        default=os.environ.get("SHEET_SHARE_URL", ""),
        help="Optional external spreadsheet URL for the Export Sheet button",
    )
    parser.add_argument(
        "--excel-url",
        default=os.environ.get("EXCEL_DOWNLOAD_URL", ""),
        help="Optional direct Excel (.xlsx) download URL for the Download Excel button",
    )
    parser.add_argument(
        "--timezone",
        default=DEFAULT_TZ,
        help="IANA timezone used for timestamps (default: Asia/Kolkata)",
    )
    parser.add_argument(
        "--no-refresh",
        action="store_true",
        help="Render strictly from existing history/ and reports_cache/ files",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional custom output HTML path",
    )
    parser.add_argument(
        "--github-summary",
        type=Path,
        default=None,
        help="Optional path (e.g. $GITHUB_STEP_SUMMARY) to append unified report summary markdown",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args = parse_args(argv)
    out_file = build_reports_dashboard(
        output_dir=args.output_dir,
        repo=args.repo,
        sheet_url=args.sheet_url,
        excel_url=args.excel_url,
        refresh_live=not args.no_refresh,
        tz_name=args.timezone,
        out_path=args.out,
        github_summary_path=args.github_summary,
    )
    print(f"Built unified Cluster Toolkit Reports dashboard -> {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
