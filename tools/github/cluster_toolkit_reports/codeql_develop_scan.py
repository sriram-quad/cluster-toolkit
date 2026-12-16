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

"""Turn CodeQL SARIF results for the `develop` branch into dashboard alerts.

GitHub Code Scanning only keeps current results for branches it scans. When a
branch (here `develop`) is not scanned by the repository, the dashboard's
scheduled job runs CodeQL on it and this module converts the SARIF output into
the same alert shape the dashboard uses for GitHub alerts.

Each finding keeps the date it was first seen by this scan, carried over from
the previous run. If any expected language is missing (for example a failed
scan job), nothing is written and the previous results are kept.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
import sys
from zoneinfo import ZoneInfo

DEFAULT_REPO = "GoogleCloudPlatform/cluster-toolkit"
DEFAULT_TZ = "Asia/Kolkata"
DEFAULT_LANGUAGES = ("actions", "go", "javascript", "python")
SOURCE_LABEL = "CodeQL scan of develop run by this dashboard"

# Same fallback mapping the dashboard uses for GitHub alerts without a
# security severity.
PROBLEM_SEVERITY_MAP = {
    "error": "High",
    "warning": "Medium",
    "recommendation": "Low",
    "note": "Low",
}


def severity_label(rule: dict) -> str:
    """Map a SARIF rule to Critical/High/Medium/Low like GitHub Code Scanning."""
    props = rule.get("properties") or {}
    raw = props.get("security-severity")
    try:
        score = float(raw) if raw is not None else None
    except (TypeError, ValueError):
        score = None
    if score is not None and score > 0:
        if score >= 9.0:
            return "Critical"
        if score >= 7.0:
            return "High"
        if score >= 4.0:
            return "Medium"
        return "Low"
    problem = str(props.get("problem.severity") or "").lower()
    return PROBLEM_SEVERITY_MAP.get(problem, "Medium")


def area_for_path(path: str) -> str:
    """Group a file path into the same areas the dashboard uses."""
    if path.startswith("community/front-end/ofe"):
        return "OFE Web UI"
    if path.startswith("tools/"):
        return "Tools / Tests"
    if path.startswith("modules/"):
        return "Modules"
    if path.startswith(("pkg/", "cmd/")):
        return "Core CLI"
    return path.split("/")[0] if "/" in path else "Repo"


def run_language(run: dict) -> str:
    """Return the CodeQL language of a SARIF run from its analysis category."""
    auto_id = str((run.get("automationDetails") or {}).get("id") or "")
    marker = "/language:"
    if marker in auto_id:
        return auto_id.split(marker, 1)[1].strip("/").split("/")[0]
    return ""


def _rules_by_id(run: dict) -> dict[str, dict]:
    tool = run.get("tool") or {}
    components = [tool.get("driver") or {}] + list(tool.get("extensions") or [])
    rules: dict[str, dict] = {}
    for comp in components:
        for rule in comp.get("rules") or []:
            if rule.get("id"):
                rules.setdefault(rule["id"], rule)
    return rules


def _is_suppressed(result: dict) -> bool:
    return any(
        str(s.get("status") or "accepted").lower() != "rejected"
        for s in (result.get("suppressions") or [])
    )


def parse_sarif_runs(
    sarif_docs: list[dict], repo: str, commit_sha: str
) -> tuple[list[dict], set[str]]:
    """Convert SARIF documents into dashboard alerts; return (alerts, languages)."""
    alerts: list[dict] = []
    languages: set[str] = set()
    seen: set[str] = set()
    for doc in sarif_docs:
        for run in doc.get("runs") or []:
            lang = run_language(run)
            if lang:
                languages.add(lang)
            rules = _rules_by_id(run)
            for result in run.get("results") or []:
                if _is_suppressed(result):
                    continue
                rule_id = result.get("ruleId") or (result.get("rule") or {}).get("id") or ""
                rule = rules.get(rule_id, {})
                locs = result.get("locations") or [{}]
                phys = (locs[0] or {}).get("physicalLocation") or {}
                path = (phys.get("artifactLocation") or {}).get("uri") or ""
                region = phys.get("region") or {}
                start = region.get("startLine")
                end = region.get("endLine")
                line = f"L{start}-{end}" if (start and end and end != start) else (f"L{start}" if start else "")
                line_hash = (result.get("partialFingerprints") or {}).get(
                    "primaryLocationLineHash"
                ) or line
                fingerprint = f"{rule_id}|{path}|{line_hash}"
                if fingerprint in seen:
                    continue
                seen.add(fingerprint)
                anchor = ""
                if start:
                    anchor = f"#L{start}" + (f"-L{end}" if end and end != start else "")
                tags = (rule.get("properties") or {}).get("tags") or []
                alerts.append(
                    {
                        "fingerprint": fingerprint,
                        "severity": severity_label(rule),
                        "tool": "CodeQL (develop scan)",
                        "language": lang,
                        "rule_id": rule_id,
                        "rule_name": (
                            (rule.get("shortDescription") or {}).get("text")
                            or rule.get("name")
                            or rule_id
                        ),
                        "rule_help": ((rule.get("fullDescription") or {}).get("text") or "").strip(),
                        "cwes": [
                            t.replace("external/cwe/cwe-", "CWE-")
                            for t in tags
                            if str(t).startswith("external/cwe/cwe-")
                        ],
                        "file": path,
                        "line": line,
                        "area": area_for_path(path),
                        "message": ((result.get("message") or {}).get("text") or "").strip(),
                        "url": (
                            f"https://github.com/{repo}/blob/{commit_sha}/{path}{anchor}"
                            if path and commit_sha
                            else ""
                        ),
                    }
                )
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    alerts.sort(key=lambda a: (order.get(a["severity"], 9), a["file"], a["line"], a["rule_id"]))
    return alerts, languages


def build_scan_summary(
    sarif_docs: list[dict],
    repo: str,
    commit_sha: str,
    previous: dict | None = None,
    expected_languages: tuple[str, ...] = DEFAULT_LANGUAGES,
    now_utc: dt.datetime | None = None,
    tz_name: str = DEFAULT_TZ,
) -> dict | None:
    """Return the develop scan payload, or None if any expected language is missing."""
    alerts, languages = parse_sarif_runs(sarif_docs, repo, commit_sha)
    missing = sorted(set(expected_languages) - languages)
    if missing:
        print(
            f"[warn] develop scan incomplete; missing results for: {', '.join(missing)}. "
            "Keeping previous develop results.",
            file=sys.stderr,
        )
        return None
    now_utc = now_utc or dt.datetime.now(dt.timezone.utc)
    first_seen_prev = {
        a.get("fingerprint"): a.get("first_seen", "")
        for a in ((previous or {}).get("alerts") or [])
        if a.get("fingerprint")
    }
    # The first run has no history: leave first_seen blank instead of claiming
    # every existing finding appeared on the day tracking started.
    has_history = bool(previous and previous.get("scanned_at"))
    today = now_utc.astimezone(ZoneInfo(tz_name)).strftime("%Y-%m-%d")
    for alert in alerts:
        prev = first_seen_prev.get(alert["fingerprint"])
        if prev is not None:
            alert["first_seen"] = prev
        else:
            alert["first_seen"] = today if has_history else ""
    return {
        "branch": "develop",
        "repo": repo,
        "commit_sha": commit_sha,
        "scanned_at": now_utc.strftime("%Y-%m-%d %H:%M UTC"),
        "scanned_date": today,
        "source": SOURCE_LABEL,
        "languages": sorted(languages),
        "open_count": len(alerts),
        "alerts": alerts,
    }


def load_sarif_dir(sarif_dir: Path) -> list[dict]:
    """Load every .sarif file under a directory."""
    docs: list[dict] = []
    if not sarif_dir.exists():
        return docs
    for path in sorted(sarif_dir.rglob("*.sarif")):
        try:
            docs.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[warn] could not read {path}: {exc}", file=sys.stderr)
    return docs


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Convert CodeQL SARIF output for develop into dashboard data."
    )
    parser.add_argument("--sarif-dir", type=Path, required=True)
    parser.add_argument("--commit", required=True, help="Scanned develop commit SHA")
    parser.add_argument("--repo", default=DEFAULT_REPO)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("cluster_toolkit_reports/reports_cache/codeql_develop.json"),
    )
    parser.add_argument(
        "--languages",
        default=",".join(DEFAULT_LANGUAGES),
        help="Comma-separated CodeQL languages that must all be present",
    )
    parser.add_argument("--timezone", default=DEFAULT_TZ)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint. Always exits 0 so a failed scan never blocks publishing."""
    args = parse_args(argv)
    previous: dict | None = None
    if args.output.exists():
        try:
            previous = json.loads(args.output.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            previous = None
    if not args.commit.strip():
        print("[warn] no develop commit SHA; keeping previous develop results.", file=sys.stderr)
        return 0
    docs = load_sarif_dir(args.sarif_dir)
    expected = tuple(x.strip() for x in args.languages.split(",") if x.strip())
    summary = build_scan_summary(
        docs,
        repo=args.repo,
        commit_sha=args.commit.strip(),
        previous=previous,
        expected_languages=expected,
        tz_name=args.timezone,
    )
    if summary is None:
        return 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(
        f"develop scan: {summary['open_count']} findings at {summary['commit_sha'][:7]} "
        f"({', '.join(summary['languages'])}) -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
