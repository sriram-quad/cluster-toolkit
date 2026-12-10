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

"""Read-only Gemini review gap detection and automated PR commit verification.

Detects open external PRs where the author pushed new commit(s) (or rebased /
force-pushed) after `gemini-code-assist[bot]`'s last review (or where Gemini
has never reviewed the PR), and runs a deterministic 4-gate verification on
only the unreviewed PR author diff:

  1. Security & Secrets Hygiene (API keys, private keys, hardcoded credentials,
     permissive CIDRs, overly broad IAM roles, unsafe shell / Python calls).
  2. Terraform / Code Quality (new variable/output descriptions, debug flags,
     unpinned `:latest` container images, module docs/tests coverage).
  3. Prior Review Feedback Coverage (tracks which files previously commented on
     by Gemini Code Assist or human reviewers were updated in the new commits).
  4. Live CI & Merge Gate on HEAD (separates real build/test CI failures and
     merge conflicts from approval/policy gates such as `multi-approvers`).

Strictly READ-ONLY against GitHub (never posts comments or triggers bots).
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Callable
from zoneinfo import ZoneInfo

CODE_EXTS = (
    ".tf",
    ".tfvars",
    ".hcl",
    ".yaml",
    ".yml",
    ".json",
    ".py",
    ".sh",
    ".bash",
    ".go",
    ".tpl",
    ".tftpl",
    ".dockerfile",
    ".ps1",
    ".rb",
    ".js",
    ".ts",
)

# Secrets are scanned across ALL changed files (including documentation).
SECRET_PATTERNS = [
    (
        "High",
        "Possible hardcoded API key or private key",
        re.compile(
            r"(AIza[0-9A-Za-z\-_]{20,}|ghp_[0-9A-Za-z]{20,}|"
            r"BEGIN (RSA|EC|OPENSSH) PRIVATE KEY)"
        ),
    ),
    (
        "High",
        "Hardcoded password or token assignment",
        re.compile(
            r"(?i)\b(password|passwd|secret_key|api_token)\s*[:=]\s*"
            r"['\"][^'\"${}<>\s]{8,}['\"]"
        ),
    ),
]

# Runtime security checks apply strictly to code / IaC / config / scripts.
CODE_SECURITY_PATTERNS = [
    (
        "High",
        "Overly permissive public CIDR (0.0.0.0/0)",
        re.compile(r"['\"]0\.0\.0\.0/0['\"]"),
    ),
    (
        "High",
        "Broad IAM role (roles/owner or roles/editor)",
        re.compile(r"\broles/(owner|editor)\b"),
    ),
    (
        "Medium",
        "Public IAM binding (allUsers / allAuthenticatedUsers)",
        re.compile(r"\b(allUsers|allAuthenticatedUsers)\b"),
    ),
    (
        "Medium",
        "Unsafe shell execution (curl|sh or eval)",
        re.compile(r"(curl\s+[^|\n]+\|\s*(ba)?sh|\beval\s+[\"']?\$)"),
    ),
    (
        "Medium",
        "Unsafe Python subprocess shell=True or TLS verify=False",
        re.compile(r"\b(shell\s*=\s*True|verify\s*=\s*False)\b"),
    ),
    (
        "Medium",
        "World-writable permission (chmod 777)",
        re.compile(r"\bchmod\s+(-R\s+)?0?777\b"),
    ),
]

QUALITY_PATTERNS = [
    (
        "Low",
        "Leftover TODO / FIXME marker in new commit",
        re.compile(r"\b(TODO|FIXME|XXX|HACK)\b"),
    ),
    (
        "Low",
        "Debug statement left in added code",
        re.compile(r"(^\s*set\s+-x\b|\bconsole\.log\s*\(|\bpdb\.set_trace\b)"),
    ),
    (
        "Low",
        "Unpinned container image tag (:latest)",
        re.compile(r"image\s*[:=]\s*['\"]?[^\s'\"]+:latest['\"]?"),
    ),
]

POLICY_CHECK_PATTERNS = (
    "multi-approvers",
    "cloud docs pr reminder",
    "cla/google",
    "semantic pull request",
    "check pr title",
)


def is_gemini_user(user: dict | None) -> bool:
    """Return True if the GitHub user object belongs to gemini-code-assist."""
    return bool(user and "gemini-code-assist" in (user.get("login") or "").lower())


def is_code_file(filename: str) -> bool:
    """Return True if filename is an IaC, code, config, or script file."""
    low = (filename or "").lower()
    if low.endswith("dockerfile") or low.endswith("makefile"):
        return True
    return low.endswith(CODE_EXTS)


def is_policy_check(name: str) -> bool:
    """Return True if a check run represents an approval/policy reminder gate."""
    low = (name or "").lower()
    return any(pat in low for pat in POLICY_CHECK_PATTERNS)


def parse_added_lines(patch: str) -> list[tuple[int, str]]:
    """Extract (new_file_line_number, line_text) for '+' lines in a unified diff."""
    if not patch:
        return []
    out: list[tuple[int, str]] = []
    cur_line = 0
    for raw in patch.splitlines():
        if raw.startswith("@@"):
            match = re.search(r"\+(\d+)", raw)
            cur_line = int(match.group(1)) if match else 0
            continue
        if raw.startswith("+++") or raw.startswith("---"):
            continue
        if raw.startswith("+"):
            out.append((cur_line, raw[1:]))
            cur_line += 1
        elif not raw.startswith("-"):
            cur_line += 1
    return out


def _fmt_std_ts(now_local: dt.datetime) -> str:
    off = now_local.strftime("%z")
    tz_lbl = f"UTC{off[:3]}:{off[3:]}" if len(off) == 5 else (now_local.tzname() or "UTC")
    return f"{now_local.strftime('%Y-%m-%d %H:%M')} {tz_lbl}"


def evaluate_pr_verification(
    repo: str,
    pr: dict,
    commits_raw: list[dict],
    reviews_raw: list[dict],
    inline_raw: list[dict],
    pr_files_raw: list[dict],
    checks: dict,
    tz: ZoneInfo | None = None,
    fetch_compare_fn: Callable[[str, str], dict] | None = None,
    fetch_commit_fn: Callable[[str], dict] | None = None,
    now_local: dt.datetime | None = None,
) -> dict:
    """Evaluate Gemini review coverage and auto-verify unreviewed author commits.

    Uses immutable `review.commit_id` and `comment.original_commit_id` (never
    the GitHub-mutated `comment.commit_id`, which shifts forward to HEAD on new
    pushes), excludes 2-parent branch-sync merge commits, and scopes diff scans
    strictly to the PR's own changed files.
    """
    tz_info = tz or ZoneInfo("Asia/Kolkata")
    now_dt = now_local or dt.datetime.now(tz_info)
    num = int(pr.get("number") or 0)
    head_sha = (pr.get("head") or {}).get("sha") or ""
    base_branch = (pr.get("base") or {}).get("ref") or "develop"
    pr_author = ((pr.get("user") or {}).get("login") or "").strip()
    mergeable_state = (pr.get("mergeable_state") or "").lower()
    has_conflicts = pr.get("mergeable") is False or mergeable_state == "dirty"

    commits: list[dict] = []
    for c_item in commits_raw or []:
        c_info = c_item.get("commit") or {}
        ts = (
            ((c_info.get("committer") or {}).get("date"))
            or ((c_info.get("author") or {}).get("date"))
            or ""
        )
        msg = (
            ((c_info.get("message") or "").splitlines()[0])
            if c_info.get("message")
            else ""
        )[:115]
        is_merge = len(c_item.get("parents") or []) >= 2 or msg.lower().startswith(
            "merge "
        )
        commits.append(
            {
                "sha": c_item.get("sha") or "",
                "short_sha": (c_item.get("sha") or "")[:7],
                "date": ts[:10],
                "ts": ts,
                "author": (
                    (c_item.get("author") or {}).get("login")
                    or (c_info.get("author") or {}).get("name")
                    or pr_author
                ),
                "message": msg,
                "is_merge": is_merge,
                "url": c_item.get("html_url") or "",
            }
        )

    # Immutable Gemini review points ONLY (never comment.commit_id!).
    gem_reviews = [rv for rv in (reviews_raw or []) if is_gemini_user(rv.get("user"))]
    gem_inline = [ic for ic in (inline_raw or []) if is_gemini_user(ic.get("user"))]
    human_inline = [
        ic for ic in (inline_raw or []) if not is_gemini_user(ic.get("user"))
    ]

    gem_points: list[tuple[str, str]] = []
    for rv in gem_reviews:
        gem_points.append((rv.get("submitted_at") or "", rv.get("commit_id") or ""))
    for ic in gem_inline:
        gem_points.append(
            (ic.get("created_at") or "", ic.get("original_commit_id") or "")
        )
    gem_points.sort(key=lambda x: x[0])

    last_gem_ts = gem_points[-1][0] if gem_points else ""
    last_gem_date = last_gem_ts[:10] if last_gem_ts else ""
    sha_points = [sha for _, sha in gem_points if sha]
    last_gem_sha = sha_points[-1] if sha_points else ""
    all_gem_shas = set(sha_points)

    commit_shas = [c["sha"] for c in commits]
    unreviewed_all: list[dict] = []
    rebased_after_gemini = False
    if not gem_points:
        gemini_state = "never_reviewed"
        unreviewed_all = list(commits)
    elif head_sha and head_sha in all_gem_shas:
        gemini_state = "up_to_date"
        unreviewed_all = []
    elif last_gem_sha and last_gem_sha in commit_shas:
        idx = commit_shas.index(last_gem_sha)
        unreviewed_all = commits[idx + 1 :]
        gemini_state = "unreviewed_commits" if unreviewed_all else "up_to_date"
    else:
        rebased_after_gemini = True
        unreviewed_all = [
            c for c in commits if not last_gem_ts or c["ts"] > last_gem_ts
        ]
        if not unreviewed_all and commits:
            unreviewed_all = [commits[-1]]
        gemini_state = "unreviewed_commits"

    author_unreviewed = [c for c in unreviewed_all if not c["is_merge"]]
    merge_sync_commits = [c for c in unreviewed_all if c["is_merge"]]

    pr_own_files = {
        f.get("filename") for f in (pr_files_raw or []) if f.get("filename")
    }

    # Extract pure unreviewed author diff files scoped strictly to PR files.
    unreviewed_files: list[dict] = []
    diff_source = ""
    if gemini_state != "up_to_date":
        if (
            last_gem_sha
            and not rebased_after_gemini
            and not merge_sync_commits
            and head_sha
            and fetch_compare_fn is not None
        ):
            try:
                cmp_res = fetch_compare_fn(last_gem_sha, head_sha) or {}
                raw_files = cmp_res.get("files") or []
                unreviewed_files = [
                    f
                    for f in raw_files
                    if not pr_own_files or (f.get("filename") in pr_own_files)
                ]
                diff_source = f"compare {last_gem_sha[:7]}...{head_sha[:7]}"
            except Exception:  # pylint: disable=broad-except
                unreviewed_files = []

        if not unreviewed_files and author_unreviewed and fetch_commit_fn is not None:
            by_file: dict[str, dict] = {}
            target_commits = author_unreviewed[-10:]
            for uc in target_commits:
                try:
                    cdet = fetch_commit_fn(uc["sha"]) or {}
                    for f_item in cdet.get("files") or []:
                        fn = f_item.get("filename") or ""
                        if not fn or (pr_own_files and fn not in pr_own_files):
                            continue
                        if fn not in by_file:
                            by_file[fn] = {
                                "filename": fn,
                                "status": f_item.get("status") or "modified",
                                "additions": int(f_item.get("additions") or 0),
                                "deletions": int(f_item.get("deletions") or 0),
                                "patch": f_item.get("patch") or "",
                                "blob_url": f_item.get("blob_url") or "",
                            }
                        else:
                            by_file[fn]["additions"] += int(
                                f_item.get("additions") or 0
                            )
                            by_file[fn]["deletions"] += int(
                                f_item.get("deletions") or 0
                            )
                            if f_item.get("patch"):
                                by_file[fn]["patch"] += "\n" + f_item.get("patch")
                except Exception:  # pylint: disable=broad-except
                    pass
            unreviewed_files = list(by_file.values())
            diff_source = f"{len(target_commits)} author commit(s)" + (
                f" ({len(merge_sync_commits)} branch-sync merge excluded)"
                if merge_sync_commits
                else ""
            )

        if not unreviewed_files and gemini_state == "never_reviewed" and pr_files_raw:
            unreviewed_files = list(pr_files_raw)
            diff_source = "PR files"

    # Run 4-gate verification on unreviewed author diffs.
    findings: list[dict] = []
    sec_findings = 0
    qual_findings = 0
    touched_files = {
        f.get("filename") for f in unreviewed_files if f.get("filename")
    }
    unrev_additions = sum(int(f.get("additions") or 0) for f in unreviewed_files)
    unrev_deletions = sum(int(f.get("deletions") or 0) for f in unreviewed_files)

    if gemini_state != "up_to_date":
        for f_item in unreviewed_files:
            fn = f_item.get("filename") or ""
            patch = f_item.get("patch") or ""
            added_lines = parse_added_lines(patch)
            code_f = is_code_file(fn)

            # Gate 1: Security & Secrets Hygiene
            for lineno, text in added_lines:
                matched_sec = False
                for sev, desc, pat in SECRET_PATTERNS:
                    if pat.search(text):
                        sec_findings += 1
                        findings.append(
                            {
                                "category": "Security",
                                "severity": sev,
                                "file": fn,
                                "line": lineno or None,
                                "title": desc,
                                "snippet": text.strip()[:120],
                                "recommendation": (
                                    "Remove hardcoded credential/key immediately "
                                    "and reference Secret Manager or Terraform variables."
                                ),
                            }
                        )
                        matched_sec = True
                        break
                if matched_sec or not code_f:
                    continue
                for sev, desc, pat in CODE_SECURITY_PATTERNS:
                    if pat.search(text):
                        sec_findings += 1
                        findings.append(
                            {
                                "category": "Security",
                                "severity": sev,
                                "file": fn,
                                "line": lineno or None,
                                "title": desc,
                                "snippet": text.strip()[:120],
                                "recommendation": (
                                    "Verify least-privilege scope / restrict CIDR "
                                    "or document why permissive access is required."
                                ),
                            }
                        )
                        break
                if (
                    fn.endswith(".py")
                    and re.search(r"\byaml\.load\s*\(", text)
                    and "SafeLoader" not in text
                ):
                    sec_findings += 1
                    findings.append(
                        {
                            "category": "Security",
                            "severity": "Medium",
                            "file": fn,
                            "line": lineno or None,
                            "title": "Unsafe yaml.load() without SafeLoader",
                            "snippet": text.strip()[:120],
                            "recommendation": (
                                "Use yaml.safe_load() or pass "
                                "Loader=yaml.SafeLoader / CSafeLoader."
                            ),
                        }
                    )

            # Gate 2: Terraform / Code Quality
            if code_f:
                for lineno, text in added_lines:
                    for sev, desc, pat in QUALITY_PATTERNS:
                        if pat.search(text):
                            qual_findings += 1
                            findings.append(
                                {
                                    "category": "Code Quality",
                                    "severity": sev,
                                    "file": fn,
                                    "line": lineno or None,
                                    "title": desc,
                                    "snippet": text.strip()[:120],
                                    "recommendation": (
                                        "Clean up temporary TODO/debug flag or "
                                        "pin an explicit version tag before merge."
                                    ),
                                }
                            )
                            break

            if fn.endswith("variables.tf") and patch:
                var_blocks = re.findall(
                    r'^\+\s*variable\s+"([^"]+)"', patch, flags=re.M
                )
                if var_blocks and not re.search(
                    r"^\+\s*description\s*=", patch, flags=re.M
                ):
                    qual_findings += 1
                    findings.append(
                        {
                            "category": "Terraform Style",
                            "severity": "Medium",
                            "file": fn,
                            "line": None,
                            "title": (
                                f"New Terraform variable(s) ({', '.join(var_blocks[:3])}) "
                                "added without description"
                            ),
                            "snippet": f'variable "{var_blocks[0]}"',
                            "recommendation": (
                                "Add clear `description` and explicit `type` to "
                                "each newly added variable block."
                            ),
                        }
                    )

            if fn.endswith("outputs.tf") and patch:
                out_blocks = re.findall(
                    r'^\+\s*output\s+"([^"]+)"', patch, flags=re.M
                )
                if out_blocks and not re.search(
                    r"^\+\s*description\s*=", patch, flags=re.M
                ):
                    qual_findings += 1
                    findings.append(
                        {
                            "category": "Terraform Style",
                            "severity": "Low",
                            "file": fn,
                            "line": None,
                            "title": (
                                f"New Terraform output(s) ({', '.join(out_blocks[:3])}) "
                                "missing description"
                            ),
                            "snippet": f'output "{out_blocks[0]}"',
                            "recommendation": (
                                "Add a concise `description` attribute to each "
                                "Terraform output."
                            ),
                        }
                    )

        mod_code_changed = [
            fn
            for fn in touched_files
            if (
                fn.startswith("modules/")
                or fn.startswith("community/modules/")
                or fn.startswith("pkg/")
            )
            and fn.endswith((".tf", ".py", ".sh", ".go"))
            and not fn.endswith("_test.go")
            and "test" not in fn.lower()
        ]
        docs_or_tests_touched = any(
            fn.lower().endswith(".md")
            or "test" in fn.lower()
            or "example" in fn.lower()
            for fn in touched_files
        )
        if mod_code_changed and not docs_or_tests_touched and unrev_additions >= 20:
            qual_findings += 1
            findings.append(
                {
                    "category": "Docs & Tests",
                    "severity": "Low",
                    "file": sorted(mod_code_changed)[0],
                    "line": None,
                    "title": (
                        f"{len(mod_code_changed)} module/core file(s) changed "
                        f"(+{unrev_additions}/-{unrev_deletions}) without doc or "
                        "test update in new commits"
                    ),
                    "snippet": ", ".join(sorted(mod_code_changed)[:3]),
                    "recommendation": (
                        "Confirm module README.md and unit/blueprint tests cover "
                        "the updated logic."
                    ),
                }
            )

    # Gate 3: Prior Feedback Coverage (Gemini + Human inline threads)
    gem_commented_files = {ic.get("path") for ic in gem_inline if ic.get("path")}
    human_commented_files = {ic.get("path") for ic in human_inline if ic.get("path")}
    all_commented_files = gem_commented_files | human_commented_files

    gem_addressed = sorted(gem_commented_files & touched_files)
    gem_untouched = sorted(gem_commented_files - touched_files)
    all_addressed = sorted(all_commented_files & touched_files)
    all_untouched = sorted(all_commented_files - touched_files)

    # Gate 4: Live CI & Merge Gate on exact HEAD SHA
    ck = checks or {}
    ci_failed_names = list(ck.get("failed_names") or [])
    real_ci_fails = [n for n in ci_failed_names if not is_policy_check(n)]
    policy_fails = [n for n in ci_failed_names if is_policy_check(n)]
    ci_passed = int(ck.get("passed") or 0)
    ci_pending = int(ck.get("pending") or 0)
    ci_total = int(ck.get("total") or 0)
    cla_passed = any(
        (run.get("name") or "").lower() == "cla/google"
        and run.get("bucket") == "passed"
        for run in (ck.get("runs") or [])
    )

    if gemini_state != "up_to_date":
        if has_conflicts:
            findings.append(
                {
                    "category": "Merge Gate",
                    "severity": "High",
                    "file": base_branch,
                    "line": None,
                    "title": (
                        f"Merge conflicts against `{base_branch}` on unreviewed "
                        f"HEAD {head_sha[:7]}"
                    ),
                    "snippet": f"mergeable_state={mergeable_state or 'dirty'}",
                    "recommendation": (
                        f"Rebase branch onto `{base_branch}` and resolve conflicts "
                        "before re-running CI."
                    ),
                }
            )
        if real_ci_fails:
            extra = max(0, len(real_ci_fails) - 4)
            findings.append(
                {
                    "category": "CI Build/Test",
                    "severity": "High",
                    "file": "GitHub Checks",
                    "line": None,
                    "title": (
                        f"{len(real_ci_fails)} build/test CI check(s) failing on "
                        f"unreviewed commit {head_sha[:7]}"
                    ),
                    "snippet": ", ".join(real_ci_fails[:4])
                    + (f" +{extra} more" if extra else ""),
                    "recommendation": (
                        "Inspect failing build/test logs in the PR Checks panel "
                        "and push a fix."
                    ),
                }
            )
        elif policy_fails:
            findings.append(
                {
                    "category": "Approval / Policy Gate",
                    "severity": "Medium",
                    "file": "GitHub Checks",
                    "line": None,
                    "title": (
                        "All code/test CI checks pass — "
                        f"{len(policy_fails)} policy check(s) pending "
                        f"({', '.join(policy_fails)})"
                    ),
                    "snippet": f"{ci_passed} passed · awaiting {', '.join(policy_fails)}",
                    "recommendation": (
                        "Code tests are green; ready for maintainer review / "
                        "second approval."
                    ),
                }
            )
        if gem_untouched:
            extra_g = max(0, len(gem_untouched) - 3)
            findings.append(
                {
                    "category": "Prior Gemini Feedback",
                    "severity": "Medium" if not gem_addressed else "Low",
                    "file": gem_untouched[0],
                    "line": None,
                    "title": (
                        f"{len(gem_untouched)} of {len(gem_commented_files)} file(s) "
                        "previously flagged by Gemini bot not touched in new commit(s)"
                    ),
                    "snippet": ", ".join(gem_untouched[:3])
                    + (f" +{extra_g} more" if extra_g else ""),
                    "recommendation": (
                        "Verify whether prior Gemini inline review comments on "
                        "these files were resolved or intentionally skipped."
                    ),
                }
            )

    sec_gate = (
        "fail"
        if any(
            f["category"] == "Security" and f["severity"] == "High" for f in findings
        )
        else ("warn" if sec_findings > 0 else "pass")
    )
    qual_gate = "warn" if qual_findings > 0 else "pass"

    if gemini_state == "up_to_date":
        fb_gate = "pass"
        fb_note = (
            f"Gemini reviewed HEAD ({len(gem_inline)} inline "
            f"note{'s' if len(gem_inline) != 1 else ''})"
        )
    elif not all_commented_files:
        fb_gate = "pass"
        fb_note = "No prior inline review threads"
    elif all_addressed:
        fb_gate = "pass" if not all_untouched else "warn"
        fb_note = f"{len(all_addressed)}/{len(all_commented_files)} commented file(s) updated" + (
            f" ({len(gem_addressed)}/{len(gem_commented_files)} Gemini)"
            if gem_commented_files
            else ""
        )
    else:
        fb_gate = "warn"
        fb_note = (
            f"0/{len(all_commented_files)} previously commented file(s) touched"
        )

    if has_conflicts or real_ci_fails:
        ci_gate = "fail"
    elif policy_fails or ci_pending > 0:
        ci_gate = "warn"
    else:
        ci_gate = "pass"

    if has_conflicts and real_ci_fails:
        ci_note = f"Conflicts + {len(real_ci_fails)} test fail ({ci_passed} passed)"
    elif has_conflicts:
        ci_note = f"Merge conflicts ({ci_passed} passed)"
    elif real_ci_fails:
        ci_note = (
            f"{len(real_ci_fails)} test fail / {ci_passed} passed"
            + (f" (+{len(policy_fails)} policy)" if policy_fails else "")
        )
    elif policy_fails:
        ci_note = (
            f"Tests green ({ci_passed} passed) · {len(policy_fails)} policy pending"
        )
    elif ci_pending > 0:
        ci_note = f"{ci_passed} passed · {ci_pending} queued"
    else:
        ci_note = f"All {ci_passed} checks passing"

    if gemini_state == "up_to_date":
        verdict = "Gemini Up-to-Date"
        verdict_code = "gemini_ok"
        if not has_conflicts and not real_ci_fails and not policy_fails:
            score = 100
        elif not has_conflicts and not real_ci_fails:
            score = 88
        elif not has_conflicts and len(real_ci_fails) <= 2:
            score = 74
        else:
            score = 58
        summary = (
            f"Gemini Code Assist reviewed HEAD commit {head_sha[:7]} on "
            f"{last_gem_date or '-'} ({len(gem_inline)} inline "
            f"note{'s' if len(gem_inline) != 1 else ''}). No newer author commits."
        )
    else:
        high_cnt = sum(1 for f in findings if f["severity"] == "High")
        med_cnt = sum(1 for f in findings if f["severity"] == "Medium")
        low_cnt = sum(1 for f in findings if f["severity"] == "Low")
        score = max(
            25,
            100
            - high_cnt * 24
            - med_cnt * 9
            - low_cnt * 4
            - (8 if fb_gate == "warn" and not all_addressed else 0),
        )
        if high_cnt > 0:
            verdict = "Auto-Verified · Action Required"
            verdict_code = "action_required"
        elif med_cnt > 0 or low_cnt > 0 or fb_gate == "warn" or ci_pending > 0:
            verdict = "Auto-Verified · Needs Attention"
            verdict_code = "needs_attention"
        else:
            verdict = "Auto-Verified · Clean"
            verdict_code = "clean"

        author_cnt = len(author_unreviewed)
        merge_cnt = len(merge_sync_commits)
        commit_desc = (
            f"{author_cnt} new author commit{'s' if author_cnt != 1 else ''}"
            + (
                f" (+{merge_cnt} branch-sync merge{'s' if merge_cnt != 1 else ''} excluded)"
                if merge_cnt
                else ""
            )
        )
        if gemini_state == "never_reviewed":
            gap_phrase = f"Never reviewed by Gemini bot ({commit_desc})"
        else:
            gap_phrase = (
                f"Author pushed {commit_desc}"
                + (" (rebased/force-pushed)" if rebased_after_gemini else "")
                + f" since Gemini's last review on {last_gem_date} ({last_gem_sha[:7]})"
            )
        summary = (
            f"{gap_phrase}. Dashboard auto-verified {len(unreviewed_files)} PR file(s) "
            f"(+{unrev_additions}/-{unrev_deletions}): "
            f"{'0 security issues' if sec_findings == 0 else f'{sec_findings} security flag(s)'}, "
            f"{'0 quality warnings' if qual_findings == 0 else f'{qual_findings} quality note(s)'}, "
            f"{ci_note}."
        )

    files_brief = [
        {
            "filename": f.get("filename") or "",
            "status": f.get("status") or "modified",
            "additions": int(f.get("additions") or 0),
            "deletions": int(f.get("deletions") or 0),
            "url": f.get("blob_url")
            or f"https://github.com/{repo}/pull/{num}/files",
        }
        for f in sorted(
            unreviewed_files,
            key=lambda x: -(int(x.get("additions") or 0) + int(x.get("deletions") or 0)),
        )[:12]
    ]

    return {
        "gemini_state": gemini_state,
        "rebased_after_gemini": rebased_after_gemini,
        "verdict": verdict,
        "verdict_code": verdict_code,
        "score": score,
        "summary": summary,
        "head_sha": head_sha[:7],
        "head_date": commits[-1]["date"] if commits else "",
        "last_gemini_sha": last_gem_sha[:7],
        "last_gemini_date": last_gem_date,
        "gemini_reviews_count": len(gem_reviews),
        "gemini_inline_count": len(gem_inline),
        "unreviewed_commits_count": len(author_unreviewed),
        "merge_sync_commits_count": len(merge_sync_commits),
        "unreviewed_commits": [
            {
                "sha": c["short_sha"],
                "date": c["date"],
                "author": c["author"],
                "message": c["message"],
                "is_merge": c["is_merge"],
                "url": c["url"],
            }
            for c in unreviewed_all[::-1]
        ],
        "unreviewed_files_count": len(unreviewed_files),
        "unreviewed_files": files_brief,
        "unreviewed_additions": unrev_additions,
        "unreviewed_deletions": unrev_deletions,
        "diff_source": diff_source,
        "cla_passed": cla_passed,
        "live_ci": {
            "total": ci_total,
            "passed": ci_passed,
            "pending": ci_pending,
            "real_failed": len(real_ci_fails),
            "real_failed_names": real_ci_fails,
            "policy_failed": len(policy_fails),
            "policy_failed_names": policy_fails,
            "has_conflicts": has_conflicts,
        },
        "gates": {
            "security": {
                "status": sec_gate,
                "note": (
                    f"{sec_findings} flag(s) in PR diff"
                    if sec_findings
                    else "Clean — no secrets or risky IAM/CIDR"
                ),
            },
            "quality": {
                "status": qual_gate,
                "note": (
                    f"{qual_findings} note(s) in PR diff"
                    if qual_findings
                    else "Clean Terraform/script diff"
                ),
            },
            "feedback": {
                "status": fb_gate,
                "note": fb_note,
                "addressed": all_addressed[:8],
                "untouched": all_untouched[:8],
                "gemini_addressed": gem_addressed[:8],
                "gemini_untouched": gem_untouched[:8],
            },
            "ci_merge": {"status": ci_gate, "note": ci_note},
        },
        "findings": findings[:25],
        "verified_at": _fmt_std_ts(now_dt),
    }


def build_step_summary_markdown(
    gemini_verify: dict[str, dict],
    repo: str = "GoogleCloudPlatform/cluster-toolkit",
) -> str:
    """Render a compact Markdown summary table for GitHub Actions Step Summary."""
    if not gemini_verify:
        return ""
    unrev = [
        (k, v)
        for k, v in sorted(gemini_verify.items(), key=lambda kv: int(kv[0]))
        if v.get("gemini_state") != "up_to_date"
    ]
    up_to_date = [
        (k, v)
        for k, v in sorted(gemini_verify.items(), key=lambda kv: int(kv[0]))
        if v.get("gemini_state") == "up_to_date"
    ]
    total_commits = sum(int(v.get("unreviewed_commits_count") or 0) for _, v in unrev)
    lines = [
        "",
        "## Gemini Bot Coverage & Dashboard Auto-Verification",
        "",
        (
            f"- **Auto-Verified (Unreviewed Author Commits):** {len(unrev)} PR(s) "
            f"({total_commits} new non-merge author commit(s))"
        ),
        f"- **Gemini Up-to-Date on HEAD:** {len(up_to_date)} PR(s)",
        "",
        "| PR | Gemini Coverage | Verdict | Score | 4-Gate Status (Sec / Qual / Feedback / CI) |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for num_str, v in sorted(gemini_verify.items(), key=lambda kv: int(kv[0])):
        gates = v.get("gates") or {}
        g_str = " / ".join(
            [
                f"Sec:{(gates.get('security') or {}).get('status', '-').upper()}",
                f"Qual:{(gates.get('quality') or {}).get('status', '-').upper()}",
                f"Fb:{(gates.get('feedback') or {}).get('status', '-').upper()}",
                f"CI:{(gates.get('ci_merge') or {}).get('status', '-').upper()}",
            ]
        )
        if v.get("gemini_state") == "up_to_date":
            cov = f"Reviewed `{v.get('head_sha', '')}` ({v.get('last_gemini_date', '-')})"
        else:
            cov = (
                f"{v.get('unreviewed_commits_count', 0)} new commit(s) "
                f"since `{v.get('last_gemini_sha') or 'none'}` ({v.get('last_gemini_date') or 'never'})"
            )
        lines.append(
            f"| [#{num_str}](https://github.com/{repo}/pull/{num_str}) "
            f"| {cov} | {v.get('verdict', '-')} | {v.get('score', 0)}/100 | `{g_str}` |"
        )
    lines.append("")
    return "\n".join(lines)
