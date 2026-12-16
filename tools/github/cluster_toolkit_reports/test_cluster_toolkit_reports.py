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

"""Unit tests for the unified Cluster Toolkit Reports dashboard & collector."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_reports_dashboard as brd  # noqa: E402
import gemini_auto_verify as gav  # noqa: E402
import publish_gh_pages as pages  # noqa: E402
import codeql_develop_scan  # noqa: E402
import shared_state  # noqa: E402
import stale_pr_collector as collector  # noqa: E402


def _make_sample_snap(date_str: str, status: str = "Awaiting review.") -> dict:
    return {
        "date": date_str,
        "day_name": "Thu",
        "generated_at": f"{date_str} 05:00 PM UTC+05:30",
        "source": "Unit Test",
        "repo": "GoogleCloudPlatform/cluster-toolkit",
        "total_open_prs": 22,
        "resolved_since_prev": [],
        "rows": [
            {
                "number": 6493,
                "pr_id": "#6493",
                "url": "https://github.com/GoogleCloudPlatform/cluster-toolkit/pull/6493",
                "daily_change": "Status Updated",
                "title": "docs(ofe): update documentation",
                "author": "ek-nag",
                "contributor_type": "External",
                "base_branch": "develop",
                "labels": "external",
                "created_on": "Oct 15, 2026",
                "last_action_on": "Nov 20, 2026",
                "days_open": 42,
                "days_inactive": 6,
                "diff_summary": "2c | 3f (+40/-10)",
                "merge_ci_state": "Merge Conflicts",
                "category": "Merge Conflicts",
                "waiting_on": "Author (@ek-nag)",
                "approvals": "@Vivek Vikram Singh",
                "changes_requested": "@Adarsh Kullachi",
                "pending_reviewers": "-",
                "pending_list": [],
                "changes_req_list": ["@Adarsh Kullachi"],
                "approved_list": ["@Vivek Vikram Singh"],
                "conflicts": "Yes",
                "status": status,
            }
        ],
    }


def _make_sample_security() -> dict:
    return {
        "repo": "GoogleCloudPlatform/cluster-toolkit",
        "generated_at": "Nov 27, 2026 05:00 PM UTC+05:30",
        "generated_date": "2026-11-27",
        "code_scanning": {
            "open_count": 1,
            "main_open_count": 1,
            "develop_open_count": 1,
            "dismissed_count": 0,
            "fixed_count": 1,
            "latest_analysis_at": "2026-11-27 10:00 UTC",
            "source": "GitHub Code Scanning API (CodeQL)",
            "alerts": [
                {
                    "number": 41,
                    "alert_id": "#41",
                    "url": "https://github.com/GoogleCloudPlatform/cluster-toolkit/security/code-scanning/41",
                    "severity": "Medium",
                    "tool": "CodeQL",
                    "rule_id": "py/bind-socket-all-network-interfaces",
                    "rule_name": "Binding a socket to all network interfaces",
                    "rule_help": "Bind explicitly to a specific interface.",
                    "cwes": ["CWE-668"],
                    "file": "tools/server.py",
                    "line": "L10",
                    "area": "Tools / Tests",
                    "branches": "main, develop",
                    "message": "Socket binds to 0.0.0.0",
                    "created_iso": "2026-05-02",
                    "created_on": "May 02, 2026",
                    "closed_iso": "",
                    "closed_on": "",
                    "dismissed_reason": "",
                    "days_open": 209,
                    "state": "open",
                }
            ],
            "all_alerts": [
                {
                    "number": 44,
                    "alert_id": "#44",
                    "url": "https://github.com/GoogleCloudPlatform/cluster-toolkit/security/code-scanning/44",
                    "severity": "Medium",
                    "tool": "CodeQL",
                    "rule_id": "actions/missing-workflow-permissions",
                    "rule_name": "Missing workflow permissions",
                    "rule_help": "Declare explicit permissions.",
                    "cwes": ["CWE-275"],
                    "file": ".github/workflows/ci.yml",
                    "line": "L15",
                    "area": ".github",
                    "branches": "main",
                    "message": "Permissions block missing.",
                    "created_iso": "2026-06-25",
                    "created_on": "Jun 25, 2026",
                    "closed_iso": "2026-07-22",
                    "closed_on": "Jul 22, 2026",
                    "dismissed_reason": "",
                    "days_open": 27,
                    "state": "fixed",
                },
                {
                    "number": 41,
                    "alert_id": "#41",
                    "url": "https://github.com/GoogleCloudPlatform/cluster-toolkit/security/code-scanning/41",
                    "severity": "Medium",
                    "tool": "CodeQL",
                    "rule_id": "py/bind-socket-all-network-interfaces",
                    "rule_name": "Binding a socket to all network interfaces",
                    "rule_help": "Bind explicitly to a specific interface.",
                    "cwes": ["CWE-668"],
                    "file": "tools/server.py",
                    "line": "L10",
                    "area": "Tools / Tests",
                    "branches": "main, develop",
                    "message": "Socket binds to 0.0.0.0",
                    "created_iso": "2026-05-02",
                    "created_on": "May 02, 2026",
                    "closed_iso": "",
                    "closed_on": "",
                    "dismissed_reason": "",
                    "days_open": 209,
                    "state": "open",
                },
            ],
        },
        "vulnerabilities": {
            "open_count": 1,
            "sbom_packages_scanned": 487,
            "repo_advisories": [],
            "alerts": [
                {
                    "id": "CVE-2026-11332",
                    "primary_osv_id": "GHSA-w8p5-mx5w-cpqj",
                    "cve": "CVE-2026-11332",
                    "ghsa": "GHSA-w8p5-mx5w-cpqj",
                    "aliases": ["CVE-2026-11332", "GHSA-w8p5-mx5w-cpqj"],
                    "ecosystem": "PyPI",
                    "package": "ansible-core",
                    "installed_version": "2.15.13",
                    "fixed_version": "2.19.11",
                    "severity": "High",
                    "cvss": 8.1,
                    "summary": "Argument injection in ansible-galaxy",
                    "details": "Upgrade ansible-core.",
                    "published_on": "2026-10-30",
                    "url": "https://github.com/advisories/GHSA-w8p5-mx5w-cpqj",
                    "source": "SBOM + OSV.dev",
                }
            ],
        },
    }


def test_filter_stale_candidates_and_diff():
    tz = ZoneInfo("Asia/Kolkata")
    now = dt.datetime(2026, 11, 26, 17, 0, tzinfo=tz)
    pulls = [
        {
            "number": 100,
            "draft": False,
            "user": {"login": "ext-dev", "type": "User"},
            "labels": [{"name": "external"}],
            "created_at": "2026-11-10T00:00:00Z",
        },
        {
            "number": 101,
            "draft": True,
            "user": {"login": "ext-dev", "type": "User"},
            "labels": [{"name": "external"}],
            "created_at": "2026-11-01T00:00:00Z",
        },
        {
            "number": 104,
            "draft": False,
            "user": {"login": "dev-quad", "type": "User"},
            "labels": [{"name": "external"}],
            "created_at": "2026-10-01T00:00:00Z",
        },
        {
            "number": 105,
            "draft": False,
            "user": {"login": "ext-dev", "type": "User"},
            "labels": [{"name": "external"}],
            "created_at": "2026-11-21T00:00:00Z",
        },
        {
            "number": 106,
            "draft": False,
            "user": {"login": "ext-dev", "type": "User"},
            "labels": [{"name": "external"}],
            "created_at": "2026-11-23T00:00:00Z",
        },
        {
            "number": 107,
            "draft": False,
            "user": {"login": "ext-dev", "type": "User"},
            "labels": [{"name": "external"}],
            "created_at": "2026-07-01T00:00:00Z",
        },
    ]
    assert collector.DEFAULT_MIN_AGE_DAYS == 0
    assert collector.DEFAULT_STALE_AGE_DAYS == 14
    assert collector.DEFAULT_MAX_AGE_DAYS == 100
    assert collector.classify_pr_bucket(0) == "New PR"
    assert collector.classify_pr_bucket(13) == "New PR"
    assert collector.classify_pr_bucket(14) == "Stale PR"
    assert collector.classify_pr_bucket(100) == "Stale PR"

    matched_default = collector.filter_stale_candidates(pulls, now, tz)
    assert [p["number"] for p in matched_default] == [100, 104, 105, 106]
    matched_5d = collector.filter_stale_candidates(pulls, now, tz, min_age_days=5)
    assert [p["number"] for p in matched_5d] == [100, 104, 105]
    matched = collector.filter_stale_candidates(pulls, now, tz, min_age_days=7)
    assert [p["number"] for p in matched] == [100, 104]
    ext_only = collector.filter_stale_candidates(
        pulls, now, tz, min_age_days=7, exclude_quad=True
    )
    assert [p["number"] for p in ext_only] == [100]
    assert collector.fmt_date(now, tz) == "2026-11-26"

    prev = _make_sample_snap("2026-11-25", status="Old")
    curr = _make_sample_snap("2026-11-26", status="Old")
    collector.apply_day_over_day_diff(curr["rows"], prev)
    assert curr["rows"][0]["daily_change"] == "Unchanged"
    curr["rows"][0]["last_action_on"] = "Nov 26, 2026"
    collector.apply_day_over_day_diff(curr["rows"], prev)
    assert curr["rows"][0]["daily_change"] == "Status Updated"


def test_write_workbook_valid_openxml(tmp_path: Path):
    prev = _make_sample_snap("2026-11-25")
    curr = _make_sample_snap("2026-11-26")
    s1, r1 = collector.build_snapshot_sheet(curr, selected=True)
    s2 = collector.build_summary_sheet(curr, [prev, curr])
    s3, r3 = collector.build_diff_sheet(curr, prev)
    s4, r4 = collector.build_all_combined_sheet([prev, curr])

    out = tmp_path / "tracker.xlsx"
    collector.write_workbook(
        out,
        [
            ("Latest Report", s1, r1),
            ("Summary & Reviewer Queue", s2, None),
            ("Day-over-Day Changes", s3, r3),
            ("All Days Combined", s4, r4),
        ],
    )
    with zipfile.ZipFile(out, "r") as zf:
        assert zf.testzip() is None
        for member in zf.namelist():
            ET.fromstring(zf.read(member))
        latest_xml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
        combined_xml = zf.read("xl/worksheets/sheet4.xml").decode("utf-8")
        for removed_col in (
            "Daily Change",
            "Base Branch",
            "Days Open",
            "Days Inactive",
            "Commits / Diff",
            "Conflicts",
        ):
            assert f">{removed_col}<" not in latest_xml
            assert f">{removed_col}<" not in combined_xml
        for kept_col in (
            "PR &amp; Author",
            "Title &amp; Description",
            "Status",
            "Required Checks",
            "Next Owner",
            "Reviewer-1",
            "Reviewer-2",
        ):
            assert f">{kept_col}<" in latest_xml
        for replaced_col in ("Approved By", "Pending Reviewers", "Detailed Status"):
            assert f">{replaced_col}<" not in latest_xml


def test_reviewer_slots_and_required_failed_checks():
    row = {
        "base_branch": "develop",
        "approved_list": ["@Alice A"],
        "changes_req_list": ["@Bob B", "@Alice A"],
        "pending_list": ["@Bob B", "@Carol C"],
        "ci_summary": {
            "failed_names": [
                "Cloud Docs PR Reminder",
                "PR-validation (hpc-toolkit-dev)",
                "pre-commit",
            ]
        },
    }
    slots = collector.reviewer_slots(row)
    assert slots == [
        ("Alice A", "Approved"),
        ("Bob B", "Changes / comments"),
        ("Carol C", "Pending review"),
    ]
    assert collector.reviewer_cell(slots, 0) == "Name: Alice A\nStatus: Approved"
    assert collector.reviewer_cell(slots, 1) == (
        "Name: Bob B\nStatus: Changes / comments\n(+1 more reviewer)"
    )
    assert collector.reviewer_cell([], 0) == "-"
    # Older snapshots only carry comma-joined strings.
    legacy = {"approvals": "@Dan D, @Eve E", "changes_requested": "-", "pending_reviewers": "-"}
    assert collector.reviewer_slots(legacy) == [("Dan D", "Approved"), ("Eve E", "Approved")]

    assert collector.required_failed_checks(row) == [
        "PR-validation (hpc-toolkit-dev)",
        "pre-commit",
    ]
    assert collector.required_failed_checks(row, {"develop": ["pre-commit"]}) == ["pre-commit"]
    assert collector.required_failed_checks({"required_failed": ["x"]}) == ["x"]
    assert collector.strip_ci_tail("Awaiting review. CI checks: 2 failed (a, b).") == "Awaiting review."

    sheet_xml, _ = collector.build_snapshot_sheet(
        {"date": "2026-12-09", "rows": [{**row, "pr_id": "#1", "author": "dev", "title": "T", "status": "S"}]}
    )
    assert "Name: Alice A\nStatus: Approved" in sheet_xml
    assert "2 required failed:\nPR-validation (hpc-toolkit-dev)\npre-commit" in sheet_xml
    assert "#1 - dev" in sheet_xml


def test_security_and_text_helpers():
    assert brd.parse_cvss_score({"database_specific": {"severity": "MODERATE"}}) == (
        "Medium",
        None,
    )
    assert brd.parse_cvss_score({"severity": [{"score": "9.8"}]}) == ("Critical", 9.8)
    fixed = brd.extract_fixed_version(
        {
            "affected": [
                {
                    "package": {"name": "ansible-core"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.19.11"}]}],
                }
            ]
        },
        "ansible-core",
    )
    assert fixed == "2.19.11"
    cleaned = brd.clean_text(
        "<!-- hidden -->\nHello world\n\n### Submission Checklist\n- item",
        strip_checklist=True,
    )
    assert cleaned == "Hello world"
    sanitized = brd.sanitize_snapshots(
        [
            {
                "source": "Manual Report (Alice)",
                "rows": [
                    {"number": 1, "days_open": 3},
                    {"number": 2, "days_open": 5},
                    {"number": 3, "days_open": 12},
                ],
            }
        ]
    )
    assert sanitized[0]["source"] == "Team Baseline Report"
    assert [r["number"] for r in sanitized[0]["rows"]] == [2, 3]
    assert (
        brd._fmt_check_duration("2026-11-16T12:18:21Z", "2026-11-16T12:25:26Z")
        == "7m 5s"
    )
    assert (
        brd._fmt_check_description(
            "failed", "completed", "failure", "7m 5s", None
        )
        == "Failed in 7m 5s"
    )
    assert (
        brd._fmt_check_description(
            "neutral",
            "completed",
            "neutral",
            "",
            {"title": "Summary", "summary": "Changed files did not match file filter"},
        )
        == "Neutral — Changed files did not match file filter"
    )


def test_build_reports_dashboard_and_pages_stage(tmp_path: Path):
    history_dir = tmp_path / "history"
    cache_dir = tmp_path / "reports_cache"
    history_dir.mkdir(parents=True)
    cache_dir.mkdir(parents=True)

    snap = _make_sample_snap("2026-11-26")
    (history_dir / "2026-11-26.json").write_text(json.dumps(snap), encoding="utf-8")
    (cache_dir / "security_snapshot.json").write_text(
        json.dumps(_make_sample_security()), encoding="utf-8"
    )
    (cache_dir / "newest_prs.json").write_text(
        json.dumps({"generated_at": "Nov 27, 2026", "date": "2026-11-27", "rows": []}),
        encoding="utf-8",
    )
    (cache_dir / "pr_deep_details.json").write_text(
        json.dumps(
            {
                "6493": {
                    "review_comments": [
                        {
                            "id": 1,
                            "review_id": 10,
                            "author": "Adarsh Kullachi",
                            "path": "docs/ofe.md",
                            "line": 12,
                            "date": "2026-11-20",
                            "body": "Please rebase onto develop.",
                            "url": "https://github.com/GoogleCloudPlatform/cluster-toolkit/pull/6493#discussion_r1",
                        }
                    ],
                    "comments": [],
                    "gemini_comments": [],
                    "reviews": [],
                    "commits": [],
                    "files": [],
                    "base_branch": "develop",
                    "checks": {
                        "total": 3,
                        "passed": 1,
                        "failed": 2,
                        "pending": 0,
                        "neutral": 0,
                        "failed_names": [
                            "Cloud Docs PR Reminder",
                            "PR-validation (hpc-toolkit-dev)",
                        ],
                        "runs": [
                            {
                                "name": "Cloud Docs PR Reminder",
                                "app": "GitHub Actions",
                                "bucket": "failed",
                                "status": "completed",
                                "conclusion": "failure",
                            },
                            {
                                "name": "PR-validation (hpc-toolkit-dev)",
                                "app": "Google Cloud Build",
                                "bucket": "failed",
                                "status": "completed",
                                "conclusion": "failure",
                            },
                            {
                                "name": "pre-commit",
                                "app": "GitHub Actions",
                                "bucket": "passed",
                                "status": "completed",
                                "conclusion": "success",
                            },
                        ],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    (cache_dir / "gemini_verify.json").write_text(
        json.dumps(
            {
                "6493": {
                    "gemini_state": "unreviewed_commits",
                    "rebased_after_gemini": False,
                    "verdict": "Auto-Verified · Action Required",
                    "verdict_code": "action_required",
                    "score": 52,
                    "summary": "Author pushed 2 new author commits since Gemini review.",
                    "head_sha": "e6b25c1",
                    "head_date": "2026-11-26",
                    "last_gemini_sha": "601d815",
                    "last_gemini_date": "2026-10-15",
                    "gemini_reviews_count": 1,
                    "gemini_inline_count": 2,
                    "unreviewed_commits_count": 2,
                    "merge_sync_commits_count": 1,
                    "unreviewed_commits": [],
                    "unreviewed_files_count": 2,
                    "unreviewed_files": [],
                    "unreviewed_additions": 20,
                    "unreviewed_deletions": 5,
                    "diff_source": "2 author commit(s) (1 branch-sync merge excluded)",
                    "cla_passed": True,
                    "live_ci": {"total": 1, "passed": 1, "pending": 0, "real_failed": 0, "policy_failed": 0, "has_conflicts": True},
                    "gates": {
                        "security": {"status": "pass", "note": "Clean"},
                        "quality": {"status": "pass", "note": "Clean"},
                        "feedback": {"status": "pass", "note": "1/1 updated"},
                        "ci_merge": {"status": "fail", "note": "Merge conflicts"},
                    },
                    "findings": [],
                    "verified_at": "2026-11-26 16:10 UTC+05:30",
                }
            }
        ),
        encoding="utf-8",
    )

    summary_md = tmp_path / "step_summary.md"
    out_html = brd.build_reports_dashboard(
        tmp_path,
        excel_url="./stale_pr_master_tracker.xlsx",
        refresh_live=False,
        github_summary_path=summary_md,
    )
    html = out_html.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html
    assert "no-cache, no-store, must-revalidate" in html
    assert brd.PLACEHOLDER not in html
    assert "New (&lt;14d) · Stale (14–100d)" in html
    assert 'id="prBucketSeg"' in html
    assert "PR &amp; Author" in html
    assert "Title &amp; Description" in html
    assert ">Reviewer-1<" in html
    assert ">Reviewer-2<" in html
    assert "Status &amp; Description" not in html
    assert "homeReportCards" not in html
    assert "prTypeSegHtml" in html
    assert "csSevSeg" not in html
    assert "toggleCsSev" in html
    assert "onclick: 'openAttentionDrawer()'" in html
    assert "function getAttentionItems()" in html
    assert "${totH} incl. closed · ${CS.main_open_count} on main" in html
    assert "'Overall Alerts', val: alerts.length" in html
    assert "label: 'Security Vulnerabilities', val: csA.length" in html
    assert "CS.fixed_count || 0} fixed</span>" not in html
    assert "Daily (All Days) · 5:00 PM UTC+05:30" in html
    assert "Enhanced PR Status Description" in html
    assert "Download Excel ↓" in html
    assert "Gemini / Auto-Verify" not in html
    assert "Dashboard Auto-Verification Report" not in html
    assert "Required Checks" in html
    assert "PR Checks (Live CI)" not in html
    assert 'id="prCiSeg"' not in html
    assert 'id="toggleAllChecksBtn"' not in html
    assert "CI Check Failures" not in html
    assert "Some checks were not successful" in html
    assert "Age / Idle" not in html
    assert "PR Lifecycle Progress" not in html
    assert 'id="prDateField"' not in html
    assert 'id="prDatePresets"' not in html
    assert 'id="topSnapSelect"' not in html
    assert 'id="csDateMode"' not in html
    assert 'id="csDatePresets"' not in html
    assert 'id="topCsDateSelect"' not in html
    assert 'id="vulnDateMode"' not in html
    assert 'id="vulnDatePresets"' not in html
    assert 'id="topVulnDateSelect"' not in html

    match = re.search(r"const DATA = (\{.*?\});\n", html)
    assert match is not None
    embedded = json.loads(match.group(1).replace("<\\/", "</"))
    assert len(embedded["snapshots"]) == 1
    assert embedded["excelUrl"] == "./stale_pr_master_tracker.xlsx"
    assert embedded["security"]["code_scanning"]["open_count"] == 1
    assert len(embedded["security"]["code_scanning"]["all_alerts"]) == 2
    assert embedded["prDetails"]["6493"]["review_comments"][0]["path"] == "docs/ofe.md"
    ck6493 = embedded["prDetails"]["6493"]["checks"]
    assert ck6493["required_total"] == 2
    assert ck6493["required_failed"] == 1
    assert ck6493["required_failed_names"] == ["PR-validation (hpc-toolkit-dev)"]
    assert ck6493["runs"][0]["name"] == "PR-validation (hpc-toolkit-dev)"
    assert ck6493["runs"][0]["required"] is True
    assert any(r["name"] == "Cloud Docs PR Reminder" and r["required"] is False for r in ck6493["runs"])
    assert embedded["geminiVerify"]["6493"]["verdict_code"] == "action_required"
    summary_text = summary_md.read_text(encoding="utf-8")
    assert "Unified Cluster Toolkit Reports Summary" in summary_text
    assert "| New PRs (< 14d) |" in summary_text
    assert "| Stale PRs (14–100d) |" in summary_text
    assert "| Security Vulnerabilities (SBOM + OSV) | 1 |" in summary_text
    assert "Gemini Bot Coverage & Dashboard Auto-Verification" not in summary_text

    xlsx = tmp_path / "stale_pr_master_tracker.xlsx"
    xlsx.write_bytes(b"PK")
    chat_txt = tmp_path / "stale_pr_chat_alert_latest.txt"
    chat_txt.write_text("Daily report", encoding="utf-8")
    stage = tmp_path / "pages_stage"
    staged = pages.stage_pages_directory(stage, out_html, xlsx, chat_txt)
    assert staged == [
        "index.html",
        ".nojekyll",
        "stale_pr_master_tracker.xlsx",
        "stale_pr_chat_alert_latest.txt",
    ]
    assert (stage / "index.html").exists()
    assert (stage / ".nojekyll").exists()
    assert (stage / "stale_pr_chat_alert_latest.txt").exists()


def test_gemini_auto_verify_detects_unreviewed_and_excludes_merge_noise():
    tz = ZoneInfo("Asia/Kolkata")
    pr = {
        "number": 7001,
        "user": {"login": "ext-dev"},
        "head": {"sha": "ccc3333"},
        "base": {"ref": "develop"},
        "mergeable": True,
        "mergeable_state": "clean",
    }
    commits = [
        {
            "sha": "aaa1111",
            "parents": [{"sha": "0000000"}],
            "author": {"login": "ext-dev"},
            "commit": {
                "message": "feat(mod): initial implementation",
                "committer": {"date": "2026-11-10T10:00:00Z"},
            },
            "html_url": "https://github.com/org/repo/commit/aaa1111",
        },
        {
            "sha": "bbb2222",
            "parents": [{"sha": "aaa1111"}, {"sha": "9999999"}],
            "author": {"login": "ext-dev"},
            "commit": {
                "message": "Merge branch 'develop' into feat/mod",
                "committer": {"date": "2026-11-20T10:00:00Z"},
            },
            "html_url": "https://github.com/org/repo/commit/bbb2222",
        },
        {
            "sha": "ccc3333",
            "parents": [{"sha": "bbb2222"}],
            "author": {"login": "ext-dev"},
            "commit": {
                "message": "fix(mod): tighten variable and address review",
                "committer": {"date": "2026-11-25T10:00:00Z"},
            },
            "html_url": "https://github.com/org/repo/commit/ccc3333",
        },
    ]
    reviews = [
        {
            "user": {"login": "gemini-code-assist[bot]"},
            "submitted_at": "2026-11-10T10:05:00Z",
            "commit_id": "aaa1111",
        }
    ]
    # Simulate GitHub mutating `commit_id` to HEAD while `original_commit_id` stays immutable.
    inline = [
        {
            "user": {"login": "gemini-code-assist[bot]"},
            "created_at": "2026-11-10T10:05:00Z",
            "commit_id": "ccc3333",
            "original_commit_id": "aaa1111",
            "path": "modules/example/variables.tf",
        },
        {
            "user": {"login": "gemini-code-assist[bot]"},
            "created_at": "2026-11-10T10:05:00Z",
            "commit_id": "ccc3333",
            "original_commit_id": "aaa1111",
            "path": "modules/example/README.md",
        },
    ]
    pr_files = [
        {"filename": "modules/example/variables.tf"},
        {"filename": "modules/example/README.md"},
    ]
    commit_diffs = {
        "ccc3333": {
            "files": [
                {
                    "filename": "modules/example/variables.tf",
                    "status": "modified",
                    "additions": 4,
                    "deletions": 1,
                    "patch": '@@ -1,2 +1,5 @@\n+variable "extra_flag" {\n+  type = string\n+}\n',
                },
                {
                    "filename": "unrelated/develop_only_file.sh",
                    "status": "modified",
                    "additions": 1,
                    "deletions": 0,
                    "patch": "@@ -1,1 +1,2 @@\n+chmod 777 /tmp/foo\n",
                },
            ]
        }
    }
    checks = {
        "total": 2,
        "passed": 1,
        "failed": 1,
        "pending": 0,
        "failed_names": ["multi-approvers / multi-approvers"],
        "runs": [
            {"name": "cla/google", "bucket": "passed"},
            {"name": "multi-approvers / multi-approvers", "bucket": "failed"},
        ],
    }

    res = gav.evaluate_pr_verification(
        repo="GoogleCloudPlatform/cluster-toolkit",
        pr=pr,
        commits_raw=commits,
        reviews_raw=reviews,
        inline_raw=inline,
        pr_files_raw=pr_files,
        checks=checks,
        tz=tz,
        fetch_commit_fn=lambda sha: commit_diffs.get(sha, {}),
    )
    assert res["gemini_state"] == "unreviewed_commits"
    assert res["unreviewed_commits_count"] == 1
    assert res["merge_sync_commits_count"] == 1
    assert res["unreviewed_files_count"] == 1
    assert res["gates"]["security"]["status"] == "pass"
    assert res["gates"]["quality"]["status"] == "warn"
    assert res["gates"]["ci_merge"]["status"] == "warn"
    assert res["gates"]["feedback"]["gemini_addressed"] == [
        "modules/example/variables.tf"
    ]
    assert res["gates"]["feedback"]["gemini_untouched"] == ["modules/example/README.md"]
    assert res["verdict_code"] == "needs_attention"

    # Up-to-date case when Gemini reviewed HEAD commit directly
    reviews_uptodate = [
        {
            "user": {"login": "gemini-code-assist[bot]"},
            "submitted_at": "2026-11-25T10:10:00Z",
            "commit_id": "ccc3333",
        }
    ]
    res_ok = gav.evaluate_pr_verification(
        repo="GoogleCloudPlatform/cluster-toolkit",
        pr=pr,
        commits_raw=commits,
        reviews_raw=reviews_uptodate,
        inline_raw=inline,
        pr_files_raw=pr_files,
        checks={"total": 1, "passed": 1, "failed": 0, "pending": 0, "failed_names": [], "runs": []},
        tz=tz,
    )
    assert res_ok["gemini_state"] == "up_to_date"
    assert res_ok["verdict_code"] == "gemini_ok"
    assert res_ok["score"] == 100
    assert res_ok["unreviewed_commits_count"] == 0


def test_verify_ghsa_for_package_matches_dependabot_scope():
    # Go subpackage advisory should not match parent module SBOM entry
    subpkg_adv = {
        "type": "reviewed",
        "severity": "high",
        "withdrawn_at": None,
        "vulnerabilities": [
            {
                "package": {
                    "ecosystem": "go",
                    "name": "github.com/klauspost/compress/zstd",
                },
                "first_patched_version": "1.20.2",
            }
        ],
    }
    ok, sev, fix = brd.verify_ghsa_for_package(
        subpkg_adv, "Go", "github.com/klauspost/compress"
    )
    assert ok is False
    assert sev is None and fix is None

    # Exact PyPI reviewed advisory returns GitHub's authoritative severity and patched version
    pypi_adv = {
        "type": "reviewed",
        "severity": "low",
        "withdrawn_at": None,
        "vulnerabilities": [
            {
                "package": {"ecosystem": "pip", "name": "ansible-core"},
                "first_patched_version": "2.16.14rc1",
            }
        ],
    }
    ok2, sev2, fix2 = brd.verify_ghsa_for_package(pypi_adv, "PyPI", "ansible_core")
    assert ok2 is True
    assert sev2 == "Low"
    assert fix2 == "2.16.14rc1"

    # Withdrawn and unreviewed advisories are skipped
    assert brd.verify_ghsa_for_package({**pypi_adv, "withdrawn_at": "2026-12-01T00:00:00Z"}, "PyPI", "ansible-core")[0] is False
    assert brd.verify_ghsa_for_package({**pypi_adv, "type": "unreviewed"}, "PyPI", "ansible-core")[0] is False


def _published_html(payload: dict) -> str:
    body = json.dumps(payload, separators=(",", ":")).replace("</", "<\\/")
    return f"<html><script>\n    const DATA = {body};\n    const X = 1;\n</script></html>\n"


def test_shared_state_parse_and_merge_history(tmp_path: Path):
    payload = {
        "snapshots": [
            {"date": "2026-12-05", "generated_epoch": 100, "rows": [{"number": 1}]},
            {"date": "2026-12-06", "generated_epoch": 300, "rows": [{"number": 2}]},
            {"date": "2026-12-07", "generated_epoch": 50, "rows": [{"number": 3}]},
            {"date": "../evil", "generated_epoch": 999, "rows": []},
        ],
        "security": {"code_scanning": {"open_count": 10}},
    }
    parsed = shared_state.parse_published_state(_published_html(payload))
    assert [s["date"] for s in parsed["snapshots"]][:3] == [
        "2026-12-05",
        "2026-12-06",
        "2026-12-07",
    ]
    try:
        shared_state.parse_published_state("<html>no payload</html>")
    except shared_state.SharedStateError:
        pass
    else:
        raise AssertionError("expected SharedStateError")

    hist = tmp_path / "history"
    hist.mkdir()
    # Local copy lacks 12-05, has an older 12-06 and a newer 12-07.
    (hist / "2026-12-06.json").write_text(
        json.dumps({"date": "2026-12-06", "generated_epoch": 200, "rows": []}),
        encoding="utf-8",
    )
    (hist / "2026-12-07.json").write_text(
        json.dumps({"date": "2026-12-07", "generated_epoch": 500, "rows": [{"number": 9}]}),
        encoding="utf-8",
    )
    written = shared_state.merge_history(hist, parsed["snapshots"])
    assert written == ["2026-12-05", "2026-12-06"]
    assert sorted(p.name for p in hist.iterdir()) == [
        "2026-12-05.json",
        "2026-12-06.json",
        "2026-12-07.json",
    ]
    kept = json.loads((hist / "2026-12-07.json").read_text(encoding="utf-8"))
    assert kept["rows"] == [{"number": 9}]
    replaced = json.loads((hist / "2026-12-06.json").read_text(encoding="utf-8"))
    assert replaced["generated_epoch"] == 300


def test_shared_state_merge_security_keeps_freshest_code_scanning(tmp_path: Path):
    cache = tmp_path / "reports_cache"
    published = {
        "code_scanning": {"open_count": 10, "fetched_at": "2026-12-09 11:32 UTC"},
        "vulnerabilities": {"open_count": 1},
    }
    # No local cache yet: published data is adopted as-is.
    assert shared_state.merge_security(cache, published) is True
    path = cache / "security_snapshot.json"
    assert json.loads(path.read_text(encoding="utf-8"))["code_scanning"]["open_count"] == 10

    # Local cache only knows an older analysis time and has its own vulnerabilities.
    path.write_text(
        json.dumps(
            {
                "code_scanning": {"open_count": 11, "latest_analysis_at": "2026-12-03 04:57 UTC"},
                "vulnerabilities": {"open_count": 7},
            }
        ),
        encoding="utf-8",
    )
    assert shared_state.merge_security(cache, published) is True
    merged = json.loads(path.read_text(encoding="utf-8"))
    assert merged["code_scanning"]["open_count"] == 10
    assert merged["vulnerabilities"]["open_count"] == 7

    # Published data that is older than the local copy is ignored.
    stale = {"code_scanning": {"open_count": 99, "fetched_at": "2026-12-01 00:00 UTC"}}
    assert shared_state.merge_security(cache, stale) is False
    assert json.loads(path.read_text(encoding="utf-8"))["code_scanning"]["open_count"] == 10
    assert shared_state.merge_security(cache, {"vulnerabilities": {}}) is False


def test_shared_state_pull_from_published_branch(tmp_path: Path):
    import subprocess

    site = tmp_path / "site"
    site.mkdir()

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(site), *args], check=True, capture_output=True)

    git("init", "-b", "gh-pages")
    git("config", "user.name", "test")
    git("config", "user.email", "test@example.com")
    payload = {
        "snapshots": [{"date": "2026-12-05", "generated_epoch": 100, "rows": []}],
        "security": {
            "code_scanning": {"open_count": 10, "fetched_at": "2026-12-09 11:32 UTC"}
        },
    }
    (site / "index.html").write_text(_published_html(payload), encoding="utf-8")
    git("add", "-A")
    git("commit", "-m", "publish")

    out = tmp_path / "out"
    result = shared_state.pull_shared_state(out, str(site))
    assert result == {
        "published": True,
        "history_dates_merged": ["2026-12-05"],
        "code_scanning_adopted": True,
        "codeql_develop_adopted": False,
    }
    assert (out / "history" / "2026-12-05.json").exists()
    assert (out / "reports_cache" / "security_snapshot.json").exists()

    # A branch that was never published is not an error.
    assert shared_state.fetch_published_state(str(site), branch="not-published") is None


def _sarif_run(lang: str, results: list[dict], rules_in_extension: bool = False) -> dict:
    rules = [
        {
            "id": "js/xss-through-dom",
            "shortDescription": {"text": "DOM text reinterpreted as HTML"},
            "fullDescription": {"text": "Reinterpreting text as HTML is unsafe."},
            "properties": {
                "security-severity": "7.8",
                "tags": ["security", "external/cwe/cwe-079"],
            },
        },
        {
            "id": "py/unused-import",
            "shortDescription": {"text": "Unused import"},
            "defaultConfiguration": {"level": "note"},
            "properties": {"problem.severity": "recommendation"},
        },
    ]
    tool: dict = {"driver": {"name": "CodeQL", "rules": [] if rules_in_extension else rules}}
    if rules_in_extension:
        tool["extensions"] = [{"name": "codeql/pack", "rules": rules}]
    return {
        "tool": tool,
        "automationDetails": {"id": f"/language:{lang}/"},
        "results": results,
    }


def _sarif_result(rule_id: str, path: str, start: int, end: int | None = None, **extra) -> dict:
    region: dict = {"startLine": start}
    if end:
        region["endLine"] = end
    return {
        "ruleId": rule_id,
        "message": {"text": f"{rule_id} finding"},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": path}, "region": region}}
        ],
        "partialFingerprints": {"primaryLocationLineHash": f"{path}:{start}"},
        **extra,
    }


def _sample_sarif_docs() -> list[dict]:
    js = _sarif_run(
        "javascript",
        [
            _sarif_result("js/xss-through-dom", "community/front-end/ofe/a.js", 10, 12),
            _sarif_result(
                "js/xss-through-dom",
                "community/front-end/ofe/b.js",
                5,
                suppressions=[{"kind": "inSource", "status": "accepted"}],
            ),
        ],
        rules_in_extension=True,
    )
    py = _sarif_run("python", [_sarif_result("py/unused-import", "tools/x.py", 3)])
    return [
        {"runs": [js]},
        {"runs": [py]},
        {"runs": [_sarif_run("go", [])]},
        {"runs": [_sarif_run("actions", [])]},
    ]


def test_codeql_develop_scan_parses_sarif():
    now = dt.datetime(2026, 12, 16, 20, 0, tzinfo=dt.timezone.utc)
    summary = codeql_develop_scan.build_scan_summary(
        _sample_sarif_docs(), "org/repo", "abc1234def", now_utc=now
    )
    assert summary is not None
    assert summary["branch"] == "develop"
    assert summary["scanned_at"] == "2026-12-16 20:00 UTC"
    assert summary["scanned_date"] == "2026-12-17"  # UTC+05:30
    assert summary["languages"] == ["actions", "go", "javascript", "python"]
    # The suppressed result is skipped.
    assert summary["open_count"] == 2
    high, low = summary["alerts"]
    assert high["severity"] == "High"  # rule found in a pack extension
    assert high["cwes"] == ["CWE-079"]
    assert high["line"] == "L10-12"
    assert high["area"] == "OFE Web UI"
    assert high["url"] == (
        "https://github.com/org/repo/blob/abc1234def/community/front-end/ofe/a.js#L10-L12"
    )
    assert low["severity"] == "Low"
    assert low["rule_name"] == "Unused import"
    # No history yet: first_seen stays blank instead of claiming "today".
    assert {a["first_seen"] for a in summary["alerts"]} == {""}


def test_codeql_develop_scan_first_seen_and_missing_language(tmp_path: Path):
    docs = _sample_sarif_docs()
    day1 = dt.datetime(2026, 12, 16, 12, 0, tzinfo=dt.timezone.utc)
    day2 = dt.datetime(2026, 12, 18, 12, 0, tzinfo=dt.timezone.utc)
    first = codeql_develop_scan.build_scan_summary(docs, "org/repo", "sha1", now_utc=day1)
    assert first is not None
    first["alerts"][0]["first_seen"] = "2026-12-10"
    docs[1]["runs"][0]["results"].append(_sarif_result("py/unused-import", "tools/y.py", 8))
    second = codeql_develop_scan.build_scan_summary(
        docs, "org/repo", "sha2", previous=first, now_utc=day2
    )
    assert second is not None
    seen = {a["file"]: a["first_seen"] for a in second["alerts"]}
    assert seen["community/front-end/ofe/a.js"] == "2026-12-10"  # carried over
    assert seen["tools/x.py"] == ""  # carried over (baseline)
    assert seen["tools/y.py"] == "2026-12-18"  # new since the last scan

    # A missing language (failed matrix leg) writes nothing and keeps the old file.
    out = tmp_path / "codeql_develop.json"
    out.write_text(json.dumps(first), encoding="utf-8")
    sarif_dir = tmp_path / "sarif"
    sarif_dir.mkdir()
    (sarif_dir / "javascript.sarif").write_text(json.dumps(docs[0]), encoding="utf-8")
    assert codeql_develop_scan.main(
        ["--sarif-dir", str(sarif_dir), "--commit", "sha3", "--output", str(out)]
    ) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["commit_sha"] == "sha1"
    for i, doc in enumerate(docs[1:]):
        (sarif_dir / f"run{i}.sarif").write_text(json.dumps(doc), encoding="utf-8")
    assert codeql_develop_scan.main(
        ["--sarif-dir", str(sarif_dir), "--commit", "sha3", "--output", str(out)]
    ) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["commit_sha"] == "sha3"


def test_shared_state_merge_codeql_develop_keeps_newest(tmp_path: Path):
    cache = tmp_path / "reports_cache"
    newer = {"scanned_at": "2026-12-16 20:00 UTC", "open_count": 2, "alerts": []}
    older = {"scanned_at": "2026-12-15 20:00 UTC", "open_count": 9, "alerts": []}
    assert shared_state.merge_codeql_develop(cache, None) is False
    assert shared_state.merge_codeql_develop(cache, {"open_count": 1}) is False
    assert shared_state.merge_codeql_develop(cache, newer) is True
    assert shared_state.merge_codeql_develop(cache, older) is False
    saved = json.loads((cache / "codeql_develop.json").read_text(encoding="utf-8"))
    assert saved["open_count"] == 2


def test_dashboard_template_has_develop_scan_ui():
    tpl = (Path(__file__).resolve().parent / "reports_dashboard_template.html").read_text(
        encoding="utf-8"
    )
    assert "DATA.codeqlDevelop" in tpl
    assert "mergeDevelopScan" in tpl
    assert "csDevScanBadge" in tpl
    assert "develop scan finding" in tpl
    assert "develop_dismissed_on_github" in tpl
    assert "csDevSection" in tpl
    assert "CS.alerts = mainOpen;" in tpl
