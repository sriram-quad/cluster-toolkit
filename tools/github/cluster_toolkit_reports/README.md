# Cluster Toolkit Unified Reports Dashboard

Automates the weekday (Monday–Friday, 5:00 PM Asia/Kolkata / 11:30 UTC)
**Cluster Toolkit Reports** suite for `GoogleCloudPlatform/cluster-toolkit`
using only the Python 3 standard library (zero third-party dependencies).

## Included Reports

1. **Overview** — Cross-report KPIs and single-click navigation across PR triage,
   Code Scanning, and Security Vulnerabilities.
2. **External PRs (5+ Days Old)** — Tracks open non-draft external PRs that are
   5 days old or older with enhanced status descriptions, **automated Gemini
   review gap detection & 4-gate diff verification** for author commits pushed
   after `gemini-code-assist[bot]`'s last review, full paginated live CI check
   runs (GitHub Actions, Google Cloud Build, Google CLA, and commit statuses),
   standardized `YYYY-MM-DD` dates with a compact calendar picker, inline Daily
   Chat Alert, streamlined 13-column multi-sheet Excel tracker (`.xlsx`), and a
   6-tab **Deep PR Inspector** featuring Auto-Verify, all live CI tests, nested
   inline code-review comments, conversation comments, Gemini Code Assist
   suggestions, commits, and changed files.
3. **Code Scanning Alerts (CodeQL)** — Full historical alert reconstruction
   (open, fixed, and dismissed timestamps) with a compact calendar picker
   showing the exact alerts open on any chosen day.
4. **Security Vulnerabilities (SBOM + OSV.dev)** — Dependency-graph SBOM queried
   against OSV.dev, deduplicated across CVE/GHSA/GO aliases with package upgrade
   targets, published repository advisories, and compact calendar date lookup.

## What It Fetches (Read-Only APIs)

- `GET /repos/{owner}/{repo}/pulls?state=open` — Open external PRs (5+ days old).
- `GET /repos/{owner}/{repo}/pulls/{number}` — Merge/conflict state, branch, diff stats.
- `GET /repos/{owner}/{repo}/pulls/{number}/reviews` — Human and Gemini bot reviews with immutable `commit_id`.
- `GET /repos/{owner}/{repo}/pulls/{number}/comments` — Inline code-review threads and Gemini suggestions (`original_commit_id`).
- `GET /repos/{owner}/{repo}/issues/{number}/comments` — PR conversation comments.
- `GET /repos/{owner}/{repo}/pulls/{number}/commits` and `/files` — Commits and PR changed files.
- `GET /repos/{owner}/{repo}/compare/{base}...{head}` and `/commits/{sha}` — Unreviewed author commit diffs for Gemini Auto-Verification (excluding 2-parent branch-sync merges).
- `GET /repos/{owner}/{repo}/commits/{sha}/check-runs` and `/status` — Complete paginated CI check-run and commit-status test results.
- `GET /repos/{owner}/{repo}/code-scanning/alerts` and `/analyses` — Full CodeQL alert lifecycle.
- `GET /repos/{owner}/{repo}/dependency-graph/sbom` and `/security-advisories` — SBOM packages and repo advisories.
- `POST https://api.osv.dev/v1/querybatch` and `GET https://api.osv.dev/v1/vulns/{id}` — OSV vulnerability metadata.

## Outputs Generated

- `reports_dashboard.html` — Self-contained interactive HTML dashboard (Executive Light and Dark themes).
- `stale_pr_master_tracker.xlsx` — Multi-sheet Excel workbook (`Latest Report` 13-column view, `Summary & Reviewer Queue`, `Day-over-Day Changes`, `All Days Combined`, plus rolling daily tabs).
- `daily/stale_pr_report_YYYY-MM-DD.xlsx` — Standalone daily Excel report.
- `daily/stale_pr_chat_alert_YYYY-MM-DD.txt` — Ready-to-post team chat summary.
- `history/YYYY-MM-DD.json` and `reports_cache/*.json` — Daily snapshots, CI/comment details, `gemini_verify.json`, and security caches.

## Permissions Required

| Component | Permission / Secret | Required? | Purpose |
| --- | --- | --- | --- |
| GitHub Actions `GITHUB_TOKEN` | `contents: read`, `pull-requests: read`, `issues: read`, `checks: read`, `security-events: read` | Automatic | Strictly read-only access to PRs, comments, checks, SBOM, and CodeQL history |
| Local CLI run | `GITHUB_TOKEN` (optional) | Optional | Raises API quota to 5,000 req/hr and enables Code Scanning reads |
| Google Chat Alert | `GCHAT_WEBHOOK_URL` repo secret | Optional | Auto-posts the 5:00 PM summary into a Google Chat space |
| Shared Sheet Link | `STALE_PR_SHEET_URL` repo variable | Optional | Adds an `Export Sheet` link button to the dashboard header |
| Daily GitHub Pages Deploy | `REPORTS_PAGES_REMOTE` repo variable + `REPORTS_PAGES_TOKEN` repo secret | Optional | Auto-publishes the rebuilt `reports_dashboard.html` to a standalone GitHub Pages repo on every scheduled or manual run |

## Daily GitHub Actions Triggering

GitHub Actions only runs `on: schedule` (`cron: "30 11 * * 1-5"`, Monday–Friday
5:00 PM Asia/Kolkata) from the repository's **default branch** (`develop` or
`main`). Once merged into the default branch:

1. The workflow triggers automatically every weekday (Mon–Fri) at `11:30 UTC`
   (`5:00 PM Asia/Kolkata`).
2. It collects open 5d+ external PRs, runs **Gemini Auto-Verification** on any
   new non-merge author commits unreviewed by `gemini-code-assist[bot]`, fetches
   all paginated CI checks + CodeQL + SBOM/OSV CVEs, writes the GitHub Step
   Summary, and uploads the HTML/Excel artifacts.
3. If `REPORTS_PAGES_REMOTE` and `REPORTS_PAGES_TOKEN` are configured in
   repository Settings → Secrets and variables → Actions, the workflow also
   publishes the updated dashboard live to GitHub Pages automatically.

## Local Usage

```bash
# 1. Collect External PR snapshot (>= 5 days old) & multi-sheet Excel tracker
python3 tools/github/cluster_toolkit_reports/stale_pr_collector.py \
  --repo GoogleCloudPlatform/cluster-toolkit \
  --min-age-days 5 \
  --output-dir ./cluster_toolkit_reports

# 2. Build the unified interactive HTML dashboard
python3 tools/github/cluster_toolkit_reports/build_reports_dashboard.py \
  --repo GoogleCloudPlatform/cluster-toolkit \
  --output-dir ./cluster_toolkit_reports

# 3. (Optional) Publish standalone dashboard to GitHub Pages
python3 tools/github/cluster_toolkit_reports/publish_gh_pages.py \
  --output-dir ./cluster_toolkit_reports \
  --remote https://github.com/<owner>/cluster-toolkit-reports.git
```
