# Cluster Toolkit Unified Reports Dashboard

Automates the daily (Monday–Sunday, all 7 days, 5:00 PM Asia/Kolkata / 11:30 UTC)
**Cluster Toolkit Reports** suite for `GoogleCloudPlatform/cluster-toolkit`
using only the Python 3 standard library (zero third-party dependencies).

## Included Reports

1. **Overview** — Cross-report KPIs and single-click navigation across PR triage,
   Code Scanning, and Security Vulnerabilities.
2. **External PRs (`New < 14d` & `Stale 14–100d`)** — Tracks open non-draft
   external PRs classified into **New PRs** (`< 14 days`) and **Stale PRs**
   (`14–100 days`), showing only failed **Required** checks in the main table
   column, full paginated CI check runs with `Required` labels inside each PR's
   drawer, standardized `YYYY-MM-DD` dates with a compact calendar picker,
   grouped Daily Chat Alert, streamlined 11-column multi-sheet Excel tracker
   (`.xlsx`) with dedicated `New PRs (Under 14d)` and `Stale PRs (14-100d)` tabs
   plus a one-click `Download Excel` button, and a 5-tab **Deep PR Inspector**.
3. **Code Scanning Alerts (CodeQL)** — Full historical alert reconstruction
   (open, fixed, and dismissed timestamps) with a compact calendar picker
   showing the exact alerts open on any chosen day. `main` comes from GitHub
   Code Scanning, which scans every merge to `main`. GitHub does not scan
   `develop`, so the scheduled workflow runs its own CodeQL scan of upstream
   `develop` each day (`codeql_develop_scan.py`, results never uploaded to
   GitHub). Those findings are shown with a `develop` branch tag and the scan
   date. If a scan fails, the previous scan is kept.
4. **Security Vulnerabilities (SBOM + OSV.dev)** — Dependency-graph SBOM queried
   against OSV.dev, deduplicated across CVE/GHSA/GO aliases with package upgrade
   targets, published repository advisories, and compact calendar date lookup.

## What It Fetches (Read-Only APIs)

- `GET /repos/{owner}/{repo}/pulls?state=open` — Open external PRs (5+ days old).
- `GET /repos/{owner}/{repo}/pulls/{number}` — Merge/conflict state, branch, diff stats.
- `GET /repos/{owner}/{repo}/pulls/{number}/reviews` — Human and bot review history.
- `GET /repos/{owner}/{repo}/pulls/{number}/comments` — Inline code-review comment threads.
- `GET /repos/{owner}/{repo}/issues/{number}/comments` — PR conversation comments.
- `GET /repos/{owner}/{repo}/pulls/{number}/commits` and `/files` — Commits and PR changed files.
- `GET /repos/{owner}/{repo}/commits/{sha}/check-runs` and `/status` — Complete paginated CI check-run and commit-status test results.
- `GET /repos/{owner}/{repo}/code-scanning/alerts` and `/analyses` — Full CodeQL alert lifecycle.
- `GET /repos/{owner}/{repo}/dependency-graph/sbom` and `/security-advisories` — SBOM packages and repo advisories.
- `POST https://api.osv.dev/v1/querybatch` and `GET https://api.osv.dev/v1/vulns/{id}` — OSV vulnerability metadata.

## Outputs Generated

- `reports_dashboard.html` — Self-contained interactive HTML dashboard (Executive Light and Dark themes).
- `stale_pr_master_tracker.xlsx` — Multi-sheet Excel workbook (`Latest Report` 11-column view with `Reviewer-1` / `Reviewer-2`, `Summary & Reviewer Queue`, `Day-over-Day Changes`, `All Days Combined`, plus rolling daily tabs).
- `daily/stale_pr_report_YYYY-MM-DD.xlsx` — Standalone daily Excel report.
- `daily/stale_pr_chat_alert_YYYY-MM-DD.txt` and `stale_pr_chat_alert_latest.txt` — Ready-to-post daily text report / team chat summary.
- `history/YYYY-MM-DD.json` and `reports_cache/*.json` — Daily snapshots, CI/comment details, and security caches.

## Permissions Required

| Component | Permission / Secret | Required? | Purpose |
| --- | --- | --- | --- |
| GitHub Actions `GITHUB_TOKEN` | `contents: read`, `pull-requests: read`, `issues: read`, `checks: read`, `security-events: read` | Automatic | Strictly read-only access to PRs, comments, checks, SBOM, and CodeQL history |
| Local CLI run | `GITHUB_TOKEN` (optional) | Optional | Raises API quota to 5,000 req/hr and enables Code Scanning reads |
| Google Chat Alert | `GCHAT_WEBHOOK_URL` repo secret | Optional | Auto-posts the 5:00 PM summary into a Google Chat space |
| Shared Sheet Link | `STALE_PR_SHEET_URL` repo variable | Optional | Adds an `Export Sheet` link button to the dashboard header |
| Daily GitHub Pages Deploy | `REPORTS_PAGES_REMOTE` repo variable + `REPORTS_PAGES_TOKEN` repo secret | Optional | Auto-publishes the rebuilt `reports_dashboard.html` to a standalone GitHub Pages repo on every scheduled or manual run |

## Daily GitHub Actions Triggering

GitHub Actions only runs `on: schedule` (`cron: "30 11 * * *"`, every day
Monday–Sunday at 5:00 PM Asia/Kolkata) from the repository's **default branch**
(`develop` or `main`). Once merged into the default branch:

1. The workflow triggers automatically every day (Mon–Sun) at `11:30 UTC`
   (`5:00 PM Asia/Kolkata`).
2. It collects open external PRs (`New < 14d` and `Stale 14–100d`), builds the
   cleaned 11-column Excel tracker (`New PRs (Under 14d)` & `Stale PRs (14-100d)`
   tabs) and daily text report, fetches live Required status checks + CodeQL +
   SBOM/OSV CVEs, writes the GitHub Step Summary, and uploads the HTML/Excel/report
   artifacts.
3. If `REPORTS_PAGES_REMOTE` and `REPORTS_PAGES_TOKEN` are configured in
   repository Settings → Secrets and variables → Actions, the workflow also
   publishes the updated dashboard, Excel workbook (`stale_pr_master_tracker.xlsx`),
   and daily report (`stale_pr_chat_alert_latest.txt`) live to GitHub Pages
   automatically.

GitHub does not guarantee the start time of scheduled workflows; a run can
begin minutes or hours after the cron time.

## More Than One Publisher

Each publish replaces the whole Pages branch. If more than one scheduler
publishes the same site (for example this workflow plus a workstation timer),
`shared_state.py` keeps them consistent by reading the data embedded in the
already-published `index.html` before building:

- **History:** dates missing locally are added; when both sides have the same
  date, the snapshot generated later is kept. A late run therefore cannot
  remove a day another publisher recorded.
- **Code Scanning:** the copy read most recently from GitHub is kept
  (`code_scanning.fetched_at`). A publisher whose token cannot read the Code
  Scanning API reuses that copy instead of restoring older alerts.
- **develop scan:** the scan with the newest `scanned_at` is kept
  (`codeqlDevelop` in the page, `reports_cache/codeql_develop.json` locally).

If the published branch exists but cannot be read, publishing stops with an
error instead of overwriting it.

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
