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

"""Share report history and Code Scanning data between scheduled publishers.

More than one scheduler can publish the same dashboard (for example a GitHub
Actions cron and a workstation timer). Each publish replaces the whole Pages
branch, so a publisher with an incomplete local history would erase days it
never saw, and a publisher that cannot read the Code Scanning API would put
older alerts back.

This module treats the published dashboard as the shared record. Before
building, a publisher reads the data embedded in the published `index.html`
and merges it into its local `history/` and `reports_cache/` directories:

  - history: dates missing locally are added; for a date both sides have, the
    snapshot generated later wins.
  - Code Scanning: the copy fetched more recently from GitHub wins.

No extra files are published; only data already present in the page is read.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

DATA_PREFIX = "const DATA = "
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class SharedStateError(RuntimeError):
    """Raised when published state exists but cannot be read."""


def parse_published_state(html: str) -> dict:
    """Extract the embedded dashboard payload from a published `index.html`."""
    for line in html.splitlines():
        stripped = line.strip()
        if stripped.startswith(DATA_PREFIX):
            payload = stripped[len(DATA_PREFIX) :].rstrip(";")
            try:
                data = json.loads(payload.replace("<\\/", "</"))
            except json.JSONDecodeError as exc:
                raise SharedStateError(
                    f"Published dashboard payload is not valid JSON: {exc}"
                ) from exc
            if not isinstance(data, dict):
                raise SharedStateError("Published dashboard payload is not an object")
            return data
    raise SharedStateError("Published index.html has no embedded dashboard payload")


def _git_env() -> dict[str, str]:
    return {**os.environ, "GIT_TERMINAL_PROMPT": "0"}


def _auth_args(remote_url: str, token: str) -> list[str]:
    if token and remote_url.startswith("https://"):
        b64_auth = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode(
            "ascii"
        )
        return ["-c", f"http.extraHeader=AUTHORIZATION: basic {b64_auth}"]
    return []


def fetch_published_state(
    remote_url: str, branch: str = "gh-pages", token: str = ""
) -> dict | None:
    """Read the dashboard payload from the published branch.

    Returns None when the branch does not exist yet (nothing published).
    Raises SharedStateError when the branch exists but cannot be read, so a
    caller never overwrites shared history it failed to load.
    """
    auth = _auth_args(remote_url, token)
    try:
        heads = subprocess.run(
            ["git", *auth, "ls-remote", "--heads", remote_url, branch],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
            env=_git_env(),
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise SharedStateError(f"Could not query {remote_url}: {exc}") from exc
    if not heads.stdout.strip():
        return None

    with tempfile.TemporaryDirectory(prefix="ctk_shared_state_") as tmp_dir:
        try:
            subprocess.run(
                [
                    "git",
                    *auth,
                    "clone",
                    "--depth",
                    "1",
                    "--single-branch",
                    "-b",
                    branch,
                    remote_url,
                    tmp_dir,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=180,
                env=_git_env(),
            )
        except (subprocess.SubprocessError, OSError) as exc:
            raise SharedStateError(
                f"Could not fetch {branch} from {remote_url}: {exc}"
            ) from exc
        index_html = Path(tmp_dir) / "index.html"
        if not index_html.exists():
            raise SharedStateError(f"{branch} on {remote_url} has no index.html")
        return parse_published_state(index_html.read_text(encoding="utf-8"))


def _snapshot_epoch(snap: dict) -> int:
    try:
        return int(snap.get("generated_epoch") or 0)
    except (TypeError, ValueError):
        return 0


def merge_history(history_dir: Path, published_snaps: list[dict]) -> list[str]:
    """Merge published daily snapshots into `history_dir`; return dates written."""
    history_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for snap in published_snaps or []:
        if not isinstance(snap, dict):
            continue
        date = str(snap.get("date") or "")
        if not DATE_RE.match(date):
            continue
        path = history_dir / f"{date}.json"
        if path.exists():
            try:
                local = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                local = {}
            if _snapshot_epoch(snap) <= _snapshot_epoch(local):
                continue
        path.write_text(json.dumps(snap, indent=2, ensure_ascii=False), encoding="utf-8")
        written.append(date)
    return written


def code_scanning_freshness(security: dict | None) -> str:
    """Return a sortable UTC string for when Code Scanning data was read."""
    section = (security or {}).get("code_scanning") or {}
    return str(section.get("fetched_at") or section.get("latest_analysis_at") or "")


def merge_security(cache_dir: Path, published_security: dict | None) -> bool:
    """Adopt published Code Scanning data when it is fresher than the local cache."""
    if not isinstance(published_security, dict):
        return False
    if not published_security.get("code_scanning"):
        return False
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / "security_snapshot.json"
    local: dict = {}
    if path.exists():
        try:
            local = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            local = {}
    if not local:
        path.write_text(
            json.dumps(published_security, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return True
    if code_scanning_freshness(published_security) <= code_scanning_freshness(local):
        return False
    local["code_scanning"] = published_security["code_scanning"]
    path.write_text(json.dumps(local, indent=2, ensure_ascii=False), encoding="utf-8")
    return True


def merge_codeql_develop(cache_dir: Path, published_scan: dict | None) -> bool:
    """Adopt the published develop scan when it is newer than the local copy.

    Only the scheduled cloud job runs the develop scan; other publishers keep
    its latest result instead of dropping it.
    """
    if not isinstance(published_scan, dict) or not published_scan.get("scanned_at"):
        return False
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / "codeql_develop.json"
    local: dict = {}
    if path.exists():
        try:
            local = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            local = {}
    if str(published_scan["scanned_at"]) <= str(local.get("scanned_at") or ""):
        return False
    path.write_text(json.dumps(published_scan, indent=2, ensure_ascii=False), encoding="utf-8")
    return True


def pull_shared_state(
    output_dir: Path, remote_url: str, branch: str = "gh-pages", token: str = ""
) -> dict:
    """Merge the published dashboard's history, Code Scanning and develop scan data locally."""
    state = fetch_published_state(remote_url, branch=branch, token=token)
    if state is None:
        return {
            "published": False,
            "history_dates_merged": [],
            "code_scanning_adopted": False,
            "codeql_develop_adopted": False,
        }
    merged = merge_history(output_dir / "history", state.get("snapshots") or [])
    adopted = merge_security(output_dir / "reports_cache", state.get("security"))
    dev_adopted = merge_codeql_develop(output_dir / "reports_cache", state.get("codeqlDevelop"))
    return {
        "published": True,
        "history_dates_merged": merged,
        "code_scanning_adopted": adopted,
        "codeql_develop_adopted": dev_adopted,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Merge the published dashboard's history into local report data."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(os.environ.get("REPORT_OUTPUT_DIR", "./cluster_toolkit_reports")),
        help="Directory holding history/ and reports_cache/",
    )
    parser.add_argument(
        "--remote",
        default=os.environ.get("REPORTS_PAGES_REMOTE", ""),
        help="Git URL of the repository that hosts the published dashboard",
    )
    parser.add_argument("--branch", default="gh-pages", help="Published Pages branch")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args = parse_args(argv)
    if not args.remote:
        print("No --remote configured; skipping shared state merge.")
        return 0
    token = (
        os.environ.get("REPORTS_PAGES_TOKEN") or os.environ.get("GH_PAGES_TOKEN") or ""
    ).strip()
    try:
        result = pull_shared_state(
            args.output_dir, args.remote, branch=args.branch, token=token
        )
    except SharedStateError as exc:
        print(f"[error] Shared state could not be read: {exc}", file=sys.stderr)
        return 1
    print(f"Shared state merged: {json.dumps(result)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
