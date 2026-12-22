#!/usr/bin/env python3
"""Block a release until the full CI run for the same commit on main is green."""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

# A docs-only CI run is green without running these, so the run result alone is not enough.
REQUIRED_JOBS = (
    "Build, Lint & Test (windows-latest)",
    "Build, Lint & Test (ubuntu-latest)",
    "Web UI Browser Tests",
    "Coverage Gate (>=95% core & logic)",
)
POLL_SECONDS = 15
APPEAR_SECONDS = 300
TIMEOUT_SECONDS = 45 * 60


def is_candidate(run: dict, sha: str) -> bool:
    """Only runs of the exact commit on main count, never pull request runs."""
    return (
        run["head_sha"] == sha
        and run["head_branch"] == "main"
        and run["event"] in ("push", "workflow_dispatch")
    )


def missing_jobs(jobs: list[dict]) -> list[str]:
    passed = {job["name"] for job in jobs if job["conclusion"] == "success"}
    return [name for name in REQUIRED_JOBS if name not in passed]


def evaluate(runs: list[tuple[dict, list[dict]]]) -> str:
    """Return 'pass', 'wait', 'none' or 'fail' for (run, jobs) pairs."""
    if not runs:
        return "none"
    if any(run["conclusion"] == "success" and not missing_jobs(jobs) for run, jobs in runs):
        return "pass"
    if any(run["status"] != "completed" for run, _ in runs):
        return "wait"
    return "fail"


def api_get(path: str) -> dict:
    request = urllib.request.Request(
        f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
        headers={
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def fetch(sha: str) -> list[tuple[dict, list[dict]]]:
    listed = api_get(f"actions/workflows/ci.yml/runs?head_sha={sha}&per_page=50")
    runs = [run for run in listed["workflow_runs"] if is_candidate(run, sha)]
    return [
        (
            run,
            api_get(f"actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
            if run["conclusion"] == "success"
            else [],
        )
        for run in runs
    ]


def main() -> int:
    sha = os.environ["GITHUB_SHA"]
    started = time.monotonic()
    while True:
        elapsed = time.monotonic() - started
        try:
            runs = fetch(sha)
            state = evaluate(runs)
        except (urllib.error.URLError, TimeoutError) as error:
            print(f"GitHub API not reachable, trying again: {error}", flush=True)
            runs, state = [], "wait"
        if state == "pass":
            print(f"CI is green for {sha}.")
            return 0
        if state == "fail" or (state == "none" and elapsed > APPEAR_SECONDS):
            for run, _ in runs:
                print(f"{run['html_url']}: {run['conclusion']}")
            print(
                f"ERROR: No green full CI run for {sha} on main; refusing to publish. "
                "Next step: re-run the failed CI jobs, or run the CI workflow on main by hand, "
                "then re-run the failed jobs of this release.",
                file=sys.stderr,
            )
            return 1
        if elapsed > TIMEOUT_SECONDS:
            print(f"ERROR: CI for {sha} did not finish in time; refusing to publish.", file=sys.stderr)
            return 1
        print(f"Waiting for CI ({state}, {elapsed:.0f}s)", flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
