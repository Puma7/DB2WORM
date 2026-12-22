#!/usr/bin/env python3
"""Unit tests for .github/scripts/wait_for_ci.py."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import wait_for_ci as wc  # noqa: E402

GREEN_JOBS = [{"name": name, "conclusion": "success"} for name in wc.REQUIRED_JOBS]


def run(status: str = "completed", conclusion: str | None = "success", **extra: str) -> dict:
    base = {"status": status, "conclusion": conclusion, "head_sha": "abc", "head_branch": "main", "event": "push"}
    return {**base, **extra}


class WaitForCiTests(unittest.TestCase):
    def test_only_runs_of_this_commit_on_main_count(self) -> None:
        self.assertTrue(wc.is_candidate(run(), "abc"))
        self.assertTrue(wc.is_candidate(run(event="workflow_dispatch"), "abc"))
        self.assertFalse(wc.is_candidate(run(event="pull_request"), "abc"))
        self.assertFalse(wc.is_candidate(run(head_branch="feature"), "abc"))
        self.assertFalse(wc.is_candidate(run(), "def"))

    def test_green_run_passes(self) -> None:
        self.assertEqual(wc.evaluate([(run(), GREEN_JOBS)]), "pass")

    def test_green_run_with_skipped_tests_fails(self) -> None:
        skipped = [{**job, "conclusion": "skipped"} for job in GREEN_JOBS]
        self.assertEqual(wc.evaluate([(run(), skipped)]), "fail")
        self.assertEqual(wc.evaluate([(run(), GREEN_JOBS[1:])]), "fail")

    def test_failed_or_cancelled_run_fails(self) -> None:
        for conclusion in ("failure", "cancelled"):
            self.assertEqual(wc.evaluate([(run(conclusion=conclusion), [])]), "fail")

    def test_running_and_missing_runs_wait(self) -> None:
        active = (run(status="in_progress", conclusion=None), [])
        self.assertEqual(wc.evaluate([active]), "wait")
        self.assertEqual(wc.evaluate([(run(conclusion="failure"), []), active]), "wait")
        self.assertEqual(wc.evaluate([]), "none")

    def test_second_green_run_repairs_a_failed_one(self) -> None:
        self.assertEqual(wc.evaluate([(run(conclusion="failure"), []), (run(), GREEN_JOBS)]), "pass")

    def test_required_jobs_exist_in_ci_workflow(self) -> None:
        text = (pathlib.Path(__file__).parents[1] / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("name: Build, Lint & Test (${{ matrix.os }})", text)
        self.assertIn("os: [windows-latest, ubuntu-latest]", text)
        for name in wc.REQUIRED_JOBS[2:]:
            self.assertIn(f"name: {name}", text)


if __name__ == "__main__":
    unittest.main()
