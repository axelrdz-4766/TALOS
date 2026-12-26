#!/usr/bin/env python3
"""Tests for the --aggressive flag integration in run.sh (dry-run)."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

AGGRESSIVE_KEYS = (
    "TALOS_AGGRESSIVE",
    "TALOS_MAX_TOOL_CALLS",
    "TALOS_TOOL_WARN_AT",
    "TALOS_BASH_TIMEOUT",
    "TALOS_NO_PROGRESS_WARN",
    "TALOS_NO_PROGRESS_BLOCK",
    "TALOS_FAMILY_FAILS",
    "TALOS_RECON_AUTO_RPS",
    "TALOS_FAMILY_FAIL_MODE",
    "TALOS_FAMILY_EXHAUST_ACTION",
    "TALOS_NOPROG_EXHAUST_ACTION",
    "TALOS_HYPOTHESIS_MAX_AGE",
    "TALOS_LLM_IDLE_TIMEOUT",
    "TALOS_TRANSIENT_RETRIES",
    "TALOS_PIVOT_MAX",
    "TALOS_RECON_AUTO",
    "TALOS_SCOPE_AUTOPROMOTE",
    "TALOS_YOLO",
    "TALOS_PROFILE",
)


def _copy_repo(dest: Path) -> Path:
    ignored = shutil.ignore_patterns(
        ".git",
        "__pycache__",
        "*.pyc",
        "campaigns",
        "evidence",
        "tests",
        "logs",
        "loot",
        "harness.env",
    )
    shutil.copytree(REPO, dest, ignore=ignored)
    return dest


class RunAggressiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = _copy_repo(self.root / "repo")
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaigns), "NO_COLOR": "1"}
        for key in AGGRESSIVE_KEYS:
            self.env.pop(key, None)
        created = subprocess.run(
            ["bash", str(self.repo / "scripts" / "new-target.sh"), "10.0.0.9", "box"],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "box"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_sh(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **(extra_env or {})}
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "run.sh"), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def dry_run(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return self.run_sh(*args, "--dry-run", str(self.campaign), extra_env=extra_env)

    def test_help_documents_aggressive_and_rejects_aliases(self) -> None:
        proc = self.run_sh("--help")
        self.assertEqual(proc.returncode, 0)
        text = proc.stdout
        self.assertIn("--aggressive", text)
        self.assertTrue("1-10" in text or "1–10" in text)
        self.assertIn("5", text)
        self.assertIn("PI_THINKING", text)
        self.assertNotIn("--agresive", text)
        self.assertNotIn("--aggresive", text)

    def test_default_dry_run_is_level_five(self) -> None:
        proc = self.dry_run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("aggressive=5", proc.stdout)
        self.assertIn("max_tool_calls=16", proc.stdout)

    def test_aggressive_ten_raises_budget_and_idle_timeout(self) -> None:
        proc = self.dry_run("--aggressive", "10")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("aggressive=10", proc.stdout)
        self.assertIn("max_tool_calls=40", proc.stdout)
        self.assertIn("llm_idle_timeout=150", proc.stdout)

    def test_aggressive_equals_eight(self) -> None:
        proc = self.dry_run("--aggressive=8")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("aggressive=8", proc.stdout)
        self.assertIn("max_tool_calls=28", proc.stdout)

    def test_caller_env_wins_over_profile(self) -> None:
        proc = self.dry_run("--aggressive", "10", extra_env={"TALOS_MAX_TOOL_CALLS": "22"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("max_tool_calls=22", proc.stdout)

    def test_level_five_does_not_override_legacy_env(self) -> None:
        proc = self.dry_run(extra_env={"TALOS_MAX_TOOL_CALLS": "30"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("max_tool_calls=30", proc.stdout)

    def test_invalid_levels_exit_two(self) -> None:
        for value in ("0", "11", "abc"):
            proc = self.dry_run("--aggressive", value)
            self.assertEqual(proc.returncode, 2, value)

    def test_aliases_are_unknown_options(self) -> None:
        for alias in ("--agresive", "--aggresive"):
            proc = self.dry_run(alias, "8")
            self.assertEqual(proc.returncode, 2, alias)

    def test_resume_uses_saved_aggressive_level(self) -> None:
        (self.campaign / "logs").mkdir(exist_ok=True)
        (self.campaign / "logs" / "aggressive.json").write_text(
            '{"level": 7, "source": "cli"}', encoding="utf-8"
        )
        proc = self.dry_run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("aggressive=7", proc.stdout)
        self.assertIn("max_tool_calls=24", proc.stdout)


if __name__ == "__main__":
    unittest.main()
