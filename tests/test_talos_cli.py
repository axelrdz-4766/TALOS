#!/usr/bin/env python3
"""Tests for the talos CLI --aggressive flag and help text."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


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


class TalosCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = _copy_repo(self.root / "repo")
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaigns), "NO_COLOR": "1"}
        for key in (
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
        ):
            self.env.pop(key, None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_talos(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "talos"), *args],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=120,
        )

    def test_help_documents_aggressive_without_aliases(self) -> None:
        for flag in ("--help", "-h"):
            proc = self.run_talos(flag)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("--aggressive", proc.stdout)
            self.assertNotIn("--agresive", proc.stdout)
            self.assertNotIn("--aggresive", proc.stdout)

    def test_dry_run_passes_aggressive_to_run_sh(self) -> None:
        proc = self.run_talos(
            "--ip", "10.0.0.9", "--name", "boxa", "--aggressive", "8", "--dry-run"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("aggressive=8", proc.stdout)

    def test_aliases_are_rejected(self) -> None:
        for alias in ("--agresive", "--aggresive"):
            proc = self.run_talos(alias, "8")
            self.assertEqual(proc.returncode, 2, alias)

    def test_missing_value_is_rejected(self) -> None:
        proc = self.run_talos("--aggressive")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("falta valor para --aggressive", proc.stderr)

    def test_branches_help_dry_run_and_missing_value(self) -> None:
        help_proc = self.run_talos("--help")
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("--branches", help_proc.stdout)
        proc = self.run_talos(
            "--ip", "10.0.0.9", "--name", "boxbranches", "--branches", "2", "--dry-run"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("branches=2", proc.stdout)
        missing = self.run_talos("--branches")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("falta valor para --branches", missing.stderr)

    def test_mode_ctf_is_forwarded_and_missing_value_rejected(self) -> None:
        fake_run = self.repo / "scripts" / "run.sh"
        fake_run.write_text(
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\"\n", encoding="utf-8"
        )
        fake_run.chmod(0o755)
        proc = self.run_talos(
            "--ip", "10.0.0.5", "--name", "box", "--YOLO", "--mode", "ctf"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        args = proc.stdout.splitlines()
        self.assertIn("--mode", args)
        self.assertEqual(args[args.index("--mode") + 1], "ctf")
        self.assertIn("--yolo", args)
        missing = self.run_talos("--mode")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("falta valor para --mode", missing.stderr)

    def test_defense_subcommand_propagates_campaign(self) -> None:
        campaign = self.campaigns / "defslug"
        campaign.mkdir()
        stub = self.repo / "scripts" / "defense_report.py"
        stub.write_text(
            "#!/usr/bin/env python3\nimport sys\nprint(' '.join(sys.argv[1:]))\n",
            encoding="utf-8",
        )
        proc = self.run_talos("defense", "defslug")
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        args = proc.stdout.split()
        self.assertIn("generate", args)
        self.assertIn("--campaign", args)
        self.assertEqual(args[args.index("--campaign") + 1], str(campaign))
        missing = self.run_talos("defense")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("uso: talos defense", missing.stderr)


if __name__ == "__main__":
    unittest.main()
