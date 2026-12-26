#!/usr/bin/env python3
"""Tests for the --v1 profile wiring in run.sh and talos."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

FAKE_PI = r"""#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "fake-pi 1.0"; exit 0; fi
if [ "${1:-}" = "auth" ]; then exit 0; fi
case " $* " in
  *" --mode json "*) ;;
  *) exit 0 ;;
esac
touch "$FAKE_CAMPAIGN/STOP"
exit 0
"""


def _copy_repo_git(dest: Path) -> Path:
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
    subprocess.run(["git", "init", "-q", str(dest)], check=True)
    subprocess.run(["git", "-C", str(dest), "add", "-A"], check=True)
    subprocess.run(
        [
            "git", "-C", str(dest),
            "-c", "user.email=t@t", "-c", "user.name=t",
            "-c", "commit.gpgsign=false",
            "commit", "-q", "-m", "init",
        ],
        check=True,
    )
    return dest


class RunV1Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = _copy_repo_git(self.root / "repo")
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.fake_pi = self.root / "fake-pi"
        self.fake_pi.write_text(FAKE_PI, encoding="utf-8")
        self.fake_pi.chmod(self.fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.env = {
            **os.environ,
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "NO_COLOR": "1",
            "TALOS_CAMPAIGN_BUDGET_TOKENS": "45000000",
            "TALOS_CAMPAIGN_BUDGET_USD": "0",
            "MAX_ITERS": "1",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
        }
        for key in (
            "TALOS_PROFILE",
            "TALOS_AGGRESSIVE",
            "TALOS_YOLO",
            "TALOS_RECON_AUTO",
            "TALOS_SCOPE_AUTOPROMOTE",
            "TALOS_PROOF_GATE",
            "TALOS_ROOT_SVC_GATE",
            "TALOS_RECON_GATE",
            "TALOS_PLANNER_WORKER",
            "VENICE_API_KEY",
        ):
            self.env.pop(key, None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def create_campaign(self, name: str) -> Path:
        created = subprocess.run(
            ["bash", str(self.repo / "scripts" / "new-target.sh"), "10.0.0.9", name],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        return self.campaigns / name

    def run_cmd(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **(extra_env or {})}
        return subprocess.run(
            ["bash", *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )

    def test_help_documents_v1_and_aggressive(self) -> None:
        run_help = self.run_cmd(str(self.repo / "scripts" / "run.sh"), "--help")
        self.assertEqual(run_help.returncode, 0, run_help.stderr)
        self.assertIn("--v1", run_help.stdout)
        self.assertIn("--aggressive", run_help.stdout)
        talos_help = self.run_cmd(str(self.repo / "scripts" / "talos"), "--help")
        self.assertEqual(talos_help.returncode, 0, talos_help.stderr)
        self.assertIn("--v1", talos_help.stdout)
        self.assertIn("--aggressive", talos_help.stdout)

    def test_dry_run_v1_validates_without_writing_marker(self) -> None:
        campaign = self.create_campaign("v1dry")
        proc = self.run_cmd(
            str(self.repo / "scripts" / "run.sh"), "--v1", "--yolo", "--dry-run", str(campaign)
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("profile=v1", proc.stdout)
        self.assertIn("proof_gate=enforce", proc.stdout)
        self.assertIn("root_svc_gate=enforce", proc.stdout)
        self.assertFalse((campaign / "logs" / "v1-run.json").exists())

    def test_real_v1_run_writes_marker(self) -> None:
        campaign = self.create_campaign("v1run")
        proc = self.run_cmd(
            str(self.repo / "scripts" / "run.sh"),
            "--v1",
            "--yolo",
            str(campaign),
            extra_env={"FAKE_CAMPAIGN": str(campaign)},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        marker = campaign / "logs" / "v1-run.json"
        self.assertTrue(marker.is_file())
        payload = json.loads(marker.read_text(encoding="utf-8"))
        self.assertEqual(payload["aggressive"], 5)
        self.assertEqual(payload["config"]["TALOS_PROOF_GATE"], "enforce")
        self.assertEqual(payload["config"]["TALOS_ROOT_SVC_GATE"], "enforce")
        self.assertEqual(payload["config"]["TALOS_RECON_GATE"], "enforce")
        self.assertEqual(payload["config"]["TALOS_AGGRESSIVE"], "5")

    def test_v1_without_yolo_exits_two(self) -> None:
        campaign = self.create_campaign("v1noyolo")
        proc = self.run_cmd(
            str(self.repo / "scripts" / "run.sh"), "--v1", "--dry-run", str(campaign)
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    def test_v1_without_budget_exits_two(self) -> None:
        campaign = self.create_campaign("v1nobudget")
        proc = self.run_cmd(
            str(self.repo / "scripts" / "run.sh"),
            "--v1",
            "--yolo",
            "--dry-run",
            str(campaign),
            extra_env={"TALOS_CAMPAIGN_BUDGET_TOKENS": "0", "TALOS_CAMPAIGN_BUDGET_USD": "0"},
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    def test_talos_v1_dry_run(self) -> None:
        proc = self.run_cmd(
            str(self.repo / "scripts" / "talos"),
            "--v1",
            "--YOLO",
            "--ip",
            "10.0.0.9",
            "--name",
            "boxv1",
            "--aggressive",
            "5",
            "--dry-run",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("profile=v1", proc.stdout)


if __name__ == "__main__":
    unittest.main()
