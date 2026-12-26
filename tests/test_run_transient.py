#!/usr/bin/env python3
"""Tests for transient retries in run.sh driven by classify_pi_result."""
from __future__ import annotations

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
COUNT_FILE="${FAKE_PI_COUNT:?}"
count=0
[ -f "$COUNT_FILE" ] && count=$(cat "$COUNT_FILE")
count=$((count + 1))
printf '%s' "$count" > "$COUNT_FILE"
if [ "$count" -eq 1 ]; then
  printf 'Connection error: getaddrinfo EAI_AGAIN\n'
  exit 1
fi
touch "$FAKE_CAMPAIGN/STOP"
exit 0
"""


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


class RunTransientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = _copy_repo(self.root / "repo")
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.fake_pi = self.root / "fake-pi"
        self.fake_pi.write_text(FAKE_PI, encoding="utf-8")
        self.fake_pi.chmod(self.fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.count_file = self.root / "count"
        self.env = {
            **os.environ,
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "NO_COLOR": "1",
            "MAX_ITERS": "1",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "FAKE_PI_COUNT": str(self.count_file),
        }
        for key in (
            "TALOS_AGGRESSIVE",
            "TALOS_TRANSIENT_RETRIES",
            "VENICE_API_KEY",
            "TALOS_FAMILY_FAIL_MODE",
            "TALOS_FAMILY_EXHAUST_ACTION",
            "TALOS_NOPROG_EXHAUST_ACTION",
            "TALOS_PIVOT_MAX",
        ):
            self.env.pop(key, None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def create_campaign(self, name: str) -> Path:
        created = subprocess.run(
            ["bash", str(self.repo / "scripts" / "new-target.sh"), "10.0.0.5", name],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        return self.campaigns / name

    def run_campaign(self, campaign: Path, extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **extra_env, "FAKE_CAMPAIGN": str(campaign)}
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "run.sh"), str(campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )

    def test_transient_retry_reuses_prompt_and_keeps_status_running(self) -> None:
        campaign = self.create_campaign("transientbox")
        proc = self.run_campaign(campaign, {"TALOS_TRANSIENT_RETRIES": "2"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "2")
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: RUNNING", state)
        self.assertNotIn("API_TRANSIENT", state)
        logs = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((campaign / "logs").glob("loop-*.log"))
        )
        self.assertIn("reintento transitorio 1/2 tras API_TRANSIENT", logs)
        self.assertIn("(mismo prompt)", logs)
        runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
        self.assertIn("transient_retries=1", runmeta)

    def test_no_transient_retries_blocks_after_first_failure(self) -> None:
        campaign = self.create_campaign("transientbox0")
        proc = self.run_campaign(campaign, {"TALOS_TRANSIENT_RETRIES": "0"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "1")
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("API_TRANSIENT", state)
        runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
        self.assertIn("transient_retries=0", runmeta)


if __name__ == "__main__":
    unittest.main()
