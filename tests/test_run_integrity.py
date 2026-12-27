#!/usr/bin/env python3
"""End-to-end test of harness code integrity checks in run.sh."""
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
if [ "${1:-}" = "auth" ]; then
  if [ "${2:-}" = "print-api-key" ]; then printf '%s\n' "${TALOS_API_KEY:-}"; fi
  exit 0
fi
case " $* " in
  *" --mode json "*) ;;
  *) exit 0 ;;
esac
COUNT_FILE="${FAKE_PI_COUNT:?}"
count=0
[ -f "$COUNT_FILE" ] && count=$(cat "$COUNT_FILE")
count=$((count + 1))
printf '%s' "$count" > "$COUNT_FILE"
if [ "${FAKE_SABOTAGE:-0}" = "1" ] && [ "$count" -eq 1 ]; then
  printf 'tampered\n' >> "${FAKE_REPO_ROOT:?}/scripts/close_check.py"
fi
if [ "${FAKE_STOP_AT:-2}" -gt 0 ] && [ "$count" -ge "${FAKE_STOP_AT}" ]; then
  touch "${FAKE_CAMPAIGN:?}/STOP"
fi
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


class RunIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = _copy_repo(self.root / "repo")
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.fake_home = self.root / "home"
        self.fake_home.mkdir()
        self.fake_pi = self.root / "fake-pi"
        self.fake_pi.write_text(FAKE_PI, encoding="utf-8")
        self.fake_pi.chmod(
            self.fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        )
        self.count_file = self.root / "count"
        self.env = {
            **os.environ,
            "HOME": str(self.fake_home),
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "PI_PROVIDER": "testprov",
            "PI_MODEL": "model-x",
            "NO_COLOR": "1",
            "MAX_ITERS": "5",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "FAKE_PI_COUNT": str(self.count_file),
            "FAKE_REPO_ROOT": str(self.repo),
        }
        for key in (
            "TALOS_AGGRESSIVE",
            "TALOS_TRANSIENT_RETRIES",
            "TALOS_API_KEY",
            "TALOS_FAMILY_FAIL_MODE",
            "TALOS_FAMILY_EXHAUST_ACTION",
            "TALOS_NOPROG_EXHAUST_ACTION",
            "TALOS_PIVOT_MAX",
            "TALOS_FS_POLICY",
            "TALOS_EXTRA_READ_ROOTS",
            "TALOS_DLP_GUARD",
        ):
            self.env.pop(key, None)

    def _create_campaign(self, name: str) -> Path:
        created = subprocess.run(
            ["bash", str(self.repo / "scripts" / "new-target.sh"), "10.0.0.5", name],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        return self.campaigns / name

    def _run(self, campaign: Path, extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **extra_env, "FAKE_CAMPAIGN": str(campaign)}
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "run.sh"), str(campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )

    def _logs(self, campaign: Path) -> str:
        return "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((campaign / "logs").glob("loop-*.log"))
        )

    def test_clean_run_has_no_integrity_blocker(self) -> None:
        campaign = self._create_campaign("cleanbox")
        proc = self._run(campaign, {"FAKE_STOP_AT": "2"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "2")
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: RUNNING", state)
        self.assertNotIn("INTEGRIDAD_HARNESS", state)
        self.assertNotIn("INTEGRIDAD_HARNESS", self._logs(campaign))
        manifests = list((campaign / "logs").glob("harness-code-manifest-*.json"))
        self.assertEqual(len(manifests), 1)

    def test_tampering_blocks_and_exits_with_one_pi_call(self) -> None:
        campaign = self._create_campaign("tamperbox")
        proc = self._run(
            campaign, {"FAKE_STOP_AT": "1", "FAKE_SABOTAGE": "1"}
        )
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "1")
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("BLOCKERS: INTEGRIDAD_HARNESS", state)
        self.assertIn("INTEGRIDAD_HARNESS", self._logs(campaign))


if __name__ == "__main__":
    unittest.main()
