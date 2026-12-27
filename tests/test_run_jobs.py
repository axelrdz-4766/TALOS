#!/usr/bin/env python3
"""End-to-end tests for the jobs supervisor hooks in run.sh."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import jobs  # noqa: E402

FAKE_PI = r"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys
from pathlib import Path

args = sys.argv[1:]
if "--version" in args:
    print("fake-pi 1.0")
    sys.exit(0)
if args and args[0] == "auth":
    sys.exit(0)
if "--mode" not in args:
    sys.exit(0)
root = os.environ.get("TALOS_ROOT", "")
script = os.path.join(root, "scripts", "jobs.py")
proc = subprocess.run(
    [
        sys.executable, script, "start", "--campaign", ".",
        "--name", "bgtest", "--ttl-s", "600", "--", "sleep", "60",
    ],
    capture_output=True,
    text=True,
    timeout=30,
)
if proc.returncode == 0:
    data = json.loads(proc.stdout)
    Path(os.environ["FAKE_JOB_ID_OUT"]).write_text(
        data["job"]["job_id"], encoding="utf-8"
    )
Path("STOP").write_text("stop\n", encoding="utf-8")
print(json.dumps({
    "type": "message_end",
    "message": {
        "role": "assistant",
        "content": [{"type": "text", "text": "ok"}],
        "usage": {"input": 1, "output": 1, "cost": {"total": 0}},
    },
}))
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


class RunJobsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = _copy_repo(self.root / "repo")
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.fake_home = self.root / "home"
        self.fake_home.mkdir()
        self.fake_pi = self.root / "fake-pi.py"
        self.fake_pi.write_text(FAKE_PI, encoding="utf-8")
        self.fake_pi.chmod(0o755)
        self.job_id_file = self.root / "job-id.txt"
        self.env = {
            **os.environ,
            "HOME": str(self.fake_home),
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "PI_PROVIDER": "testprov",
            "PI_MODEL": "model-x",
            "PI_THINKING": "medium",
            "NO_COLOR": "1",
            "MAX_ITERS": "2",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "TALOS_TRANSIENT_RETRIES": "0",
            "TALOS_JOBS_SUPERVISOR": "on",
            "TALOS_MODE": "",
            "TALOS_STAGNATION_MODEL": "",
            "TALOS_MODEL_ALLOY": "",
            "TALOS_BRANCHES": "1",
            "FAKE_JOB_ID_OUT": str(self.job_id_file),
        }
        for key in (
            "TALOS_AGGRESSIVE",
            "TALOS_API_KEY",
            "TALOS_PROOF_GATE",
            "TALOS_RECON_GATE",
            "TALOS_ROOT_SVC_GATE",
            "TALOS_FS_POLICY",
            "TALOS_DLP_GUARD",
            "TALOS_TARGET_HEALTH",
        ):
            self.env.pop(key, None)

    def _create_campaign(self, name: str) -> Path:
        created = subprocess.run(
            [
                "bash",
                str(self.repo / "scripts" / "new-target.sh"),
                "10.0.0.9",
                name,
            ],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        campaign = self.campaigns / name
        self.addCleanup(lambda: self._cleanup(campaign))
        return campaign

    def _cleanup(self, campaign: Path) -> None:
        try:
            jobs.stop_all_jobs(campaign, grace_s=0.5)
        except Exception:
            pass

    def _run(self, args: list[str], extra: dict[str, str]):
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "run.sh"), *args],
            capture_output=True,
            text=True,
            env={**self.env, **extra},
            timeout=180,
        )

    def test_exit_cleanup_stops_registered_jobs(self) -> None:
        campaign = self._create_campaign("jobson")
        proc = self._run([str(campaign)], {})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        job_id = self.job_id_file.read_text(encoding="utf-8").strip()
        self.assertTrue(job_id)
        data = json.loads(
            (campaign / "logs" / "jobs" / f"{job_id}.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(data["status"], "stopped")
        self.assertEqual(jobs.job_live_pids(data), [])
        self.assertEqual(jobs.list_jobs(campaign, active_only=True), [])

    def test_supervisor_off_leaves_job_alive(self) -> None:
        campaign = self._create_campaign("jobsoff")
        proc = self._run([str(campaign)], {"TALOS_JOBS_SUPERVISOR": "off"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        job_id = self.job_id_file.read_text(encoding="utf-8").strip()
        active = jobs.list_jobs(campaign, active_only=True)
        self.assertTrue(any(item["job_id"] == job_id for item in active), active)
        data = json.loads(
            (campaign / "logs" / "jobs" / f"{job_id}.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertTrue(jobs.job_live_pids(data))
        jobs.stop_all_jobs(campaign, grace_s=0.5)

    def test_exit_code_preserved_with_trap(self) -> None:
        campaign = self._create_campaign("jobsrc")
        proc = self._run(
            ["--v1", "--yolo", "--mode", "ctf", str(campaign)],
            {"TALOS_CAMPAIGN_BUDGET_TOKENS": "50000000"},
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("TALOS_MODE", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
