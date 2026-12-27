#!/usr/bin/env python3
"""End-to-end tests for --mode ctf in run.sh (fake Pi, no LLM)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

FAKE_PI = r"""#!/usr/bin/env python3
import json
import os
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


def val(flag):
    return args[args.index(flag) + 1] if flag in args else ""


prompt = args[-1] if args else ""
entry = {
    "model": val("--model"),
    "env_mode": os.environ.get("TALOS_MODE"),
    "env_proof_gate": os.environ.get("TALOS_PROOF_GATE"),
    "env_rootsvc": os.environ.get("TALOS_ROOT_SVC_GATE"),
    "env_aggr": os.environ.get("TALOS_AGGRESSIVE"),
    "prompt_has_ctf": "MODO CTF ACTIVO" in prompt,
}
with open(os.environ["FAKE_PI_ENV_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
Path("STOP").write_text("stop\\n", encoding="utf-8")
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


class RunModeCtfTests(unittest.TestCase):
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
        self.log_file = self.root / "fake-pi-env.jsonl"
        self.env = {
            **os.environ,
            "HOME": str(self.fake_home),
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "PI_PROVIDER": "testprov",
            "PI_MODEL": "model-x",
            "PI_THINKING": "medium",
            "NO_COLOR": "1",
            "MAX_ITERS": "3",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "TALOS_TRANSIENT_RETRIES": "0",
            "TALOS_MODE": "",
            "TALOS_STAGNATION_MODEL": "",
            "TALOS_MODEL_ALLOY": "",
            "TALOS_BRANCHES": "1",
            "FAKE_PI_ENV_LOG": str(self.log_file),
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
        return self.campaigns / name

    def _run_args(self, args: list[str], extra: dict[str, str]):
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "run.sh"), *args],
            capture_output=True,
            text=True,
            env={**self.env, **extra},
            timeout=240,
        )

    def _entries(self) -> list[dict]:
        if not self.log_file.exists():
            return []
        return [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_ctf_mode_applies_defaults_prompt_and_state(self) -> None:
        campaign = self._create_campaign("ctfbox")
        proc = self._run_args(
            ["--mode", "ctf", "--yolo", str(campaign)], {}
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        entries = self._entries()
        self.assertEqual(len(entries), 1, entries)
        entry = entries[0]
        self.assertEqual(entry["env_mode"], "ctf")
        self.assertEqual(entry["env_proof_gate"], "enforce")
        self.assertEqual(entry["env_rootsvc"], "warn")
        self.assertEqual(entry["env_aggr"], "6")
        self.assertTrue(entry["prompt_has_ctf"])
        profile = json.loads(
            (campaign / "logs" / "mode-profile.json").read_text(encoding="utf-8")
        )
        self.assertEqual(profile["mode"], "ctf")
        runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
        self.assertIn("mode=ctf", runmeta)
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertNotIn("INTEGRIDAD_HARNESS", state)

    def test_ctf_explicit_aggressive_and_root_gate_precedence(self) -> None:
        campaign = self._create_campaign("ctfprec")
        proc = self._run_args(
            ["--mode", "ctf", "--yolo", "--aggressive", "8", str(campaign)],
            {"TALOS_ROOT_SVC_GATE": "off"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        entry = self._entries()[0]
        self.assertEqual(entry["env_aggr"], "8")
        self.assertEqual(entry["env_rootsvc"], "off")
        self.assertEqual(entry["env_proof_gate"], "enforce")

    def test_resume_keeps_mode_and_standard_switches_back(self) -> None:
        campaign = self._create_campaign("ctfresume")
        first = self._run_args(["--mode", "ctf", "--yolo", str(campaign)], {})
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
        self.log_file.unlink()
        (campaign / "STOP").unlink()
        second = self._run_args(["--yolo", str(campaign)], {})
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        entry2 = self._entries()[0]
        self.assertEqual(entry2["env_mode"], "ctf")
        self.assertTrue(entry2["prompt_has_ctf"])
        self.log_file.unlink()
        (campaign / "STOP").unlink()
        third = self._run_args(
            ["--mode", "standard", "--yolo", str(campaign)], {}
        )
        self.assertEqual(third.returncode, 0, third.stderr + third.stdout)
        entry3 = self._entries()[0]
        self.assertEqual(entry3["env_mode"], "standard")
        self.assertFalse(entry3["prompt_has_ctf"])
        profile = json.loads(
            (campaign / "logs" / "mode-profile.json").read_text(encoding="utf-8")
        )
        self.assertEqual(profile["mode"], "standard")

    def test_dry_run_does_not_write_mode_profile(self) -> None:
        campaign = self._create_campaign("ctfdry")
        proc = self._run_args(
            ["--mode", "ctf", "--dry-run", str(campaign)], {}
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertFalse((campaign / "logs" / "mode-profile.json").exists())

    def test_v1_rejects_mode_ctf_before_pi(self) -> None:
        campaign = self._create_campaign("ctfv1")
        proc = self._run_args(
            ["--v1", "--yolo", "--mode", "ctf", "--dry-run", str(campaign)],
            {"TALOS_CAMPAIGN_BUDGET_TOKENS": "50000000"},
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("TALOS_MODE", proc.stderr + proc.stdout)
        self.assertEqual(self._entries(), [])


if __name__ == "__main__":
    unittest.main()
