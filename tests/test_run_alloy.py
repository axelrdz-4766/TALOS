#!/usr/bin/env python3
"""End-to-end tests for TALOS_MODEL_ALLOY in run.sh."""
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

FAKE_PI = r"""#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
if "--version" in args:
    print("fake-pi 1.0")
    sys.exit(0)
if args and args[0] == "auth":
    sys.exit(0)


def val(flag):
    return args[args.index(flag) + 1] if flag in args else ""


with open(os.environ["FAKE_PI_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps({
        "model": val("--model"),
        "provider": val("--provider"),
    }) + "\n")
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


class RunAlloyTests(unittest.TestCase):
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
        self.log_file = self.root / "fake-pi-log.jsonl"
        self.env = {
            **os.environ,
            "HOME": str(self.fake_home),
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "PI_PROVIDER": "pa",
            "PI_MODEL": "m-base",
            "PI_THINKING": "medium",
            "TALOS_LLM_CHAIN": "pa:m1,pb:m2",
            "NO_COLOR": "1",
            "MAX_ITERS": "4",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "TALOS_TRANSIENT_RETRIES": "0",
            "TALOS_STAGNATION_MODEL": "",
            "TALOS_MODEL_ALLOY": "",
            "TALOS_MODEL_ALLOY_SEED": "seed-fija-1",
            "FAKE_PI_LOG": str(self.log_file),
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
            ["bash", str(self.repo / "scripts" / "new-target.sh"), "10.0.0.5", name],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        return self.campaigns / name

    def _run(self, campaign: Path, extra: dict[str, str]):
        env = {**self.env, **extra}
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "run.sh"), str(campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=240,
        )

    def _models(self) -> list[str]:
        if not self.log_file.exists():
            return []
        return [
            json.loads(line)["model"]
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_default_off_uses_llm_chain_only(self) -> None:
        campaign = self._create_campaign("alloyoff")
        proc = self._run(campaign, {})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self._models(), ["m1", "m1", "m1", "m1"])
        self.assertFalse(
            (campaign / "logs" / "model-alloy.json").exists()
        )

    def test_alloy_sequence_is_reproducible_with_same_seed(self) -> None:
        extra = {
            "TALOS_MODEL_ALLOY": "pa:m1=1,pb:m2=1",
            "TALOS_MODEL_ALLOY_SEED": "seed-fija-1",
        }
        campaign1 = self._create_campaign("alloybox")
        proc1 = self._run(campaign1, extra)
        self.assertEqual(proc1.returncode, 0, proc1.stderr + proc1.stdout)
        models1 = self._models()
        self.assertEqual(len(models1), 4)
        self.assertTrue(set(models1) <= {"m1", "m2"})
        state1 = json.loads(
            (campaign1 / "logs" / "model-alloy.json").read_text(encoding="utf-8")
        )
        self.assertEqual(state1["seed"], "seed-fija-1")
        self.assertEqual(sorted(state1["choices"]), ["1", "2", "3", "4"])

        self.log_file.unlink()
        campaign2 = self._create_campaign("alloybox2")
        proc2 = self._run(campaign2, extra)
        self.assertEqual(proc2.returncode, 0, proc2.stderr + proc2.stdout)
        models2 = self._models()
        self.assertEqual(models1, models2)
        state2 = json.loads(
            (campaign2 / "logs" / "model-alloy.json").read_text(encoding="utf-8")
        )
        self.assertEqual(state1["choices"], state2["choices"])

    def test_invalid_alloy_fails_fast_exit_two(self) -> None:
        campaign = self._create_campaign("alloybad")
        proc = self._run(campaign, {"TALOS_MODEL_ALLOY": "pa:m1=0"})
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("TALOS_MODEL_ALLOY inválido", proc.stderr)
        self.assertFalse(self.log_file.exists())


if __name__ == "__main__":
    unittest.main()
