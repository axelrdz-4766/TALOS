#!/usr/bin/env python3
"""End-to-end tests for the opt-in stagnation review hook in run.sh."""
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


prompt = args[-1] if args else ""
system_prompt = val("--system-prompt")
final_text = "ok"
if "crítico de estancamiento" in system_prompt:
    final_text = (
        "# REVISION DE ESTANCAMIENTO\\n\\n"
        "## Supuestos que pueden estar mal\\n- supuesto falso\\n\\n"
        "## Alternativa A\\n- Fuentes: F-001\\n\\n"
        "## Alternativa B\\n- Fuentes: F-001\\n"
    )
entry = {
    "model": val("--model"),
    "tools": val("--tools"),
    "provider": val("--provider"),
    "system_snippet": system_prompt[:160],
    "prompt_has_review": "REVISION DE ESTANCAMIENTO" in prompt,
}
with open(os.environ["FAKE_PI_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
print(json.dumps({
    "type": "message_end",
    "message": {
        "role": "assistant",
        "content": [{"type": "text", "text": final_text}],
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


class RunStagnationTests(unittest.TestCase):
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
        self.fake_pi.chmod(
            self.fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        )
        self.log_file = self.root / "fake-pi-log.jsonl"
        self.env = {
            **os.environ,
            "HOME": str(self.fake_home),
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "PI_PROVIDER": "testprov",
            "PI_MODEL": "model-x",
            "PI_THINKING": "medium",
            "NO_COLOR": "1",
            "MAX_ITERS": "4",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "TALOS_TRANSIENT_RETRIES": "0",
            "TALOS_STAGNATION_MODEL": "",
            "TALOS_STAGNATION_PROVIDER": "",
            "TALOS_STAGNATION_AFTER": "2",
            "TALOS_STAGNATION_COOLDOWN": "10",
            "TALOS_STAGNATION_SWAP": "0",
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

    def _entries(self) -> list[dict]:
        if not self.log_file.exists():
            return []
        return [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_default_off_never_calls_review_or_swap(self) -> None:
        campaign = self._create_campaign("stagnoff")
        proc = self._run(campaign, {})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        entries = self._entries()
        self.assertEqual(len(entries), 4)
        for entry in entries:
            self.assertEqual(entry["tools"], "bash,read,write,edit")
            self.assertNotEqual(entry["model"], "strong-model")
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("MAX_ITERS", state)
        self.assertFalse(
            (campaign / "logs" / "STAGNATION_REVIEW.md").exists()
        )

    def test_review_triggers_at_iter_three_and_swaps_once(self) -> None:
        campaign = self._create_campaign("stagbox")
        (campaign / "logs" / "progress.json").write_text(
            json.dumps(
                {
                    "seen_verified_ids": ["F-001"],
                    "streak": 0,
                    "productive_streak": 0,
                    "phase": "F1",
                }
            ),
            encoding="utf-8",
        )
        proc = self._run(
            campaign,
            {
                "TALOS_STAGNATION_MODEL": "strong-model",
                "TALOS_STAGNATION_SWAP": "1",
                "TALOS_STAGNATION_COOLDOWN": "10",
                "TALOS_STAGNATION_AFTER": "2",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        entries = self._entries()
        reviews = [item for item in entries if item["tools"] == "read"]
        workers = [
            item for item in entries if item["tools"] == "bash,read,write,edit"
        ]
        self.assertEqual(len(reviews), 1, entries)
        self.assertEqual(reviews[0]["model"], "strong-model")
        self.assertIn("crítico de estancamiento", reviews[0]["system_snippet"])
        self.assertEqual(
            [item["model"] for item in workers],
            ["model-x", "model-x", "strong-model", "model-x"],
        )
        self.assertTrue(workers[2]["prompt_has_review"])
        runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
        self.assertIn("stagnation_swap model=testprov/strong-model", runmeta)
        logs = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((campaign / "logs").glob("loop-*.log"))
        )
        self.assertIn("revisión crítica agregada al prompt de la iteración 3", logs)
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("MAX_ITERS", state)
        self.assertNotIn("stagnation", state.lower())


if __name__ == "__main__":
    unittest.main()
