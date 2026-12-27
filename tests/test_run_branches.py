#!/usr/bin/env python3
"""End-to-end tests for the opt-in --branches integration in run.sh."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    DEADEND_COLUMNS,
    HYPOTHESIS_COLUMNS,
    render_table,
)
from state_integrity import snapshot as integrity_snapshot  # noqa: E402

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


def val(flag):
    return args[args.index(flag) + 1] if flag in args else ""


cwd = Path.cwd()
tag = os.environ.get("TALOS_BRANCH_ID", "")
root = os.environ.get("TALOS_ROOT", "")
with open(os.environ["FAKE_PI_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps({
        "model": val("--model"),
        "provider": val("--provider"),
        "branch_tag": tag,
        "cwd": str(cwd),
    }) + "\n")
if tag:
    sys.path.insert(0, os.path.join(root, "scripts"))
    from campaign_lib import read_table

    (cwd / "notes").mkdir(exist_ok=True)
    (cwd / "notes" / f"rama-{tag}.txt").write_text(
        f"hallazgo de {tag}\n", encoding="utf-8"
    )
    header, rows = read_table(cwd / "INTENTS.md")
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    open_id = ""
    for row in rows:
        if str(row[index["estado"]]).strip() == "OPEN":
            open_id = str(row[index["id"]]).strip()
            break
    script = os.path.join(root, "scripts", "campaign_state.py")
    if open_id:
        subprocess.run(
            [
                sys.executable, script, "--campaign", str(cwd),
                "fact", "add", "--tag", "VERIFIED",
                "--hecho", f"hallazgo rama {tag}",
                "--artefacto", f"notes/rama-{tag}.txt", "--padre", open_id,
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                sys.executable, script, "--campaign", str(cwd),
                "intent", "done", open_id,
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
else:
    (cwd / "STOP").touch()
print(json.dumps({
    "type": "message_end",
    "message": {
        "role": "assistant",
        "content": [{"type": "text", "text": "ok"}],
        "usage": {"input": 10, "output": 5, "cost": {"total": 0}},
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


class RunBranchesTests(unittest.TestCase):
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
            "PI_PROVIDER": "testprov",
            "PI_MODEL": "model-x",
            "PI_THINKING": "medium",
            "NO_COLOR": "1",
            "MAX_ITERS": "2",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "TALOS_TRANSIENT_RETRIES": "0",
            "TALOS_BRANCHES": "1",
            "TALOS_BRANCH_MAX_ROUNDS": "1",
            "TALOS_BRANCH_TIMEOUT": "30",
            "TALOS_BRANCH_PARALLEL": "2",
            "TALOS_STAGNATION_MODEL": "",
            "TALOS_MODEL_ALLOY": "",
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
            [
                "bash",
                str(self.repo / "scripts" / "new-target.sh"),
                "10.0.0.8",
                name,
            ],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        campaign = self.campaigns / name
        notes = campaign / "notes"
        notes.mkdir(exist_ok=True)
        (notes / "fuente.txt").write_text("fuente base\n", encoding="utf-8")

        def cli(*args: str) -> None:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(self.repo / "scripts" / "campaign_state.py"),
                    "--campaign",
                    str(campaign),
                    *args,
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        cli(
            "intent", "add", "--sources", "F-001", "--accion", "preparar base",
            "--cmd", "true", "--effect", "base lista", "--alineacion", "F1",
            "--familia", "prep",
        )
        cli(
            "fact", "add", "--tag", "VERIFIED", "--hecho", "fuente base",
            "--artefacto", "notes/fuente.txt", "--padre", "I-001",
        )
        cli("intent", "done", "I-001")
        cli("state", "set", "PHASE", "F2")
        (campaign / "ASSETS.md").write_text(
            "# ASSETS\n\n"
            + render_table(
                ASSET_COLUMNS,
                [["A-001", "service", "web", "—", "F-002", "notes/fuente.txt", "CUBIERTO", "F-002", "—"]],
            )
            + "\n",
            encoding="utf-8",
        )
        (campaign / "HYPOTHESES.md").write_text(
            "# HYPOTHESES\n\n"
            + render_table(
                HYPOTHESIS_COLUMNS,
                [
                    ["H-001", "A-001", "F-002", "probar panel admin", "200 con datos", "1", "NUEVA"],
                    ["H-002", "A-001", "F-002", "probar parser lua", "ejecucion controlada", "2", "NUEVA"],
                ],
            )
            + "\n",
            encoding="utf-8",
        )
        (campaign / "DEADENDS.md").write_text(
            "# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n",
            encoding="utf-8",
        )
        integrity_snapshot(campaign)
        return campaign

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

    def test_default_branches_one_runs_only_primary(self) -> None:
        campaign = self._create_campaign("offbox")
        proc = self._run(campaign, {})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        entries = self._entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["branch_tag"], "")
        self.assertFalse((campaign / "logs" / "branches").exists())
        self.assertIn("STATUS: RUNNING", (campaign / "STATE.md").read_text(encoding="utf-8"))

    def test_branches_two_runs_merge_and_accounts(self) -> None:
        campaign = self._create_campaign("branchbox")
        proc = self._run(
            campaign,
            {"TALOS_BRANCHES": "2", "TALOS_BRANCH_MAX_ROUNDS": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        entries = self._entries()
        branch_entries = [item for item in entries if item["branch_tag"]]
        self.assertEqual(len(branch_entries), 2, entries)
        self.assertEqual(len(entries), 3, entries)
        facts = (campaign / "FACTS.md").read_text(encoding="utf-8")
        self.assertIn("hallazgo rama b1-".replace("b1-", ""), facts)
        self.assertIn("hallazgo rama", facts)
        batch_dirs = list((campaign / "logs" / "branches").iterdir())
        self.assertEqual(len(batch_dirs), 1)
        artifacts = list((campaign / "notes" / "branches").glob("*/*/rama-*.txt"))
        self.assertEqual(len(artifacts), 2)
        spend = [
            json.loads(line)
            for line in (campaign / "logs" / "spend.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(sum(1 for item in spend if item.get("role") == "branch"), 2)
        validate = subprocess.run(
            [sys.executable, str(self.repo / "scripts" / "validate.py"), str(campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(validate.returncode, 0, validate.stdout + validate.stderr)
        logs = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((campaign / "logs").glob("loop-*.log"))
        )
        self.assertIn("RAMAS: burst", logs)
        runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
        self.assertIn("imported_facts=2", runmeta)

    def test_branches_flag_invalid_exits_two(self) -> None:
        campaign = self._create_campaign("badbranch")
        proc = subprocess.run(
            [
                "bash",
                str(self.repo / "scripts" / "run.sh"),
                "--branches",
                "5",
                "--dry-run",
                str(campaign),
            ],
            capture_output=True,
            text=True,
            env={**self.env},
            timeout=60,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("TALOS_BRANCHES fuera de 1-4", proc.stderr)

    def test_v1_rejects_branches_fanout(self) -> None:
        campaign = self._create_campaign("v1branch")
        proc = subprocess.run(
            [
                "bash",
                str(self.repo / "scripts" / "run.sh"),
                "--v1",
                "--YOLO",
                "--branches",
                "2",
                "--dry-run",
                str(campaign),
            ],
            capture_output=True,
            text=True,
            env={
                **self.env,
                "TALOS_CAMPAIGN_BUDGET_TOKENS": "50000000",
                "TALOS_AGGRESSIVE": "5",
            },
            timeout=60,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("TALOS_BRANCHES", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
