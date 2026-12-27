#!/usr/bin/env python3
"""Tests for isolated branch packets/runner, reaper and accounting."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import branch_packet  # noqa: E402
import branch_runner  # noqa: E402
import campaign_budget  # noqa: E402
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    HYPOTHESIS_COLUMNS,
    render_table,
)
from state_integrity import snapshot as integrity_snapshot  # noqa: E402

FAKE_PI = r"""#!{python}
import json
import os
import subprocess
import sys
import time
from pathlib import Path

args = sys.argv[1:]
if "--version" in args:
    print("fake-pi 1.0")
    sys.exit(0)
cwd = Path.cwd()
tag = os.environ.get("TALOS_BRANCH_ID", "unknown")
root = os.environ.get("TALOS_ROOT", "")
sys.path.insert(0, os.path.join(root, "scripts"))
from campaign_lib import read_table

(cwd / "notes").mkdir(exist_ok=True)
(cwd / "notes" / "rama-prueba.txt").write_text(
    f"hallazgo de {tag}\\n", encoding="utf-8"
)
header, rows = read_table(cwd / "INTENTS.md")
index = {str(name).strip().lower(): i for i, name in enumerate(header)}
open_id = ""
for row in rows:
    if str(row[index["estado"]]).strip() == "OPEN":
        open_id = str(row[index["id"]]).strip()
        break
script = os.path.join(root, "scripts", "campaign_state.py")
if open_id and os.environ.get("FAKE_BRANCH_SLOW") != "1":
    subprocess.run(
        [
            sys.executable, script, "--campaign", str(cwd),
            "fact", "add", "--tag", "VERIFIED",
            "--hecho", f"Efecto probado rama {tag}",
            "--artefacto", "notes/rama-prueba.txt", "--padre", open_id,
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
sleeper = subprocess.Popen(
    ["sleep", "30"], start_new_session=True,
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
(cwd / "sleep.pid").write_text(str(sleeper.pid), encoding="utf-8")
if os.environ.get("FAKE_BRANCH_SLOW") == "1":
    time.sleep(30)
print(json.dumps({
    "type": "message_end",
    "message": {
        "role": "assistant",
        "content": [{"type": "text", "text": "rama ok"}],
        "usage": {"input": 100, "output": 50, "cost": {"total": 0}},
    },
}))
""".replace("{python}", sys.executable)


def _pid_dead_or_zombie(pid: int) -> bool:
    path = Path(f"/proc/{pid}/stat")
    if not path.exists():
        return True
    try:
        text = path.read_text(encoding="utf-8")
        state = text.rsplit(")", 1)[1].strip().split()[0]
        return state == "Z"
    except (OSError, IndexError):
        return True


class BranchRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.env = {
            **os.environ,
            "CAMPAIGNS_DIR": str(self.campaigns),
            "NO_COLOR": "1",
        }
        created = subprocess.run(
            ["bash", str(REPO / "scripts" / "new-target.sh"), "10.0.0.8", "branchbox"],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "branchbox"
        notes = self.campaign / "notes"
        notes.mkdir(exist_ok=True)
        (notes / "fuente.txt").write_text("fuente base\n", encoding="utf-8")

        def cli(*args: str) -> None:
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "campaign_state.py"), "--campaign", str(self.campaign), *args],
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
        (self.campaign / "ASSETS.md").write_text(
            "# ASSETS\n\n"
            + render_table(
                ASSET_COLUMNS,
                [["A-001", "service", "web", "—", "F-002", "notes/fuente.txt", "CUBIERTO", "F-002", "—"]],
            )
            + "\n",
            encoding="utf-8",
        )
        (self.campaign / "HYPOTHESES.md").write_text(
            "# HYPOTHESES\n\n"
            + render_table(
                HYPOTHESIS_COLUMNS,
                [
                    ["H-001", "A-001", "F-002", "probar panel admin", "200 con datos", "1", "NUEVA"],
                    ["H-002", "A-001", "F-002", "probar parser lua", "ejecucion controlada", "2", "NUEVA"],
                    ["H-003", "A-001", "F-002", "probar dbus helper", "servicio expuesto", "3", "EN_PRUEBA"],
                ],
            )
            + "\n",
            encoding="utf-8",
        )
        (self.campaign / "DEADENDS.md").write_text(
            "# DEADENDS\n\n"
            + render_table(
                DEADEND_COLUMNS,
                [["D-001", "scan", "h", "parser lua sin resultado", "F1", "2026-01-01", "otra", "fam"]],
            )
            + "\n",
            encoding="utf-8",
        )
        integrity_snapshot(self.campaign)
        self.fake_pi = self.root / "fake_pi.py"
        self.fake_pi.write_text(FAKE_PI, encoding="utf-8")
        self.fake_pi.chmod(0o755)

    def _table_hashes(self) -> dict[str, str]:
        names = (
            "FACTS.md",
            "INTENTS.md",
            "DEADENDS.md",
            "ASSETS.md",
            "HYPOTHESES.md",
            "STATE.md",
            "TARGET.md",
            "HINTS.md",
            "logs/state-manifest.json",
        )
        out = {}
        for name in names:
            path = self.campaign / name
            out[name] = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else ""
        return out

    def test_select_hypotheses_priority_and_invalid_sources(self) -> None:
        selected = branch_packet.select_hypotheses(self.campaign, 2)
        self.assertEqual([item["id"] for item in selected], ["H-001", "H-002"])
        with self.assertRaises(ValueError):
            branch_packet.branch_dir_name("../bad", 1)
        bad = self.root / "badcamp"
        bad.mkdir()
        (bad / "FACTS.md").write_text(
            "# FACTS\n\n"
            + render_table(
                FACT_COLUMNS,
                [["F-001", "VERIFIED", "target", "—", "TARGET.md", "2026-01-01", "—"]],
            )
            + "\n",
            encoding="utf-8",
        )
        (bad / "HYPOTHESES.md").write_text(
            "# HYPOTHESES\n\n"
            + render_table(
                HYPOTHESIS_COLUMNS,
                [["H-004", "A-001", "F-999", "mala", "x", "1", "NUEVA"]],
            )
            + "\n",
            encoding="utf-8",
        )
        self.assertEqual(branch_packet.select_hypotheses(bad, 2), [])

    def test_run_batch_isolation_accounting_and_reaper(self) -> None:
        before = self._table_hashes()
        hyps = branch_packet.select_hypotheses(self.campaign, 2)
        batch = branch_runner.run_batch(
            self.campaign,
            hyps,
            parallel=2,
            timeout_s=30,
            pi_bin=str(self.fake_pi),
            provider="prov",
            model="model-x",
            batch_id="batch-test-1",
        )
        self.assertEqual(len(batch["branches"]), 2, batch)
        for result in batch["branches"]:
            self.assertTrue(result["finished"], result)
            self.assertEqual(result["open_intents"], 0, result)
            self.assertGreaterEqual(result["verified_count"], 1, result)
            branch_dir = Path(result["branch_dir"])
            facts = (branch_dir / "FACTS.md").read_text(encoding="utf-8")
            self.assertIn("Efecto probado rama", facts)
            self.assertTrue((branch_dir / "notes" / "rama-prueba.txt").is_file())
            self.assertFalse(result["scope_tampered"])
            self.assertTrue((branch_dir / "branch-result.json").is_file())
        self.assertEqual(before, self._table_hashes())
        # Each branch closes its open intent and leaves closed count >= 1.
        self.assertTrue(all(item["closed_intents"] >= 1 for item in batch["branches"]))
        spend = campaign_budget.read_spend(self.campaign)
        branch_entries = [item for item in spend if item.get("role") == "branch"]
        self.assertEqual(len(branch_entries), 2)
        total = sum(int(item.get("total_tokens", 0)) for item in branch_entries)
        self.assertEqual(total, 300)
        self.assertEqual(batch["total_branch_tokens"], 300)
        sync = campaign_budget.sync_raw_logs(self.campaign)
        self.assertEqual(sync, 0)
        self.assertEqual(
            sum(int(item.get("total_tokens", 0)) for item in campaign_budget.read_spend(self.campaign)),
            total,
        )
        for result in batch["branches"]:
            pid = int((Path(result["branch_dir"]) / "sleep.pid").read_text(encoding="utf-8"))
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not _pid_dead_or_zombie(pid):
                time.sleep(0.1)
            self.assertTrue(_pid_dead_or_zombie(pid), f"sleep {pid} sigue vivo")
            self.assertEqual(
                branch_runner.find_tagged_pids(
                    branch_runner.BRANCH_TAG_ENV, result["branch_id"] and f"batch-test-1-{result['branch_id']}"
                ),
                [],
            )

    def test_slow_branch_times_out_and_reaps_children(self) -> None:
        before = self._table_hashes()
        hyps = branch_packet.select_hypotheses(self.campaign, 2)
        with mock.patch.dict(os.environ, {"FAKE_BRANCH_SLOW": "1"}, clear=False):
            started = time.monotonic()
            batch = branch_runner.run_batch(
                self.campaign,
                hyps,
                parallel=2,
                timeout_s=2,
                pi_bin=str(self.fake_pi),
                provider="prov",
                model="model-x",
                batch_id="batch-slow-1",
            )
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 25)
        self.assertEqual(len(batch["branches"]), 2)
        for result in batch["branches"]:
            self.assertTrue(result["timed_out"], result)
            self.assertEqual(
                branch_runner.find_tagged_pids(
                    branch_runner.BRANCH_TAG_ENV,
                    f"batch-slow-1-{result['branch_id']}",
                ),
                [],
            )
        self.assertEqual(before, self._table_hashes())

    @unittest.skipUnless(sys.platform.startswith("linux"), "linux /proc")
    def test_reap_only_tagged_processes(self) -> None:
        tag = "tag-aislamiento-test"
        tagged = subprocess.Popen(
            ["sleep", "30"],
            env={**os.environ, "TALOS_BRANCH_ID": tag},
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        control = subprocess.Popen(
            ["sleep", "30"],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(control.kill)
        try:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not branch_runner.find_tagged_pids(
                "TALOS_BRANCH_ID", tag
            ):
                time.sleep(0.05)
            pids = branch_runner.reap_tagged_processes(tag, grace_s=0.5)
            self.assertIn(tagged.pid, pids)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not _pid_dead_or_zombie(tagged.pid):
                time.sleep(0.05)
            self.assertTrue(_pid_dead_or_zombie(tagged.pid))
            self.assertIsNone(control.poll())
            self.assertNotIn(control.pid, pids)
        finally:
            try:
                tagged.kill()
            except OSError:
                pass

    def test_shared_quarantine_file_override(self) -> None:
        branch_dir = self.root / "branch-q"
        (branch_dir / "logs").mkdir(parents=True)
        artifact = branch_dir / "notes" / "malo.txt"
        artifact.parent.mkdir()
        artifact.write_text("malware\n", encoding="utf-8")
        canonical_q = self.campaign / "logs" / "quarantine.json"
        env = {
            **os.environ,
            "TALOS_QUARANTINE_FILE": str(canonical_q),
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "quarantine.py"),
                "mark",
                str(branch_dir),
                str(artifact),
                "--reason",
                "malware",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(canonical_q.is_file())
        self.assertIn("malware", canonical_q.read_text(encoding="utf-8"))
        self.assertFalse((branch_dir / "logs" / "quarantine.json").exists())
        self.assertTrue(Path(str(canonical_q) + ".lock").exists())


if __name__ == "__main__":
    unittest.main()
