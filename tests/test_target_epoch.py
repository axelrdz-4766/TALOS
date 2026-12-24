#!/usr/bin/env python3
"""Tests for target-IP change detection and re-baseline."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)

TARGET_EPOCH = SCRIPTS / "target_epoch.py"
STATE_WRITER = SCRIPTS / "campaign_state.py"
VALIDATOR = SCRIPTS / "validate.py"


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    facts = [
        ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
        ["F-002", "VERIFIED", "baseline anterior", "nmap", "logs/x", "2026-01-01", "I-001"],
    ]
    intents = [[
        "I-001", "OPEN", "F-001", "baseline", "nmap 10.0.0.5", "x", "no", "objetivo", "2026-01-01", "scan",
    ]]
    (root / "FACTS.md").write_text("# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n", encoding="utf-8")
    (root / "INTENTS.md").write_text("# INTENTS\n\n" + render_table(INTENT_COLUMNS, intents) + "\n", encoding="utf-8")
    (root / "DEADENDS.md").write_text("# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n", encoding="utf-8")
    (root / "metrics.md").write_text("# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n", encoding="utf-8")
    (root / "TARGET.md").write_text("- IP: 10.0.0.5\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F6\nAUTONOMY: low\nFOOTHOLD: si\nCREDS: 1\n"
        "TARGET_EPOCH: 1\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )


class TargetEpochTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "box"
        make_campaign(self.root)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_cmd(self, script: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [sys.executable, str(script), *args], capture_output=True, text=True, timeout=30
        )
        if check:
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        return proc

    def validate(self, check: bool = False) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(VALIDATOR, str(self.root), "--json", check=check)

    def test_ip_change_marks_old_facts_and_intents_stale(self) -> None:
        self.run_cmd(TARGET_EPOCH, "ensure", str(self.root))
        (self.root / "TARGET.md").write_text("- IP: 10.0.0.6\n", encoding="utf-8")
        changed = self.run_cmd(TARGET_EPOCH, "ensure", str(self.root))
        self.assertIn("CHANGED 10.0.0.5 -> 10.0.0.6 epoch=2", changed.stdout)
        state = (self.root / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("TARGET: 10.0.0.6", state)
        self.assertIn("TARGET_EPOCH: 2", state)
        self.assertIn("PHASE: F1", state)
        self.assertIn("FOOTHOLD: no", state)
        self.assertIn("CREDS: 0", state)
        self.assertIn("TARGET CAMBIÓ", state)
        epoch = __import__("json").loads((self.root / "logs" / "target-epochs.json").read_text(encoding="utf-8"))
        self.assertIn("F-002", epoch["stale_facts"])
        self.assertNotIn("F-001", epoch["stale_facts"])
        self.assertIn("I-001", epoch["stale_intents"])

        rejected = self.validate()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("época anterior", rejected.stdout)

        self.run_cmd(STATE_WRITER, "--campaign", str(self.root), "intent", "drop", "I-001")
        self.run_cmd(
            STATE_WRITER, "--campaign", str(self.root), "intent", "add",
            "--sources", "F-001", "--accion", "re-baseline", "--cmd", "true",
            "--effect", "x", "--gate", "no", "--alineacion", "objetivo", "--familia", "baseline",
        )
        self.assertEqual(self.validate().returncode, 0)

        self.run_cmd(
            STATE_WRITER, "--campaign", str(self.root), "fact", "add",
            "--tag", "VERIFIED", "--hecho", "nuevo target", "--artefacto", "logs/new", "--padre", "I-002",
        )
        self.run_cmd(STATE_WRITER, "--campaign", str(self.root), "intent", "done", "I-002")

        stale_source = self.run_cmd(
            STATE_WRITER, "--campaign", str(self.root), "intent", "add",
            "--sources", "F-002", "--accion", "viejo", "--cmd", "true",
            "--effect", "x", "--gate", "no", "--alineacion", "objetivo", "--familia", "old",
            check=False,
        )
        self.assertNotEqual(stale_source.returncode, 0)
        self.assertIn("época anterior", stale_source.stderr)


if __name__ == "__main__":
    unittest.main()
