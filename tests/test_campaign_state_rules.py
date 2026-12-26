#!/usr/bin/env python3
"""Tests for campaign_state pre-DONE checks and deadend field validation."""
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
    read_table,
    render_table,
)

STATE_WRITER = SCRIPTS / "campaign_state.py"


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n"
        + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]],
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "DEADENDS.md").write_text(
        "# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "metrics.md").write_text(
        "# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "TARGET.md").write_text("- IP: 10.0.0.5\n- Hostname:\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F1\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )


class CampaignStateRulesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        make_campaign(self.campaign)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_state(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(STATE_WRITER), "--campaign", str(self.campaign), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def deadend_rows(self) -> list[list[str]]:
        _header, rows = read_table(self.campaign / "DEADENDS.md")
        return rows

    def test_deadend_fase_rejects_fact_id(self) -> None:
        proc = self.run_state(
            "deadend", "add",
            "--primitiva", "service-exploit",
            "--motivo", "sin movimiento",
            "--fase", "F-043",
            "--cambio", "otra primitiva",
            "--familia", "fam",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("--fase", proc.stderr)
        self.assertEqual(self.deadend_rows(), [])

    def test_deadend_fase_is_normalized_to_uppercase(self) -> None:
        proc = self.run_state(
            "deadend", "add",
            "--primitiva", "service-exploit",
            "--motivo", "sin movimiento",
            "--fase", "f6",
            "--cambio", "otra primitiva",
            "--familia", "fam",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.deadend_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][4], "F6")

    def test_deadend_primitiva_rejects_fact_id(self) -> None:
        proc = self.run_state(
            "deadend", "add",
            "--primitiva", "F-043",
            "--motivo", "sin movimiento",
            "--fase", "F6",
            "--cambio", "otra primitiva",
            "--familia", "fam",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("--primitiva", proc.stderr)
        self.assertEqual(self.deadend_rows(), [])

    def test_deadend_cambio_rejects_fact_id(self) -> None:
        proc = self.run_state(
            "deadend", "add",
            "--primitiva", "service-exploit",
            "--motivo", "sin movimiento",
            "--fase", "F6",
            "--cambio", "F-043",
            "--familia", "fam",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("--cambio", proc.stderr)
        self.assertEqual(self.deadend_rows(), [])

    def test_status_done_requires_complete_closure_documents(self) -> None:
        (self.campaign / "POSTMORTEM.md").write_text(
            "# POSTMORTEM\n\n"
            "## 1. Resultado\n- (completar: resultado)\n",
            encoding="utf-8",
        )
        before = (self.campaign / "STATE.md").read_bytes()
        proc = self.run_state("state", "set", "STATUS", "DONE")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cierre documental incompleto", proc.stderr)
        self.assertEqual((self.campaign / "STATE.md").read_bytes(), before)
        self.assertFalse((self.campaign / "logs" / "state-backup").exists())


if __name__ == "__main__":
    unittest.main()
