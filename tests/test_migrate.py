#!/usr/bin/env python3
"""Tests for the SCHEMA 2 -> 3 migration (family columns)."""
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
    LEGACY_DEADEND_COLUMNS,
    LEGACY_INTENT_COLUMNS,
    METRIC_COLUMNS,
    read_table,
    render_table,
)

MIGRATE = SCRIPTS / "migrate_campaign.py"
VALIDATOR = SCRIPTS / "validate.py"


class MigrateTests(unittest.TestCase):
    def test_schema2_to_schema3_adds_family_and_validates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "box"
            (root / "logs").mkdir(parents=True)
            (root / "FACTS.md").write_text(
                "# FACTS\n\n" + render_table(
                    FACT_COLUMNS,
                    [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]],
                ) + "\n",
                encoding="utf-8",
            )
            legacy_intent = [
                "I-001", "OPEN", "F-001", "probar", "true", "efecto", "no", "objetivo", "2026-01-01",
            ]
            (root / "INTENTS.md").write_text(
                "# INTENTS\n\n" + render_table(LEGACY_INTENT_COLUMNS, [legacy_intent]) + "\n",
                encoding="utf-8",
            )
            legacy_dead = [
                "D-001", "scan", "hash", "negativo", "F4", "2026-01-01", "otra primitiva",
            ]
            (root / "DEADENDS.md").write_text(
                "# DEADENDS\n\n" + render_table(LEGACY_DEADEND_COLUMNS, [legacy_dead]) + "\n",
                encoding="utf-8",
            )
            (root / "metrics.md").write_text(
                "# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n", encoding="utf-8"
            )
            (root / "TARGET.md").write_text("- IP: 10.0.0.5\n", encoding="utf-8")
            (root / "STATE.md").write_text(
                "TARGET: 10.0.0.5\nSCHEMA: 2\nPHASE: F1\nAUTONOMY: low\nSTATUS: RUNNING\n",
                encoding="utf-8",
            )
            (root / "logs" / "state-manifest.json").write_text("{}", encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(MIGRATE), str(root)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            fact_header, _ = read_table(root / "FACTS.md")
            intent_header, intent_rows = read_table(root / "INTENTS.md")
            dead_header, dead_rows = read_table(root / "DEADENDS.md")
            self.assertEqual(fact_header, FACT_COLUMNS)
            self.assertEqual(intent_header, INTENT_COLUMNS)
            self.assertEqual(dead_header, DEADEND_COLUMNS)
            self.assertEqual(intent_rows[0][9], "sin-familia")
            self.assertEqual(dead_rows[0][7], "sin-familia")
            self.assertIn("SCHEMA: 3", (root / "STATE.md").read_text(encoding="utf-8"))
            self.assertFalse((root / "logs" / "state-manifest.json").exists())
            check = subprocess.run(
                [sys.executable, str(VALIDATOR), str(root), "--json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
