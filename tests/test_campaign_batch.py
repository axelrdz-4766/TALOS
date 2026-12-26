#!/usr/bin/env python3
"""Tests for the atomic state batch CLI."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_batch import BatchError, apply_batch  # noqa: E402
from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    read_table,
    render_table,
)

BATCH = SCRIPTS / "campaign_batch.py"

OPEN_INTENT = [
    "I-001",
    "OPEN",
    "F-001",
    "accion inicial",
    "curl http://10.0.0.5/",
    "respuesta observable",
    "no",
    "F1",
    "2026-01-01",
    "fam",
]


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
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, [OPEN_INTENT]) + "\n",
        encoding="utf-8",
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


FACT_OP = {
    "op": "fact_add",
    "tag": "VERIFIED",
    "hecho": "hecho nuevo del batch",
    "artefacto": "notes/x",
    "padre": "I-001",
}
INTENT_ADD_OP = {
    "op": "intent_add",
    "sources": "F-001",
    "accion": "siguiente paso",
    "cmd": "curl http://10.0.0.5/next",
    "effect": "respuesta observable",
    "alineacion": "F2",
    "familia": "fam",
}


class CampaignBatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        make_campaign(self.campaign)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_failed_op_rolls_back_every_tracked_file(self) -> None:
        facts_before = (self.campaign / "FACTS.md").read_bytes()
        intents_before = (self.campaign / "INTENTS.md").read_bytes()
        spec = {
            "version": 1,
            "ops": [
                FACT_OP,
                {"op": "intent_done", "id": "I-001"},
                {**INTENT_ADD_OP, "sources": "F-999"},
            ],
        }
        with self.assertRaises(BatchError):
            apply_batch(self.campaign, spec)
        self.assertEqual((self.campaign / "FACTS.md").read_bytes(), facts_before)
        self.assertEqual((self.campaign / "INTENTS.md").read_bytes(), intents_before)

    def test_auto_order_runs_dependencies_first(self) -> None:
        spec = {
            "version": 1,
            "ops": [
                {"op": "state_set", "key": "PHASE", "value": "F2"},
                {"op": "intent_done", "id": "I-001"},
                INTENT_ADD_OP,
                FACT_OP,
            ],
        }
        results = apply_batch(self.campaign, spec)
        self.assertEqual(results, ["F-002", "I-001", "I-002", "PHASE"])
        _f_header, fact_rows = read_table(self.campaign / "FACTS.md")
        self.assertIn("F-002", [row[0] for row in fact_rows])
        _i_header, intent_rows = read_table(self.campaign / "INTENTS.md")
        states = {row[0]: row[1] for row in intent_rows}
        self.assertEqual(states["I-001"], "DONE")
        self.assertEqual(states["I-002"], "OPEN")
        self.assertIn("PHASE: F2", (self.campaign / "STATE.md").read_text(encoding="utf-8"))

    def test_invalid_spec_does_not_touch_files(self) -> None:
        facts_before = (self.campaign / "FACTS.md").read_bytes()
        with self.assertRaises(BatchError):
            apply_batch(self.campaign, {"version": 1, "ops": [{"op": "nope"}]})
        self.assertEqual((self.campaign / "FACTS.md").read_bytes(), facts_before)

    def test_cli_success_and_errors(self) -> None:
        spec_path = self.campaign / "ops.json"
        spec = {
            "version": 1,
            "ops": [
                {"op": "state_set", "key": "PHASE", "value": "F2"},
                FACT_OP,
            ],
        }
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(BATCH),
                "--campaign",
                str(self.campaign),
                "apply",
                "--file",
                str(spec_path),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["results"], ["F-002", "PHASE"])

        missing = subprocess.run(
            [
                sys.executable,
                str(BATCH),
                "--campaign",
                str(self.campaign),
                "apply",
                "--file",
                str(self.campaign / "no-existe.json"),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(missing.returncode, 2)

        bad = self.campaign / "bad.json"
        bad.write_text('{"version": 1, "ops": []}', encoding="utf-8")
        failed = subprocess.run(
            [
                sys.executable,
                str(BATCH),
                "--campaign",
                str(self.campaign),
                "apply",
                "--file",
                str(bad),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(failed.returncode, 1)
        self.assertFalse(json.loads(failed.stderr)["ok"])


if __name__ == "__main__":
    unittest.main()
