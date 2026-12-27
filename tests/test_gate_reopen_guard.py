#!/usr/bin/env python3
"""Tests for gate_reopen_guard.py counters and CLI."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import FACT_COLUMNS, render_table  # noqa: E402
from gate_reopen_guard import (  # noqa: E402
    count_verified,
    post_gates,
    register_gate_event,
    signature_for,
)

SCRIPT = SCRIPTS / "gate_reopen_guard.py"


class GateReopenGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        (self.campaign / "logs").mkdir(parents=True)
        self.write_facts([["F-001", "VERIFIED", "target", "—", "TARGET.md", "2026-01-01", "—"]])

    def write_facts(self, rows) -> None:
        (self.campaign / "FACTS.md").write_text(
            "# FACTS\n\n" + render_table(FACT_COLUMNS, rows) + "\n",
            encoding="utf-8",
        )

    def test_signature_normalizes_ids_and_whitespace(self) -> None:
        a = signature_for("PROOF", "Falta  PROOF en  F-012\npara root")
        b = signature_for("PROOF", "falta proof en f-099 para root")
        self.assertEqual(a, b)
        self.assertNotEqual(a, signature_for("ROOTSVC", "falta proof en f-099 para root"))
        self.assertEqual(len(a), 12)

    def test_register_blocks_after_limit_and_resets_on_new_verified(self) -> None:
        source = "Falta prueba de efecto en F-010"
        self.assertEqual(
            register_gate_event(self.campaign, "PROOF", source, max_reopen=2)["action"],
            "allow",
        )
        self.assertEqual(
            register_gate_event(self.campaign, "PROOF", source, max_reopen=2)["action"],
            "allow",
        )
        blocked = register_gate_event(self.campaign, "PROOF", source, max_reopen=2)
        self.assertEqual(blocked["action"], "block")
        self.assertEqual(blocked["count"], 3)
        self.write_facts(
            [
                ["F-001", "VERIFIED", "target", "—", "TARGET.md", "2026-01-01", "—"],
                ["F-002", "VERIFIED", "nuevo", "—", "notes/x", "2026-01-01", "—"],
            ]
        )
        reset = register_gate_event(self.campaign, "PROOF", source, max_reopen=2)
        self.assertEqual(reset["action"], "allow")
        self.assertEqual(reset["count"], 1)
        self.assertEqual(count_verified(self.campaign), 2)

    def test_max_zero_disables_without_state(self) -> None:
        result = register_gate_event(self.campaign, "PROOF", "x", max_reopen=0)
        self.assertEqual(result["action"], "off")
        self.assertFalse((self.campaign / "logs" / "gate-reopen-state.json").exists())

    def test_cli_register_exit_codes(self) -> None:
        args = [
            sys.executable,
            str(SCRIPT),
            "register",
            "--campaign",
            str(self.campaign),
            "--gate",
            "PROOF",
            "--max",
            "1",
        ]
        (self.campaign / "logs" / "PROOF_REVIEW.md").write_text(
            "# PRUEBA DE EFECTO INCOMPLETA\nFalta proof en F-001\n",
            encoding="utf-8",
        )
        first = subprocess.run(args, capture_output=True, text=True, timeout=30)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(json.loads(first.stdout)["action"], "allow")
        second = subprocess.run(args, capture_output=True, text=True, timeout=30)
        self.assertEqual(second.returncode, 10, second.stderr)
        self.assertEqual(json.loads(second.stdout)["action"], "block")

    def test_post_gates_only_counts_reopenings(self) -> None:
        self.assertEqual(
            post_gates(self.campaign, "DONE", "RUNNING")["action"], "allow"
        )
        self.assertEqual(
            post_gates(self.campaign, "RUNNING", "DONE")["action"], "allow"
        )
        before = json.loads(
            (self.campaign / "logs" / "gate-reopen-state.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            sum(int(v.get("count", 0)) for v in before["by_key"].values()), 1
        )
        self.assertEqual(
            post_gates(self.campaign, "RUNNING", "RUNNING", "F7", "F6")["action"],
            "allow",
        )
        state = json.loads(
            (self.campaign / "logs" / "gate-reopen-state.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            sum(int(v.get("count", 0)) for v in state["by_key"].values()), 2
        )
        with mock.patch.dict(os.environ, {"TALOS_GATE_REOPEN_MAX": "2"}):
            blocked = post_gates(self.campaign, "DONE", "RUNNING")
            self.assertEqual(blocked["action"], "block")


if __name__ == "__main__":
    unittest.main()
