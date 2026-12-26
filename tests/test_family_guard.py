#!/usr/bin/env python3
"""Tests for the per-family failure budget."""
from __future__ import annotations

import json
import os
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

STATE_WRITER = SCRIPTS / "campaign_state.py"
INTEGRITY = SCRIPTS / "state_integrity.py"
FAMILY_GUARD = SCRIPTS / "family_guard.py"


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]],
        ) + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text("# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n", encoding="utf-8")
    (root / "DEADENDS.md").write_text("# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n", encoding="utf-8")
    (root / "metrics.md").write_text("# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n", encoding="utf-8")
    (root / "TARGET.md").write_text("- IP: 10.0.0.5\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F4\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )


class FamilyGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        make_campaign(self.campaign)
        self.env = {**os.environ, "TALOS_FAMILY_FAILS": "3"}
        self.env.pop("TALOS_FAMILY_FAIL_MODE", None)
        self.env.pop("TALOS_FAMILY_EXHAUST_ACTION", None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_state(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [sys.executable, str(STATE_WRITER), "--campaign", str(self.campaign), *args],
            capture_output=True, text=True, env=self.env, timeout=30,
        )
        if check:
            self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc

    def snapshot(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(INTEGRITY), "snapshot", str(self.campaign)],
            capture_output=True, text=True, env=self.env, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def guard(self, *extra: str) -> str:
        proc = subprocess.run(
            [sys.executable, str(FAMILY_GUARD), *extra, str(self.campaign)],
            capture_output=True, text=True, env=self.env, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def attempt(self, intent_id: str, verified: bool) -> str:
        self.run_state(
            "intent", "add",
            "--sources", "F-001", "--accion", "probar", "--cmd", "true",
            "--effect", "x", "--gate", "no", "--alineacion", "objetivo",
            "--familia", "ssrf-loopback-scan",
        )
        self.snapshot()
        tag = "VERIFIED" if verified else "FAILED"
        self.run_state(
            "fact", "add", "--tag", tag, "--hecho", "resultado",
            "--artefacto", "logs/x", "--padre", intent_id,
        )
        self.run_state("intent", "done", intent_id)
        return self.guard()

    def test_three_failures_block_and_reset(self) -> None:
        for n in range(1, 4):
            out = self.attempt(f"I-{n:03d}", verified=False)
        self.assertEqual(out, "BLOCK ssrf-loopback-scan 3")
        progress = json.loads((self.campaign / "logs" / "family-progress.json").read_text(encoding="utf-8"))
        self.assertTrue(progress["blocked"])
        self.assertEqual(progress["families"]["ssrf-loopback-scan"]["fails"], 3)
        self.assertEqual(self.guard("--start"), "RESET")
        progress = json.loads((self.campaign / "logs" / "family-progress.json").read_text(encoding="utf-8"))
        self.assertFalse(progress["blocked"])
        self.assertEqual(progress["families"], {})

    def test_success_resets_the_family(self) -> None:
        self.attempt("I-001", verified=False)
        self.attempt("I-002", verified=False)
        self.assertEqual(self.attempt("I-003", verified=True), "OK")
        progress = json.loads((self.campaign / "logs" / "family-progress.json").read_text(encoding="utf-8"))
        self.assertEqual(progress["families"]["ssrf-loopback-scan"]["fails"], 0)
        self.assertEqual(self.attempt("I-004", verified=False), "OK")
        self.assertEqual(self.attempt("I-005", verified=False), "OK")
        self.assertEqual(self.attempt("I-006", verified=False), "BLOCK ssrf-loopback-scan 3")

    def test_strict_counts_dropped_and_failed_facts_without_double_count(self) -> None:
        self.snapshot()
        self.run_state(
            "intent", "add",
            "--sources", "F-001", "--accion", "probar", "--cmd", "true",
            "--effect", "x", "--gate", "no", "--alineacion", "objetivo",
            "--familia", "fam-failed",
        )
        for n in (1, 2):
            self.run_state(
                "fact", "add", "--tag", "FAILED", "--hecho", f"fallo {n}",
                "--artefacto", "logs/x", "--padre", "I-001",
            )
        self.run_state("intent", "drop", "I-001")
        self.run_state(
            "intent", "add",
            "--sources", "F-001", "--accion", "probar", "--cmd", "true",
            "--effect", "x", "--gate", "no", "--alineacion", "objetivo",
            "--familia", "fam-dropped",
        )
        self.run_state("intent", "drop", "I-002")
        self.env["TALOS_FAMILY_FAIL_MODE"] = "strict"
        self.env["TALOS_FAMILY_FAILS"] = "10"
        self.assertEqual(self.guard(), "OK")
        progress = json.loads(
            (self.campaign / "logs" / "family-progress.json").read_text(encoding="utf-8")
        )
        self.assertEqual(progress["families"]["fam-failed"]["fails"], 2)
        self.assertEqual(progress["families"]["fam-dropped"]["fails"], 1)

    def test_strict_done_with_verified_and_failed_does_not_reset(self) -> None:
        self.run_state(
            "intent", "add",
            "--sources", "F-001", "--accion", "probar", "--cmd", "true",
            "--effect", "x", "--gate", "no", "--alineacion", "objetivo",
            "--familia", "fam-mix",
        )
        self.snapshot()
        self.run_state(
            "fact", "add", "--tag", "VERIFIED", "--hecho", "funcionó",
            "--artefacto", "logs/x", "--padre", "I-001",
        )
        self.run_state(
            "fact", "add", "--tag", "FAILED", "--hecho", "falló",
            "--artefacto", "logs/x", "--padre", "I-001",
        )
        self.run_state("intent", "done", "I-001")
        (self.campaign / "logs").mkdir(exist_ok=True)
        (self.campaign / "logs" / "family-progress.json").write_text(
            json.dumps(
                {
                    "families": {"fam-mix": {"fails": 2}},
                    "blocked": False,
                    "updated": "2026-01-01T00:00:00+00:00",
                }
            ),
            encoding="utf-8",
        )
        self.env["TALOS_FAMILY_FAIL_MODE"] = "strict"
        self.env["TALOS_FAMILY_FAILS"] = "5"
        self.assertEqual(self.guard(), "OK")
        progress = json.loads(
            (self.campaign / "logs" / "family-progress.json").read_text(encoding="utf-8")
        )
        self.assertEqual(progress["families"]["fam-mix"]["fails"], 3)

    def test_strict_pivot_resets_family_counter(self) -> None:
        self.env["TALOS_FAMILY_FAIL_MODE"] = "strict"
        self.env["TALOS_FAMILY_EXHAUST_ACTION"] = "pivot"
        output = ""
        for n in range(1, 4):
            output = self.attempt(f"I-{n:03d}", verified=False)
        self.assertTrue(output.startswith("PIVOT "), output)
        progress = json.loads(
            (self.campaign / "logs" / "family-progress.json").read_text(encoding="utf-8")
        )
        self.assertEqual(progress["families"]["ssrf-loopback-scan"]["fails"], 0)
        self.assertFalse(progress["blocked"])


if __name__ == "__main__":
    unittest.main()
