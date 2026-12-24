#!/usr/bin/env python3
"""Tests for the safe state writer and the state integrity manifest."""
from __future__ import annotations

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
    read_table,
    replace_first_table,
    render_table,
)
from validate import load as load_campaign  # noqa: E402

STATE_WRITER = SCRIPTS / "campaign_state.py"
INTEGRITY = SCRIPTS / "state_integrity.py"
VALIDATOR = SCRIPTS / "validate.py"


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]],
        ) + "\n",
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


class StateWriterTests(unittest.TestCase):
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

    def test_full_cycle_with_escaping_and_backup(self) -> None:
        created = self.run_state(
            "intent", "add",
            "--sources", "F-001",
            "--accion", "probar ruta",
            "--cmd", "curl http://10.0.0.5/",
            "--effect", "artefacto logs/x existe",
            "--gate", "no",
            "--alineacion", "objetivo",
            "--familia", "prueba",
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertEqual(created.stdout.strip(), "I-001")

        fact = self.run_state(
            "fact", "add",
            "--tag", "VERIFIED",
            "--hecho", "ruta a|b responde 200",
            "--comando", "curl -s http://10.0.0.5/a|b",
            "--artefacto", "logs/x",
            "--padre", "I-001",
        )
        self.assertEqual(fact.returncode, 0, fact.stderr)
        self.assertEqual(fact.stdout.strip(), "F-002")
        self.assertIn("ruta a\\|b responde 200", (self.campaign / "FACTS.md").read_text(encoding="utf-8"))

        done = self.run_state("intent", "done", "I-001")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "I-001")
        self.assertFalse(load_campaign(self.campaign)["errors"])
        self.assertTrue((self.campaign / "logs" / "state-backup").is_dir())
        self.assertTrue(list((self.campaign / "logs" / "state-backup").glob("*/FACTS.md")))

        # No se puede cerrar dos veces ni agregar hechos a una intención cerrada.
        again = self.run_state("intent", "done", "I-001")
        self.assertNotEqual(again.returncode, 0)
        orphan = self.run_state(
            "fact", "add", "--tag", "VERIFIED", "--hecho", "x", "--artefacto", "logs/x", "--padre", "I-001"
        )
        self.assertNotEqual(orphan.returncode, 0)
        self.assertIn("OPEN", orphan.stderr)

        dead = self.run_state(
            "deadend", "add", "--primitiva", "scan", "--motivo", "negativo", "--fase", "F1",
            "--cambio", "otra", "--familia", "prueba"
        )
        self.assertEqual(dead.returncode, 0, dead.stderr)
        self.assertEqual(dead.stdout.strip(), "D-001")
        state = self.run_state("state", "set", "NEXT", "continuar", "con", "-", "otra", "primitiva")
        self.assertEqual(state.returncode, 0, state.stderr)
        self.assertIn("NEXT: continuar con - otra primitiva", (self.campaign / "STATE.md").read_text(encoding="utf-8"))

    def test_invalid_intent_rolls_back(self) -> None:
        intents_before = (self.campaign / "INTENTS.md").read_text(encoding="utf-8")
        proc = self.run_state(
            "intent", "add",
            "--sources", "F-999",
            "--accion", "x",
            "--cmd", "true",
            "--effect", "x",
            "--gate", "no",
            "--alineacion", "objetivo",
            "--familia", "prueba",
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("F-999", proc.stderr)
        self.assertEqual((self.campaign / "INTENTS.md").read_text(encoding="utf-8"), intents_before)

    def test_done_requires_child_fact(self) -> None:
        created = self.run_state(
            "intent", "add",
            "--sources", "F-001", "--accion", "x", "--cmd", "true",
            "--effect", "x", "--gate", "no", "--alineacion", "objetivo", "--familia", "prueba",
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        done = self.run_state("intent", "done", "I-001")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("no tiene hecho hijo", done.stderr)


class IntegrityManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        make_campaign(self.campaign)
        # Estado válido con una intención cerrada y un hecho hijo.
        self._run_state(
            "intent", "add", "--sources", "F-001", "--accion", "x", "--cmd", "true",
            "--effect", "x", "--gate", "no", "--alineacion", "objetivo", "--familia", "prueba",
        )
        self._run_state(
            "fact", "add", "--tag", "VERIFIED", "--hecho", "x", "--comando", "true",
            "--artefacto", "logs/x", "--padre", "I-001",
        )
        self._run_state("intent", "done", "I-001")
        snap = subprocess.run(
            [sys.executable, str(INTEGRITY), "snapshot", str(self.campaign)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(snap.returncode, 0, snap.stderr)
        self.assertTrue((self.campaign / "logs" / "state-manifest.json").exists())

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_state(self, *args: str) -> None:
        proc = subprocess.run(
            [sys.executable, str(STATE_WRITER), "--campaign", str(self.campaign), *args],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def errors(self) -> list[str]:
        return load_campaign(self.campaign)["errors"]

    def test_new_facts_are_allowed(self) -> None:
        self.assertEqual(self.errors(), [])
        # Una intención nueva y su hecho no rompen el manifiesto.
        self._run_state(
            "intent", "add", "--sources", "F-002", "--accion", "y", "--cmd", "true",
            "--effect", "y", "--gate", "no", "--alineacion", "objetivo", "--familia", "prueba",
        )
        self._run_state(
            "fact", "add", "--tag", "VERIFIED", "--hecho", "y", "--artefacto", "logs/y", "--padre", "I-002",
        )
        self.assertEqual(self.errors(), [])

    def test_deleted_fact_is_detected(self) -> None:
        path = self.campaign / "FACTS.md"
        original = path.read_text(encoding="utf-8")
        lines = [line for line in original.splitlines() if not line.startswith("| F-002 ")]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        errors = self.errors()
        self.assertTrue(any("hecho histórico eliminado F-002" in e for e in errors), errors)
        path.write_text(original, encoding="utf-8")

    def test_modified_fact_is_detected(self) -> None:
        path = self.campaign / "FACTS.md"
        original = path.read_text(encoding="utf-8")
        header, rows = read_table(path)
        rows[1][2] = "hecho cambiado"
        replace_first_table(path, header, rows)
        errors = self.errors()
        self.assertTrue(any("hecho histórico modificado F-002" in e for e in errors), errors)
        path.write_text(original, encoding="utf-8")

    def test_closed_intent_cannot_be_edited_or_reopened(self) -> None:
        path = self.campaign / "INTENTS.md"
        original = path.read_text(encoding="utf-8")
        header, rows = read_table(path)
        rows[0][4] = "otro comando"
        replace_first_table(path, header, rows)
        errors = self.errors()
        self.assertTrue(any("intención cerrada modificada I-001" in e for e in errors), errors)
        path.write_text(original, encoding="utf-8")
        header, rows = read_table(path)
        rows[0][1] = "OPEN"
        replace_first_table(path, header, rows)
        errors = self.errors()
        self.assertTrue(any("intención cerrada modificada I-001" in e for e in errors), errors)
        path.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
