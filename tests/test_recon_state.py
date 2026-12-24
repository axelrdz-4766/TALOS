#!/usr/bin/env python3
"""Tests for the safe recon ledger writer (ASSETS.md / HYPOTHESES.md)."""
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
    ASSET_COLUMNS,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    HYPOTHESIS_COLUMNS,
    INTENT_COLUMNS,
    LEGACY_ASSET_COLUMNS,
    METRIC_COLUMNS,
    read_table,
    render_table,
)
from validate import load as load_campaign  # noqa: E402

RECON = SCRIPTS / "recon_state.py"
STATE_WRITER = SCRIPTS / "campaign_state.py"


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


class ReconStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        make_campaign(self.campaign)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_recon(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(RECON), "--campaign", str(self.campaign), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def run_state(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(STATE_WRITER), "--campaign", str(self.campaign), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def add_asset(self, **overrides: str) -> subprocess.CompletedProcess[str]:
        values = {
            "tipo": "port",
            "valor": "80/tcp",
            "origen": "nmap",
            "evidencia": "logs/nmap.txt",
            "hechos": "F-001",
        }
        values.update(overrides)
        args = ["asset", "add"]
        for key, value in values.items():
            args += [f"--{key}", value]
        return self.run_recon(*args)

    def add_hypothesis(self, **overrides: str) -> subprocess.CompletedProcess[str]:
        values = {
            "activos": "A-001",
            "fuentes": "F-001",
            "hipotesis": "probar /status",
            "prediccion": "200 con JSON de upstreams",
            "prioridad": "1",
        }
        values.update(overrides)
        args = ["hyp", "add"]
        for key, value in values.items():
            args += [f"--{key}", value]
        return self.run_recon(*args)

    def test_legacy_campaign_without_ledger_is_valid(self) -> None:
        self.assertFalse((self.campaign / "ASSETS.md").exists())
        result = load_campaign(self.campaign)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["assets"], {})
        self.assertEqual(result["hypotheses"], {})

    def test_asset_add_creates_files_and_links_fact(self) -> None:
        proc = self.add_asset()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "A-001")
        self.assertTrue((self.campaign / "ASSETS.md").is_file())
        self.assertTrue((self.campaign / "HYPOTHESES.md").is_file())
        header, rows = read_table(self.campaign / "ASSETS.md")
        self.assertEqual(
            header,
            ["ID", "tipo", "valor", "padre", "origen", "evidencia", "cobertura", "hechos", "motivo"],
        )
        self.assertEqual(rows[0][0], "A-001")
        self.assertEqual(rows[0][5], "logs/nmap.txt")
        self.assertFalse(load_campaign(self.campaign)["errors"])

    def test_duplicate_asset_key_is_rejected_and_rolled_back(self) -> None:
        self.assertEqual(self.add_asset().returncode, 0)
        before = (self.campaign / "ASSETS.md").read_text(encoding="utf-8")
        proc = self.add_asset()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("duplicado", proc.stderr)
        self.assertEqual((self.campaign / "ASSETS.md").read_text(encoding="utf-8"), before)

    def test_asset_motivo_is_stored_and_editable(self) -> None:
        proc = self.add_asset(motivo="requiere auth; se prueba tras foothold")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, rows = read_table(self.campaign / "ASSETS.md")
        self.assertEqual(rows[0][8], "requiere auth; se prueba tras foothold")
        proc = self.run_recon("asset", "set", "A-001", "--motivo", "ya no aplica")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, rows = read_table(self.campaign / "ASSETS.md")
        self.assertEqual(rows[0][8], "ya no aplica")

    def test_legacy_asset_header_validates_and_upgrades_on_write(self) -> None:
        (self.campaign / "ASSETS.md").write_text(
            "# ASSETS\n\n"
            + render_table(
                LEGACY_ASSET_COLUMNS,
                [["A-001", "port", "80/tcp", "—", "nmap", "logs/nmap.txt", "SIN_PROBAR", "F-001"]],
            )
            + "\n",
            encoding="utf-8",
        )
        self.assertFalse(load_campaign(self.campaign)["errors"])
        proc = self.run_recon("asset", "set", "A-001", "--cobertura", "CUBIERTO")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        header, rows = read_table(self.campaign / "ASSETS.md")
        self.assertEqual(header, ["ID", "tipo", "valor", "padre", "origen", "evidencia", "cobertura", "hechos", "motivo"])
        self.assertEqual(rows[0][8], "—")

    def test_asset_set_updates_coverage_and_rolls_back_on_bad_fact(self) -> None:
        self.assertEqual(self.add_asset().returncode, 0)
        proc = self.run_recon("asset", "set", "A-001", "--cobertura", "CUBIERTO")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, rows = read_table(self.campaign / "ASSETS.md")
        self.assertEqual(rows[0][6], "CUBIERTO")
        before = (self.campaign / "ASSETS.md").read_text(encoding="utf-8")
        bad = self.run_recon("asset", "set", "A-001", "--hechos", "F-999")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("F-999", bad.stderr)
        self.assertEqual((self.campaign / "ASSETS.md").read_text(encoding="utf-8"), before)

    def test_asset_parent_cycle_is_rejected(self) -> None:
        self.assertEqual(self.add_asset(tipo="host", valor="10.0.0.5", padre="—").returncode, 0)
        self.assertEqual(
            self.add_asset(valor="80/tcp", padre="A-001").returncode, 0
        )
        before = (self.campaign / "ASSETS.md").read_text(encoding="utf-8")
        proc = self.run_recon("asset", "set", "A-001", "--padre", "A-002")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ciclo", proc.stderr)
        self.assertEqual((self.campaign / "ASSETS.md").read_text(encoding="utf-8"), before)

    def test_hypothesis_add_set_and_promote(self) -> None:
        self.assertEqual(self.add_asset().returncode, 0)
        proc = self.add_hypothesis()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "H-001")
        set_proc = self.run_recon("hyp", "set", "H-001", "--estado", "EN_PRUEBA")
        self.assertEqual(set_proc.returncode, 0, set_proc.stderr)
        _, rows = read_table(self.campaign / "HYPOTHESES.md")
        self.assertEqual(rows[0][6], "EN_PRUEBA")

        intent = self.run_state(
            "intent", "add",
            "--sources", "F-001",
            "--accion", "probar /status",
            "--cmd", "curl http://10.0.0.5/status",
            "--effect", "artefacto con upstreams",
            "--gate", "no",
            "--alineacion", "objetivo",
            "--familia", "recon-edge",
        )
        self.assertEqual(intent.returncode, 0, intent.stderr)
        promote = self.run_recon("hyp", "set", "H-001", "--estado", "PROMOVIDA:I-001")
        self.assertEqual(promote.returncode, 0, promote.stderr)
        self.assertFalse(load_campaign(self.campaign)["errors"])

    def test_hypothesis_rejects_missing_references_and_rolls_back(self) -> None:
        self.assertEqual(self.add_asset().returncode, 0)
        before = (self.campaign / "HYPOTHESES.md").read_text(encoding="utf-8")
        proc = self.add_hypothesis(activos="A-999")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("A-999", proc.stderr)
        self.assertEqual((self.campaign / "HYPOTHESES.md").read_text(encoding="utf-8"), before)


class ReconValidationTests(unittest.TestCase):
    def test_invalid_asset_type_and_hypothesis_state_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            (campaign / "ASSETS.md").write_text(
                "# ASSETS\n\n"
                + render_table(
                    ASSET_COLUMNS,
                    [["A-001", "inventado", "x", "—", "nmap", "logs/x", "SIN_PROBAR", "F-001"]],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "HYPOTHESES.md").write_text(
                "# HYPOTHESES\n\n"
                + render_table(
                    HYPOTHESIS_COLUMNS,
                    [["H-001", "A-001", "F-001", "h", "p", "1", "OTRO"]],
                )
                + "\n",
                encoding="utf-8",
            )
            errors = load_campaign(campaign)["errors"]
            self.assertTrue(any("tipo inválido" in error for error in errors), errors)
            self.assertTrue(any("estado inválido" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
