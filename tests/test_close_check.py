#!/usr/bin/env python3
"""Tests for the strict closure-report check."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import FACT_COLUMNS, INTENT_COLUMNS, render_table  # noqa: E402
from close_check import check  # noqa: E402

CLOSE = SCRIPTS / "close_check.py"

FINDINGS = """# FINDINGS

| fase | hallazgo | comando | artefacto | ts | impacto |
| --- | --- | --- | --- | --- | --- |
| F1 | target | nmap | logs/x | 2026-01-01 | demo |

## Cadena
F-001 -> cierre
"""

POSTMORTEM = """# POSTMORTEM — demo

## 1. Resultado
- Estado final: DONE

## 2. Dónde se atoró
- nada

## 3. Qué costó más
- nada

## 4. Vectores descartados
- ninguno

## 5. Cambios propuestos
- protocolo

## 6. Próxima caja
- nada
"""


def make_campaign(root: Path, status: str = "DONE") -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target", "—", "TARGET.md", "2026-01-01", "—"]],
        ) + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text("# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        f"TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F9\nAUTONOMY: low\nSTATUS: {status}\n",
        encoding="utf-8",
    )
    (root / "FINDINGS.md").write_text(FINDINGS, encoding="utf-8")
    (root / "POSTMORTEM.md").write_text(POSTMORTEM, encoding="utf-8")


class CloseCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "box"
        make_campaign(self.root)
        self.cmd = [sys.executable, str(CLOSE), str(self.root)]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_check(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(self.cmd, capture_output=True, text=True, timeout=30)

    def test_complete_reports_pass(self) -> None:
        proc = self.run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_missing_findings_and_skeleton_postmortem_fail(self) -> None:
        (self.root / "FINDINGS.md").write_text(
            "# FINDINGS\n\n| fase | hallazgo | comando | artefacto | ts | impacto |\n"
            "| --- | --- | --- | --- | --- | --- |\n\n## Cadena\n",
            encoding="utf-8",
        )
        (self.root / "POSTMORTEM.md").write_text(
            "# POSTMORTEM\n\nGenerado (esqueleto automático; completar editar).\n\n"
            "## 1. Resultado\n- (completar: falta)\n",
            encoding="utf-8",
        )
        proc = self.run_check()
        self.assertNotEqual(proc.returncode, 0)
        out = proc.stdout
        self.assertIn("FINDINGS.md no tiene filas de hallazgos", out)
        self.assertIn("FINDINGS.md: la sección '## Cadena' está vacía", out)
        self.assertIn("esqueleto automático", out)
        self.assertIn("(completar", out)

    def test_chain_rows_without_findings_table_pass(self) -> None:
        (self.root / "FINDINGS.md").write_text(
            "# FINDINGS\n\n"
            "| fase | hallazgo | comando | artefacto | ts | impacto |\n"
            "| --- | --- | --- | --- | --- | --- |\n\n"
            "## Cadena\n"
            "| F2 | hallazgo en la cadena | true | logs/x | 2026-01-01 | demo |\n",
            encoding="utf-8",
        )
        # El postmortem puede no tener la sección 6; las 1-5 son las exigidas.
        (self.root / "POSTMORTEM.md").write_text(
            POSTMORTEM.split("## 6. Próxima caja")[0], encoding="utf-8"
        )
        proc = self.run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_running_campaign_is_skipped(self) -> None:
        make_campaign(self.root, status="RUNNING")
        proc = self.run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_blocked_campaign_also_requires_reports(self) -> None:
        make_campaign(self.root, status="BLOCKED")
        (self.root / "POSTMORTEM.md").unlink()
        proc = self.run_check()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("POSTMORTEM.md no existe", proc.stdout)

    def test_ignore_status_checks_documents_on_running_campaign(self) -> None:
        make_campaign(self.root, status="RUNNING")
        (self.root / "POSTMORTEM.md").write_text(
            "# POSTMORTEM — demo\n\n"
            "## Resultado\n- ok\n",
            encoding="utf-8",
        )
        self.assertEqual(check(self.root), [])
        errors = check(self.root, require_closed_status=False)
        section_errors = [item for item in errors if "falta la sección" in item]
        self.assertEqual(len(section_errors), 5)
        proc = subprocess.run(
            [sys.executable, str(CLOSE), str(self.root), "--ignore-status"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("falta la sección '## 1. Resultado'", proc.stdout)


if __name__ == "__main__":
    unittest.main()
