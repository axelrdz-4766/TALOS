#!/usr/bin/env python3
"""Tests for the strict closure-report check."""
from __future__ import annotations

import subprocess
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    read_table,
    render_table,
)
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

    def test_postmortem_no_flags_contradicts_existing_loot_flag(self) -> None:
        (self.root / "loot").mkdir(exist_ok=True)
        (self.root / "loot" / "user.txt").write_text("flag-user\n", encoding="utf-8")
        post = POSTMORTEM.replace(
            "- Estado final: DONE\n",
            "- Estado final: DONE\n- Flags obtenidas: ninguna\n",
        )
        (self.root / "POSTMORTEM.md").write_text(post, encoding="utf-8")
        proc = self.run_check()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("declara que no se obtuvieron flags", proc.stdout)
        (self.root / "POSTMORTEM.md").write_text(
            post.replace(
                "- Flags obtenidas: ninguna",
                "- Flags obtenidas: 1 (user.txt)",
            ),
            encoding="utf-8",
        )
        proc = self.run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_metrics_zero_flags_contradicts_loot_flag(self) -> None:
        (self.root / "loot").mkdir(exist_ok=True)
        (self.root / "loot" / "user.txt").write_text("flag-user\n", encoding="utf-8")
        (self.root / "metrics.md").write_text(
            "# METRICS\n\n| métrica | valor |\n| --- | --- |\n"
            "| flags obtenidos | 0 |\n",
            encoding="utf-8",
        )
        proc = self.run_check()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("metrics.md: 'flags obtenidos' dice 0", proc.stdout)

    def test_old_postmortem_without_loot_flags_still_passes(self) -> None:
        post = POSTMORTEM.replace(
            "- Estado final: DONE\n",
            "- Estado final: DONE\n- Flags obtenidas: ninguna\n",
        )
        (self.root / "POSTMORTEM.md").write_text(post, encoding="utf-8")
        proc = self.run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_negating_root_does_not_hide_user_flag(self) -> None:
        (self.root / "loot").mkdir(exist_ok=True)
        (self.root / "loot" / "user.txt").write_text("flag-user\n", encoding="utf-8")
        post = POSTMORTEM.replace(
            "- Estado final: DONE\n",
            "- Estado final: DONE\n- Flags obtenidas: 1 (user.txt); no se obtuvo root\n",
        )
        (self.root / "POSTMORTEM.md").write_text(post, encoding="utf-8")
        proc = self.run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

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

    def test_strict_requires_untested_surface_section(self) -> None:
        (self.root / "notes").mkdir(exist_ok=True)
        (self.root / "notes" / "poc.py").write_text(
            "print('ok')\n", encoding="utf-8"
        )
        header, rows = read_table(self.root / "FACTS.md")
        rows.append(
            [
                "F-002",
                "VERIFIED",
                "prueba PROOF: efecto=ok; check=segunda via",
                "comando",
                "notes/poc.py",
                "2026-01-01",
                "—",
            ]
        )
        (self.root / "FACTS.md").write_text(
            render_table(header, rows) + "\n", encoding="utf-8"
        )
        (self.root / "ASSETS.md").write_text(
            "# ASSETS\n\n"
            + render_table(
                ASSET_COLUMNS,
                [
                    [
                        "A-001",
                        "service",
                        "web",
                        "—",
                        "F-001",
                        "notes/x",
                        "CUBIERTO",
                        "F-001",
                        "—",
                    ],
                    [
                        "A-007",
                        "endpoint",
                        "/catalogo",
                        "—",
                        "F-001",
                        "notes/x",
                        "EN_CURSO",
                        "F-001",
                        "falta probar",
                    ],
                ],
            )
            + "\n",
            encoding="utf-8",
        )
        strict_env = {**os.environ, "TALOS_PROOF_GATE": "strict"}
        proc = subprocess.run(
            [sys.executable, str(CLOSE), str(self.root)],
            capture_output=True,
            text=True,
            env=strict_env,
            timeout=30,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Superficie no probada", proc.stdout)
        self.assertIn("A-007", proc.stdout)
        findings = self.root / "FINDINGS.md"
        findings.write_text(
            findings.read_text(encoding="utf-8")
            + "\n## Superficie no probada\n- A-007: falta probar endpoint de catálogo.\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, str(CLOSE), str(self.root)],
            capture_output=True,
            text=True,
            env=strict_env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        enforce_env = {**os.environ, "TALOS_PROOF_GATE": "enforce"}
        findings.write_text(FINDINGS, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(CLOSE), str(self.root)],
            capture_output=True,
            text=True,
            env=enforce_env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
