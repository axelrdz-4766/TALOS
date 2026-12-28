#!/usr/bin/env python3
"""Tests for the compact state digest injected into the prompt."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_budget import append_iteration, write_budget  # noqa: E402
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    CRED_COLUMNS,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    HYPOTHESIS_COLUMNS,
    HINT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)

DIGEST = SCRIPTS / "context_digest.py"


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    facts = [
        ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
        ["F-002", "VERIFIED", "SSRF a loopback confirmado", "curl", "logs/ssrf.txt", "2026-01-01", "I-001"],
    ]
    intents = [[
        "I-001", "OPEN", "F-002", "probar /status", "curl http://127.1/status",
        "artefacto contiene upstreams", "no", "objetivo", "2026-01-01", "edge-status",
    ]]
    (root / "FACTS.md").write_text("# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n", encoding="utf-8")
    (root / "INTENTS.md").write_text("# INTENTS\n\n" + render_table(INTENT_COLUMNS, intents) + "\n", encoding="utf-8")
    (root / "DEADENDS.md").write_text(
        "# DEADENDS\n\n" + render_table(
            DEADEND_COLUMNS,
            [["D-001", "scan", "h", "sin outliers", "F4", "2026-01-01", "otra", "scan-family"]],
        ) + "\n",
        encoding="utf-8",
    )
    (root / "HINTS.md").write_text(
        "# HINTS\n\n" + render_table(HINT_COLUMNS, [["2026-01-01T10:00", "F4", "mirar /status"]]) + "\n",
        encoding="utf-8",
    )
    (root / "metrics.md").write_text("# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n", encoding="utf-8")
    (root / "OBJECTIVE.md").write_text("# OBJETIVO\n\nObtener root.\n", encoding="utf-8")
    (root / "TARGET.md").write_text("- IP: 10.0.0.5\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nTARGET_EPOCH: 1\nPHASE: F4\nAUTONOMY: high\n"
        "FOOTHOLD: no\nCREDS: 0\nNEXT: probar /status\nBLOCKERS: ninguno\nSTATUS: RUNNING\n\n"
        "## CAPS\n- escritura cwd: PROBADO\n\n## LAST CMDS\n"
        "- 2026-01-01T10:03 | I-003 | comando más reciente\n"
        "- 2026-01-01T10:02 | I-002 | comando anterior\n"
        "- 2026-01-01T10:01 | I-001 | comando viejo\n",
        encoding="utf-8",
    )


class DigestTests(unittest.TestCase):
    def test_digest_has_working_set(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            text = proc.stdout
            self.assertIn("# DIGEST DE ESTADO", text)
            self.assertIn("PHASE: F4", text)
            self.assertIn("I-001 · familia=edge-status", text)
            self.assertIn("CMD: curl http://127.1/status", text)
            self.assertIn("F-002 [VERIFIED]", text)
            self.assertIn("F-001 [VERIFIED]", text)
            self.assertIn("scan-family", text)
            self.assertIn("mirar /status", text)
            self.assertIn("comando más reciente", text)

    def test_budget_warning_is_included(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            write_budget(campaign, max_tokens=1000, max_usd=0, warn_pct=80)
            append_iteration(
                campaign,
                iteration=1,
                summary={
                    "input_tokens": 850,
                    "output_tokens": 0,
                    "cache_read_tokens": 0,
                    "cache_write_tokens": 0,
                    "cost_usd": 0,
                    "rc": 0,
                    "timed_out": False,
                    "tool_calls": 1,
                    "seconds": 1,
                },
                rejected=False,
                provider="test",
                model="model",
                raw_file="pi-test-iter1.jsonl",
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## PRESUPUESTO DE CAMPAÑA", proc.stdout)
            self.assertIn("tokens 850/1000 (85.0%)", proc.stdout)
            self.assertIn("ATENCIÓN: presupuesto cerca del límite", proc.stdout)

    def test_assets_and_pending_hypotheses_are_included(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            (campaign / "ASSETS.md").write_text(
                "# ASSETS\n\n"
                + render_table(
                    ASSET_COLUMNS,
                    [
                        ["A-001", "port", "80/tcp", "—", "nmap", "loot/nmap.txt", "SIN_PROBAR", "F-002"],
                        ["A-002", "service", "http", "A-001", "nmap", "loot/nmap.txt", "CUBIERTO", "F-002"],
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "HYPOTHESES.md").write_text(
                "# HYPOTHESES\n\n"
                + render_table(
                    HYPOTHESIS_COLUMNS,
                    [["H-001", "A-001", "F-002", "probar /status", "200 con JSON", "1", "NUEVA"]],
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## ACTIVOS Y COBERTURA", proc.stdout)
            self.assertIn("SIN_PROBAR=1 · EN_CURSO=0 · CUBIERTO=1", proc.stdout)
            self.assertIn("A-001 [port] 80/tcp", proc.stdout)
            self.assertIn("## HIPÓTESIS PENDIENTES", proc.stdout)
            self.assertIn("H-001 activos=A-001", proc.stdout)

    def test_windows_board_todo_balance_in_f5_f6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            (campaign / "STATE.md").write_text(
                state.replace("PHASE: F4", "PHASE: F6"), encoding="utf-8"
            )
            (campaign / "BOARD-privesc-windows.md").write_text(
                "# BOARD privesc windows\n\n"
                "| # | vector | comando | esperado | estado | evidencia (F/D/I) |\n"
                "| --- | --- | --- | --- | --- | --- |\n"
                "| 1 | SeImpersonate | `whoami /priv` | shell | TODO | |\n"
                "| 2 | LAPS | `nxc ldap --laps` | pass | TODO | |\n"
                "| 3 | WinRM | `nxc winrm` | shell | CUBIERTO | F-001 |\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## TABLERO", proc.stdout)
            self.assertIn("Tablero Windows (F6): 2/3 filas TODO", proc.stdout)
            self.assertIn("TODO no prueba cobertura", proc.stdout)

    def test_hypothesis_age_cmd_truncation_and_aggression_level(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            (campaign / "FACTS.md").write_text(
                "# FACTS\n\n"
                + render_table(
                    FACT_COLUMNS,
                    [
                        ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01T09:00:00+00:00", "—"],
                        ["F-002", "VERIFIED", "SSRF a loopback confirmado", "curl", "logs/ssrf.txt", "2026-01-01T10:00:00+00:00", "I-000"],
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            long_cmd = "x" * 2000
            (campaign / "INTENTS.md").write_text(
                "# INTENTS\n\n"
                + render_table(
                    INTENT_COLUMNS,
                    [[
                        "I-001", "OPEN", "F-002", "probar /status", long_cmd,
                        "artefacto contiene upstreams", "no", "objetivo",
                        "2026-01-01T10:05:00+00:00", "edge-status",
                    ]],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "HYPOTHESES.md").write_text(
                "# HYPOTHESES\n\n"
                + render_table(
                    HYPOTHESIS_COLUMNS,
                    [["H-001", "A-001", "F-002", "probar /status", "200 con JSON", "1", "NUEVA"]],
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            text = proc.stdout
            self.assertIn("edad_iters=1", text)
            cmd_line = next(
                line for line in text.splitlines() if line.startswith("- CMD: ")
            )
            self.assertLessEqual(len(cmd_line), len("- CMD: ") + 600)
            self.assertTrue(cmd_line.endswith("…"))
            self.assertNotIn("- Nivel agresión del harness", text)
            (campaign / "logs").mkdir(exist_ok=True)
            (campaign / "logs" / "aggressive.json").write_text(
                '{"level": 8, "source": "cli"}', encoding="utf-8"
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("- Nivel agresión del harness: 8/10", proc.stdout)

    def test_auto_checkpoint_section_and_corrupt_file(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            logs = campaign / "logs"
            logs.mkdir(exist_ok=True)
            checkpoint = {
                "schema": 1,
                "kind": "incomplete_checkpoint",
                "iteration": 3,
                "reason": "TIMEOUT",
                "last_calls": [
                    {"cmd": "nmap -sV 10.0.0.5", "ok": None, "out": "salida parcial"},
                    {"cmd": "id", "ok": True, "out": ""},
                ],
                "files_touched": [{"path": "notes/a.txt", "size": 12}],
            }
            (logs / "AUTO_CHECKPOINT.json").write_text(
                json.dumps(checkpoint), encoding="utf-8"
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## ÚLTIMO INTENTO INCOMPLETO", proc.stdout)
            self.assertIn("iter 3 · TIMEOUT", proc.stdout)
            self.assertIn("- bash: nmap -sV 10.0.0.5 → salida parcial", proc.stdout)
            self.assertIn("- bash: id", proc.stdout)
            self.assertIn("Archivos locales tocados: notes/a.txt", proc.stdout)
            (logs / "AUTO_CHECKPOINT.json").write_text("{corrupt", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("## ÚLTIMO INTENTO INCOMPLETO", proc.stdout)

    def test_source_contract_auto_checkpoint(self) -> None:
        self.assertIn(
            "auto_checkpoint.py", (SCRIPTS / "run.sh").read_text(encoding="utf-8")
        )
        self.assertIn(
            "clean_untrusted_inline",
            (SCRIPTS / "context_digest.py").read_text(encoding="utf-8"),
        )

    def test_productive_streak_line_in_digest(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            logs = campaign / "logs"
            logs.mkdir(exist_ok=True)
            (logs / "progress.json").write_text(
                json.dumps(
                    {
                        "streak": 0,
                        "productive_streak": 3,
                        "phase_streak": 2,
                        "phase": "F2",
                    }
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(
                "Racha sin VERIFIED productivo: 3 global · 2 en fase actual",
                proc.stdout,
            )
            (logs / "progress.json").unlink()
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("Racha sin VERIFIED productivo", proc.stdout)

    def test_enforce_digest_limit_keeps_state_header(self) -> None:
        from context_digest import enforce_digest_limit

        big = (
            "## STATE (cabecera)\n- STATUS: RUNNING\n\n"
            "## RESUMEN POR ACTIVO (memoria de sesiones anteriores — IDs de hechos)\n"
            + "\n".join(
                f"- A-{index:03d} [service, CUBIERTO] valor · hechos: F-001"
                for index in range(500)
            )
            + "\n\n## FAMILIAS: INTENTOS Y DIFICULTAD (TDI)\n"
            + "\n".join(
                f"- familia=fam-{index} · TDI=50 · intents=1/1 "
                "(DROPPED=0, OPEN=1) · FAILED_facts=0"
                for index in range(500)
            )
            + "\n\n## DETALLE COMPLETO\n- x"
        )
        self.assertGreater(len(big), 60000)
        result = enforce_digest_limit(big, 1500)
        self.assertLessEqual(len(result), 1500)
        self.assertIn("## STATE (cabecera)", result)
        self.assertIn("STATUS: RUNNING", result)

    def test_asset_memory_keeps_old_fact_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            facts = [
                ["F-099", "VERIFIED", "activo A-001 observado", "cmd", "notes/x", "2026-01-01", "—"]
            ]
            for index in range(1, 17):
                facts.append(
                    [
                        f"F-{index:03d}",
                        "VERIFIED",
                        f"hecho {index}",
                        "cmd",
                        "notes/x",
                        "2026-01-01",
                        "—",
                    ]
                )
            (campaign / "FACTS.md").write_text(
                "# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n",
                encoding="utf-8",
            )
            (campaign / "ASSETS.md").write_text(
                "# ASSETS\n\n"
                + render_table(
                    ASSET_COLUMNS,
                    [
                        [
                            "A-001",
                            "service",
                            "http://10.0.0.5:80",
                            "—",
                            "F-099",
                            "notes/x",
                            "CUBIERTO",
                            "F-099",
                            "—",
                        ]
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## RESUMEN POR ACTIVO", proc.stdout)
            asset_line = next(
                line for line in proc.stdout.splitlines() if line.startswith("- A-001 ")
            )
            self.assertIn("F-099", asset_line)

    def test_tools_section_from_cached_caps(self) -> None:
        import json
        from datetime import datetime

        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            logs = campaign / "logs"
            logs.mkdir(exist_ok=True)
            caps = {
                "version": 1,
                "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
                "tools": {
                    "katana": {
                        "available": True,
                        "path": "/usr/bin/katana",
                        "command": ["/usr/bin/katana"],
                        "hint": "",
                    },
                    "ghidra": {
                        "available": False,
                        "path": None,
                        "command": [],
                        "hint": "",
                    },
                },
            }
            (logs / "tool-caps.json").write_text(
                json.dumps(caps), encoding="utf-8"
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## HERRAMIENTAS OPCIONALES INSTALADAS", proc.stdout)
            self.assertIn("katana", proc.stdout)
            missing_line = next(
                line
                for line in proc.stdout.splitlines()
                if line.startswith("- No instaladas en este host")
            )
            self.assertIn("ghidra", missing_line)

    def test_family_tdi_orders_difficult_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            intents = [
                [
                    "I-001",
                    "DROPPED",
                    "F-001",
                    "a",
                    "c",
                    "e",
                    "no",
                    "x",
                    "2026-01-01",
                    "fam-mala",
                ],
                [
                    "I-002",
                    "DROPPED",
                    "F-001",
                    "a",
                    "c",
                    "e",
                    "no",
                    "x",
                    "2026-01-01",
                    "fam-mala",
                ],
                [
                    "I-003",
                    "OPEN",
                    "F-001",
                    "a",
                    "c",
                    "e",
                    "no",
                    "x",
                    "2026-01-01",
                    "fam-mala",
                ],
                [
                    "I-004",
                    "OPEN",
                    "F-001",
                    "a",
                    "c",
                    "e",
                    "no",
                    "x",
                    "2026-01-01",
                    "fam-buena",
                ],
            ]
            facts = [
                ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
                ["F-101", "FAILED", "fallo uno", "cmd", "notes/x", "2026-01-01", "I-001"],
                ["F-102", "FAILED", "fallo dos", "cmd", "notes/x", "2026-01-01", "I-001"],
                ["F-103", "FAILED", "fallo tres", "cmd", "notes/x", "2026-01-01", "I-002"],
            ]
            (campaign / "INTENTS.md").write_text(
                "# INTENTS\n\n" + render_table(INTENT_COLUMNS, intents) + "\n",
                encoding="utf-8",
            )
            (campaign / "FACTS.md").write_text(
                "# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## FAMILIAS: INTENTOS Y DIFICULTAD (TDI)", proc.stdout)
            bad = next(
                line
                for line in proc.stdout.splitlines()
                if line.startswith("- familia=fam-mala")
            )
            good = next(
                line
                for line in proc.stdout.splitlines()
                if line.startswith("- familia=fam-buena")
            )
            self.assertLess(proc.stdout.index(bad), proc.stdout.index(good))
            self.assertIn("TDI=65", bad)
            self.assertIn("TDI=20", good)
            self.assertIn("FAILED_facts=3", bad)

    def test_credentials_section_hides_secret_and_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("## CREDENCIALES", proc.stdout)
            secret = "valor-secreto-de-prueba"
            (campaign / "CREDENTIALS.md").write_text(
                "# CREDENTIALS\n\n"
                + render_table(
                    CRED_COLUMNS,
                    [
                        [
                            "C-001",
                            "password",
                            "alice",
                            "loot/secrets/C-001",
                            "F-001",
                            "—",
                            "A-001,A-002",
                            "ACTIVA",
                        ]
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(DIGEST), str(campaign)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## CREDENCIALES (solo referencias, sin secretos)", proc.stdout)
            self.assertIn("C-001 [password] principal=alice", proc.stdout)
            self.assertIn("pend=2 servicios", proc.stdout)
            self.assertNotIn(secret, proc.stdout)
            self.assertNotIn("loot/secrets", proc.stdout)

    def test_playbook_section_render_and_real_pipeline(self) -> None:
        import context_digest
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            with mock.patch(
                "playbook_index.suggest_playbooks",
                return_value=[
                    {
                        "file": "x.md",
                        "score": 3,
                        "tags": ["a"],
                        "facts": ["F-001"],
                    }
                ],
            ):
                text = context_digest.build(campaign)
            self.assertIn("## PLAYBOOKS SUGERIDOS POR EVIDENCIA", text)
            self.assertIn(
                "- _playbooks/x.md · tags=a · evidencia: F-001", text
            )
            self.assertLess(
                text.index("## PLAYBOOKS SUGERIDOS POR EVIDENCIA"),
                text.index("## DETALLE COMPLETO"),
            )
            facts = [
                [
                    "F-001",
                    "VERIFIED",
                    "servicio polkit packagekit presente",
                    "cmd",
                    "notes/x",
                    "2026-01-01",
                    "—",
                ],
                [
                    "F-002",
                    "VERIFIED",
                    "dbus packagekit expuesto",
                    "cmd",
                    "notes/x",
                    "2026-01-01",
                    "—",
                ],
            ]
            (campaign / "FACTS.md").write_text(
                "# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n",
                encoding="utf-8",
            )
            text = context_digest.build(campaign)
            self.assertIn("## PLAYBOOKS SUGERIDOS POR EVIDENCIA", text)
            self.assertIn("_playbooks/packagekit.md", text)
            self.assertLess(
                text.index("_playbooks/packagekit.md"),
                text.index("## DETALLE COMPLETO"),
            )


if __name__ == "__main__":
    unittest.main()
