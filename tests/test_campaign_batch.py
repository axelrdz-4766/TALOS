#!/usr/bin/env python3
"""Tests for the atomic state batch CLI."""
from __future__ import annotations

import json
import shutil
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
from state_integrity import snapshot as integrity_snapshot  # noqa: E402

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

    def test_batch_with_assets_and_hypotheses(self) -> None:
        asset_add = {
            "op": "asset_add",
            "tipo": "service",
            "valor": "http://10.0.0.5:80",
            "origen": "F-002",
            "evidencia": "notes/x",
            "hechos": "F-002",
        }
        hyp_add = {
            "op": "hyp_add",
            "activos": "A-001",
            "fuentes": "F-002",
            "hipotesis": "probar panel",
            "prediccion": "200 con JSON",
            "prioridad": 2,
        }
        ops = [
            {"op": "state_set", "key": "NEXT", "value": "continuar"},
            asset_add,
            hyp_add,
            {
                "op": "deadend_add",
                "primitiva": "scan",
                "motivo": "sin hallazgos",
                "fase": "F1",
                "cambio": "otra ruta",
                "familia": "fam",
            },
            {
                "op": "hyp_set",
                "hypothesis": "H-001",
                "prioridad": 1,
                "estado": "EN_PRUEBA",
            },
            {
                "op": "asset_set",
                "asset": "A-001",
                "cobertura": "CUBIERTO",
                "motivo": "revisado",
            },
            INTENT_ADD_OP,
            FACT_OP,
            {"op": "intent_done", "id": "I-001"},
            {**FACT_OP, "hecho": "segundo hecho del batch"},
        ]
        results = apply_batch(self.campaign, {"version": 1, "ops": ops})
        self.assertEqual(
            results,
            [
                "F-002",
                "F-003",
                "D-001",
                "I-001",
                "I-002",
                "A-001",
                "H-001",
                "H-001",
                "A-001",
                "NEXT",
            ],
        )
        _ah, assets = read_table(self.campaign / "ASSETS.md")
        self.assertEqual(assets[0][0], "A-001")
        self.assertEqual(assets[0][6], "CUBIERTO")
        _hh, hypotheses = read_table(self.campaign / "HYPOTHESES.md")
        self.assertEqual(hypotheses[0][0], "H-001")
        self.assertEqual(hypotheses[0][5], "1")
        self.assertEqual(hypotheses[0][6], "EN_PRUEBA")
        self.assertIn(
            "NEXT: continuar",
            (self.campaign / "STATE.md").read_text(encoding="utf-8"),
        )
        valid = subprocess.run(
            [sys.executable, str(SCRIPTS / "validate.py"), str(self.campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(valid.returncode, 0, valid.stderr + valid.stdout)

    def test_rollback_restores_assets_hypotheses_and_manifest(self) -> None:
        for name in ("ASSETS.md", "HYPOTHESES.md"):
            shutil.copy2(
                REPO / "framework" / "templates" / name, self.campaign / name
            )
        integrity_snapshot(self.campaign)
        names = (
            "FACTS.md",
            "INTENTS.md",
            "DEADENDS.md",
            "STATE.md",
            "ASSETS.md",
            "HYPOTHESES.md",
            "logs/state-manifest.json",
        )
        before = {name: (self.campaign / name).read_bytes() for name in names}
        spec = {
            "version": 1,
            "ops": [
                {
                    "op": "asset_add",
                    "tipo": "service",
                    "valor": "http://10.0.0.5:80",
                    "origen": "F-001",
                    "evidencia": "notes/x",
                    "hechos": "F-001",
                },
                {
                    "op": "hyp_add",
                    "activos": "A-001",
                    "fuentes": "F-001",
                    "hipotesis": "probar panel",
                    "prediccion": "200 con JSON",
                    "prioridad": 2,
                },
                {"op": "asset_set", "asset": "A-999", "cobertura": "CUBIERTO"},
            ],
        }
        with self.assertRaises(BatchError):
            apply_batch(self.campaign, spec)
        for name in names:
            actual = (
                (self.campaign / name).read_bytes()
                if (self.campaign / name).exists()
                else None
            )
            self.assertEqual(actual, before[name], name)
        self.assertNotIn(
            "A-001", (self.campaign / "ASSETS.md").read_text(encoding="utf-8")
        )
        self.assertNotIn(
            "H-001", (self.campaign / "HYPOTHESES.md").read_text(encoding="utf-8")
        )

    def test_asset_and_hypothesis_spec_validation(self) -> None:
        base_asset = {
            "op": "asset_add",
            "tipo": "service",
            "valor": "v",
            "origen": "F-001",
            "evidencia": "notes/x",
            "hechos": "F-001",
        }
        base_hyp = {
            "op": "hyp_add",
            "activos": "A-001",
            "fuentes": "F-001",
            "hipotesis": "h",
            "prediccion": "p",
        }
        invalid_ops = [
            {**base_asset, "tipo": "nope"},
            {**base_asset, "cobertura": "MALA"},
            {"op": "asset_set", "asset": "A-001"},
            {"op": "hyp_set", "hypothesis": "H-001"},
            {**base_hyp, "prioridad": "alta"},
            {**base_hyp, "prioridad": True},
        ]
        for op in invalid_ops:
            with self.assertRaises(BatchError, msg=json.dumps(op)):
                apply_batch(self.campaign, {"version": 1, "ops": [op]})


if __name__ == "__main__":
    unittest.main()
