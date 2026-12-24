#!/usr/bin/env python3
"""Tests for the campaign validator (stdlib unittest, no network)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    LEGACY_DEADEND_COLUMNS,
    LEGACY_INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)

VALIDATOR = SCRIPTS / "validate.py"

BASE_FACTS = [
    ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
    ["F-002", "VERIFIED", "puerto 80 abierto", "nmap", "loot/nmap.txt", "2026-01-01", "I-001"],
]


def make_campaign(root: Path, facts=None, intents=None, target_ip="10.0.0.5", state_status="RUNNING"):
    root.mkdir(parents=True, exist_ok=True)
    facts = BASE_FACTS if facts is None else facts
    intents = [] if intents is None else intents
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n", encoding="utf-8"
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, intents) + "\n", encoding="utf-8"
    )
    (root / "DEADENDS.md").write_text(
        "# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "metrics.md").write_text(
        "# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "TARGET.md").write_text(f"- IP: {target_ip}\n- Hostname:\n- ALLOWED_IPS:\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        f"TARGET: {target_ip}\nSCHEMA: 3\nPHASE: F1\nAUTONOMY: low\nSTATUS: {state_status}\n",
        encoding="utf-8",
    )
    return root


def intent(iid="I-001", estado="OPEN", sources="F-001", cmd="nmap -p- 10.0.0.5", effect="puertos", gate="no", familia="prueba"):
    return [iid, estado, sources, "probar", cmd, effect, gate, "objetivo", "2026-01-01", familia]


def run_validate(root: Path):
    proc = subprocess.run(
        [sys.executable, str(VALIDATOR), str(root), "--json"],
        capture_output=True,
        text=True,
    )
    data = json.loads(proc.stdout)
    return proc.returncode, data


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "box"

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_open_intent(self):
        make_campaign(self.root, intents=[intent()])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 0, data)
        self.assertTrue(data["ok"])

    def test_missing_source(self):
        make_campaign(self.root, intents=[intent(sources="F-999")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)
        self.assertTrue(any("F-999" in e for e in data["errors"]))

    def test_provisional_source_rejected(self):
        facts = BASE_FACTS + [["F-003", "PROVISIONAL", "sin artefacto", "—", "—", "2026-01-01", "—"]]
        make_campaign(self.root, facts=facts, intents=[intent(sources="F-003")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)
        self.assertTrue(any("PROVISIONAL" in e for e in data["errors"]))

    def test_cycle_rejected(self):
        facts = BASE_FACTS + [["F-003", "VERIFIED", "x", "y", "z", "2026-01-01", "I-002"]]
        make_campaign(self.root, facts=facts, intents=[intent("I-001", sources="F-003")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)
        self.assertTrue(any("ciclo" in e or "padre" in e for e in data["errors"]))

    def test_two_open_intents_rejected(self):
        make_campaign(
            self.root,
            intents=[intent("I-001"), intent("I-002", estado="OPEN", sources="F-002")],
        )
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)
        self.assertTrue(any("más de una" in e for e in data["errors"]))

    def test_pending_gate_returns_2(self):
        make_campaign(self.root, intents=[intent(gate="PENDIENTE:exploit destructivo")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 2, data)
        self.assertEqual(data["gate_pending"][0]["id"], "I-001")

    def test_approved_gate_must_exist(self):
        make_campaign(self.root, intents=[intent(gate="APROBADO:F-GATE-001")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)

    def test_approved_gate_with_fact(self):
        facts = BASE_FACTS + [
            ["F-GATE-001", "GATE_APROBADO", "clase: prueba", "—", "STATE.md", "2026-01-01", "I-001"]
        ]
        make_campaign(self.root, facts=facts, intents=[intent(gate="APROBADO:F-GATE-001")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 0, data)

    def test_out_of_scope_ip(self):
        make_campaign(self.root, intents=[intent(cmd="curl http://10.0.0.99/")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)
        self.assertTrue(any("fuera de alcance" in e for e in data["errors"]))

    def test_open_without_effect(self):
        make_campaign(self.root, intents=[intent(effect="—")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)

    def test_done_campaign_cannot_have_open_intent(self):
        make_campaign(self.root, intents=[intent()], state_status="DONE")
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)

    def test_open_intent_without_family_is_rejected(self):
        make_campaign(self.root, intents=[intent(familia="")])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 1)
        self.assertTrue(any("OPEN sin familia" in e for e in data["errors"]), data)

    def test_schema2_legacy_headers_still_validate(self):
        make_campaign(self.root)
        legacy = ["I-001", "OPEN", "F-001", "probar", "nmap -p- 10.0.0.5", "puertos", "no", "objetivo", "2026-01-01"]
        (self.root / "INTENTS.md").write_text(
            "# INTENTS\n\n" + render_table(LEGACY_INTENT_COLUMNS, [legacy]) + "\n", encoding="utf-8"
        )
        (self.root / "DEADENDS.md").write_text(
            "# DEADENDS\n\n" + render_table(LEGACY_DEADEND_COLUMNS, []) + "\n", encoding="utf-8"
        )
        state = (self.root / "STATE.md").read_text(encoding="utf-8").replace("SCHEMA: 3", "SCHEMA: 2")
        (self.root / "STATE.md").write_text(state, encoding="utf-8")
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 0, data)
        self.assertFalse(any("familia" in e for e in data["errors"]), data)

    def test_escaped_pipe_round_trip(self):
        facts = BASE_FACTS + [
            ["F-003", "VERIFIED", "ruta /a|b funciona", "curl", "logs/x", "2026-01-01", "—"]
        ]
        make_campaign(self.root, facts=facts, intents=[])
        rc, data = run_validate(self.root)
        self.assertEqual(rc, 0, data)
        self.assertEqual(data["stats"]["facts_total"], 3)


if __name__ == "__main__":
    unittest.main()
