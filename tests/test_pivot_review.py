#!/usr/bin/env python3
"""Tests for the pivot review and anti-loop counter."""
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
from campaign_lib import FACT_COLUMNS, render_table  # noqa: E402
from pivot_review import (  # noqa: E402
    REVIEW_FILE,
    STATE_FILE,
    register_pivot,
)

SCRIPT = SCRIPTS / "pivot_review.py"


def make_campaign(root: Path, facts: list[list[str]] | None = None) -> None:
    root.mkdir(parents=True, exist_ok=True)
    rows = facts or [
        ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]
    ]
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(FACT_COLUMNS, rows) + "\n", encoding="utf-8"
    )


class PivotReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        make_campaign(self.campaign)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_consecutive_pivots_exhaust_budget(self) -> None:
        ok1, msg1 = register_pivot(self.campaign, "family", "fam-a", "3 fallos", 2)
        self.assertTrue(ok1, msg1)
        self.assertTrue((self.campaign / REVIEW_FILE).is_file())
        ok2, msg2 = register_pivot(self.campaign, "family", "fam-a", "3 fallos", 2)
        self.assertTrue(ok2, msg2)
        ok3, msg3 = register_pivot(self.campaign, "family", "fam-a", "3 fallos", 2)
        self.assertFalse(ok3)
        self.assertIn("PIVOT_BUDGET_EXHAUSTED", msg3)
        self.assertFalse((self.campaign / REVIEW_FILE).exists())
        state = json.loads((self.campaign / STATE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(state["consecutive_pivots"], 3)

        env = {**os.environ, "TALOS_PIVOT_MAX": "2"}
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                str(self.campaign),
                "--kind",
                "family",
                "--subject",
                "fam-a",
                "--detail",
                "3 fallos",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 10, proc.stdout + proc.stderr)
        self.assertIn("PIVOT_BUDGET_EXHAUSTED", proc.stdout)

    def test_new_verified_fact_resets_consecutive_count(self) -> None:
        ok1, _ = register_pivot(self.campaign, "noprogress", "F4", "2 iteraciones", 2)
        self.assertTrue(ok1)
        make_campaign(
            self.campaign,
            [
                ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
                ["F-002", "VERIFIED", "nuevo hecho", "—", "notes/x", "2026-01-02", "—"],
            ],
        )
        ok2, msg2 = register_pivot(self.campaign, "noprogress", "F4", "2 iteraciones", 2)
        self.assertTrue(ok2, msg2)
        self.assertIn("consecutive_pivots=1/2", msg2)
        state = json.loads((self.campaign / STATE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(state["consecutive_pivots"], 1)

    def test_review_mentions_subject_and_rules(self) -> None:
        register_pivot(self.campaign, "family", "fam-a", "3 fallos en familia", 2)
        text = (self.campaign / REVIEW_FILE).read_text(encoding="utf-8")
        self.assertIn("# PIVOT OBLIGATORIO DEL HARNESS", text)
        self.assertIn("fam-a", text)
        self.assertIn("Está prohibido abrir una intención de la familia", text)
        self.assertIn("candidatas", text)

    def test_invalid_kind_raises_and_cli_rejects(self) -> None:
        with self.assertRaises(ValueError):
            register_pivot(self.campaign, "otro", "x", "y", 3)
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                str(self.campaign),
                "--kind",
                "otro",
                "--subject",
                "x",
                "--detail",
                "y",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
