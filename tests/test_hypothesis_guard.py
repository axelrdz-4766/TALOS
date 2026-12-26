#!/usr/bin/env python3
"""Tests for the priority-1 hypothesis review guard."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import (  # noqa: E402
    FACT_COLUMNS,
    HYPOTHESIS_COLUMNS,
    INTENT_COLUMNS,
    render_table,
)
from hypothesis_guard import (  # noqa: E402
    GUARD_FILE,
    REVIEW_FILE,
    evaluate,
    hypothesis_age_iters,
    write_review,
)

SCRIPT = SCRIPTS / "hypothesis_guard.py"

FACT_ROWS = [
    ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01T10:00:00+00:00", "—"]
]
HYP_ROWS = [
    ["H-001", "A-001", "F-001", "probar sqli", "error de SQL", "1", "NUEVA"]
]
INTENT_ROWS = [
    [f"I-{n:03d}", "DONE", "F-001", "accion", "cmd", "effect", "no", "F1",
     f"2026-01-01T10:0{n}:00+00:00", "fam"]
    for n in range(1, 6)
]


def make_campaign(root: Path, facts: list[list[str]] | None = None) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(FACT_COLUMNS, facts or FACT_ROWS) + "\n",
        encoding="utf-8",
    )
    (root / "HYPOTHESES.md").write_text(
        "# HYPOTHESES\n\n" + render_table(HYPOTHESIS_COLUMNS, HYP_ROWS) + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, INTENT_ROWS) + "\n",
        encoding="utf-8",
    )
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F4\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )


class HypothesisGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        make_campaign(self.campaign)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_due_hypothesis_age_counts_iterations_since_sources(self) -> None:
        with mock.patch.dict(os.environ, {"TALOS_HYPOTHESIS_MAX_AGE": "3"}):
            data = evaluate(self.campaign)
        self.assertTrue(data["active"])
        self.assertEqual(data["checked"], 1)
        self.assertEqual([item["id"] for item in data["due"]], ["H-001"])
        self.assertEqual(data["due"][0]["age_iters"], 5)

    def test_write_review_sets_cooldown_and_clears_file_when_due_is_empty(self) -> None:
        with mock.patch.dict(os.environ, {"TALOS_HYPOTHESIS_MAX_AGE": "3"}):
            data = evaluate(self.campaign)
            path = write_review(self.campaign, data)
            self.assertEqual(path, self.campaign / REVIEW_FILE)
            self.assertTrue((self.campaign / REVIEW_FILE).is_file())
            guard_before = (self.campaign / GUARD_FILE).read_bytes()
            again = evaluate(self.campaign)
            self.assertEqual(again["due"], [])
            self.assertIsNone(write_review(self.campaign, again))
            self.assertFalse((self.campaign / REVIEW_FILE).exists())
            self.assertEqual((self.campaign / GUARD_FILE).read_bytes(), guard_before)
        guard = json.loads((self.campaign / GUARD_FILE).read_text(encoding="utf-8"))
        self.assertEqual(guard["notified"]["H-001"], 5)

    def test_guard_inactive_without_max_age(self) -> None:
        env = {**os.environ, "TALOS_HYPOTHESIS_MAX_AGE": "0"}
        with mock.patch.dict(os.environ, {"TALOS_HYPOTHESIS_MAX_AGE": "0"}):
            data = evaluate(self.campaign)
        self.assertFalse(data["active"])
        self.assertEqual(data["due"], [])
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_future_source_ts_is_ignored(self) -> None:
        make_campaign(
            self.campaign,
            [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2099-01-01T00:00:00+00:00", "—"]],
        )
        fact_rows = [["F-001", "VERIFIED", "target", "—", "x", "2099-01-01T00:00:00+00:00", "—"]]
        age = hypothesis_age_iters(
            HYP_ROWS[0], fact_rows, INTENT_ROWS, datetime.now(timezone.utc)
        )
        self.assertEqual(age, 0)
        with mock.patch.dict(os.environ, {"TALOS_HYPOTHESIS_MAX_AGE": "3"}):
            data = evaluate(self.campaign)
        self.assertEqual(data["due"], [])

    def test_cli_exits_10_when_due(self) -> None:
        env = {**os.environ, "TALOS_HYPOTHESIS_MAX_AGE": "3"}
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 10, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "DUE H-001")


if __name__ == "__main__":
    unittest.main()
