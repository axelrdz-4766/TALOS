#!/usr/bin/env python3
"""Tests for the single Pi result classifier."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from classify_pi_result import (  # noqa: E402
    REASON_AUTH,
    REASON_BUDGET,
    REASON_OK,
    REASON_PI_ERROR,
    REASON_STALL,
    REASON_TIMEOUT,
    REASON_TRANSIENT,
    classify,
    is_transient,
)

SCRIPT = SCRIPTS / "classify_pi_result.py"


class ClassifyTests(unittest.TestCase):
    def test_auth_wins_even_with_rc_zero(self) -> None:
        self.assertEqual(classify({"rc": 0, "raw_tail": "HTTP 401 unauthorized"}), REASON_AUTH)

    def test_budget(self) -> None:
        self.assertEqual(classify({"rc": 1, "raw_tail": "insufficient quota"}), REASON_BUDGET)

    def test_stall_precedes_timeout(self) -> None:
        self.assertEqual(
            classify({"rc": 124, "stalled": True, "timed_out": True, "raw_tail": ""}),
            REASON_STALL,
        )

    def test_timeout_without_stall(self) -> None:
        self.assertEqual(classify({"rc": 1, "timed_out": True}), REASON_TIMEOUT)

    def test_transient_connection_error(self) -> None:
        self.assertEqual(
            classify({"rc": 1, "raw_tail": "Connection error: getaddrinfo EAI_AGAIN"}),
            REASON_TRANSIENT,
        )

    def test_pi_error_fallback(self) -> None:
        self.assertEqual(classify({"rc": 1, "raw_tail": "boom"}), REASON_PI_ERROR)

    def test_ok(self) -> None:
        self.assertEqual(classify({"rc": 0, "raw_tail": ""}), REASON_OK)

    def test_is_transient(self) -> None:
        self.assertTrue(is_transient(REASON_STALL))
        self.assertTrue(is_transient(REASON_TIMEOUT))
        self.assertTrue(is_transient(REASON_TRANSIENT))
        for reason in (REASON_AUTH, REASON_BUDGET, REASON_PI_ERROR, REASON_OK):
            self.assertFalse(is_transient(reason))


class ClassifyCliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_summary_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "summary.json"
            path.write_text(json.dumps({"rc": 0}), encoding="utf-8")
            proc = self.run_cli("--summary", str(path))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "\n")

    def test_is_transient_exit_codes(self) -> None:
        self.assertEqual(self.run_cli("--is-transient", "MODEL_STALL").returncode, 0)
        self.assertEqual(self.run_cli("--is-transient", "API_AUTH").returncode, 1)

    def test_bad_summary_returns_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("not json", encoding="utf-8")
            proc = self.run_cli("--summary", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("ERROR:", proc.stderr)


if __name__ == "__main__":
    unittest.main()
