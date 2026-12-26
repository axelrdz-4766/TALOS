#!/usr/bin/env python3
"""Contract tests for the iteration PROMPT.md template."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PROMPT = REPO / "framework" / "templates" / "PROMPT.md"


class PromptTemplateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = PROMPT.read_text(encoding="utf-8")

    def test_length_and_required_tokens(self) -> None:
        self.assertLessEqual(len(self.text), 6800)
        for token in (
            "campaign_batch.py",
            "--ignore-status",
            "P7b",
            "# HIPÓTESIS PRIORITARIA SIN PROBAR",
            "# DIGEST DE ESTADO",
            "http-record",
            "PROOF:",
            "TARGET_EPOCH",
            "edge-probe",
        ):
            self.assertIn(token, self.text)

    def test_old_inconsistent_phrases_are_gone(self) -> None:
        self.assertNotIn("Las actualizaciones de estado con write/edit no cuentan", self.text)
        self.assertNotIn("avisa a las 12 y corta a las 16", self.text)

    def test_harness_review_markers_are_preserved(self) -> None:
        for token in (
            "# RECON INCOMPLETO",
            "# INVENTARIO F6 INCOMPLETO",
            "# RECON AUTO",
            "# PIVOT OBLIGATORIO",
        ):
            self.assertIn(token, self.text)

    def test_no_box_specific_literals(self) -> None:
        self.assertIsNone(re.search(r"\b10\.129\.\d+\.\d+\b", self.text))
        self.assertIsNone(re.search(r"\b[0-9a-fA-F]{32}\b", self.text))
        self.assertNotIn("dutybound", self.text.lower())


if __name__ == "__main__":
    unittest.main()
