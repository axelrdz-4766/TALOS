#!/usr/bin/env python3
"""Tests for the methodology updates (P7b, P9, R5, F6 source-first)."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
METHOD = REPO / "framework" / "metodologia.md"


class MetodologiaSectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = METHOD.read_text(encoding="utf-8")

    def test_new_sections_and_wording_exist(self) -> None:
        for token in (
            "### P7b. Matrices de payloads en un solo script",
            "Excepción por precondición ausente",
            "#### Source-first F6:",
            "x11-pivot.md",
        ):
            self.assertIn(token, self.text)
        r5_start = self.text.index("- **R5 — Cola de hipótesis.**")
        r6_start = self.text.index("- **R6 — Cierre.**")
        r5 = self.text[r5_start:r6_start]
        self.assertIn("prioridad: 1", r5)
        self.assertIn("inyección", r5)

    def test_sections_are_ordered(self) -> None:
        self.assertLess(
            self.text.index("### P7. Coste y desbloqueo"),
            self.text.index("### P7b. Matrices de payloads en un solo script"),
        )
        self.assertLess(
            self.text.index("### P7b. Matrices de payloads en un solo script"),
            self.text.index("### P8. Gate por clase"),
        )
        self.assertLess(
            self.text.index("### Inventario F6 obligatorio (Linux)"),
            self.text.index("#### Source-first F6:"),
        )
        self.assertLess(
            self.text.index("#### Source-first F6:"),
            self.text.index("## Evidencia"),
        )

    def test_old_limit_wording_is_replaced(self) -> None:
        self.assertNotIn("Tres intentos fallidos en una fila", self.text)
        self.assertIn("Máximo 2 fallos por vector cuando falla la precondición", self.text)

    def test_no_box_specific_literals(self) -> None:
        self.assertIsNone(re.search(r"\b10\.129\.\d+\.\d+\b", self.text))
        self.assertIsNone(re.search(r"\b[0-9a-fA-F]{32}\b", self.text))
        self.assertNotIn("dutybound", self.text.lower())


if __name__ == "__main__":
    unittest.main()
