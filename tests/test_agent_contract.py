#!/usr/bin/env python3
"""Contract tests for the AGENT.md prompt updates."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
AGENT = REPO / "framework" / "AGENT.md"


class AgentContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = AGENT.read_text(encoding="utf-8")

    def test_batch_state_budget_and_closure_tokens(self) -> None:
        for token in (
            "campaign_batch.py",
            "--ignore-status",
            "## 1. Resultado",
            "exclusivamente",
            "Source-first",
            "x11-pivot.md",
            "TALOS_UNTRUSTED_DATA",
        ):
            self.assertIn(token, self.text)

    def test_old_budget_contradiction_is_removed(self) -> None:
        self.assertNotIn(
            "Las actualizaciones de estado con write/edit no cuentan: usalas para cerrar",
            self.text,
        )
        self.assertNotIn("avisa a las 12 y corta a las", self.text)

    def test_length_preserves_critical_sections(self) -> None:
        self.assertLessEqual(len(self.text), 20500)
        for token in (
            "## Alcance",
            "## Gates",
            "No consultar writeups de HTB",
        ):
            self.assertIn(token, self.text)

    def test_anti_deriva_numbering_is_consecutive(self) -> None:
        start = self.text.index("## Anti-deriva")
        end = self.text.index("## Presupuesto y registros")
        section = self.text[start:end]
        numbers = re.findall(r"^(\d+)\. ", section, flags=re.M)
        self.assertEqual(numbers, [str(n) for n in range(1, 9)])

    def test_no_box_specific_literals(self) -> None:
        self.assertIsNone(re.search(r"\b10\.129\.\d+\.\d+\b", self.text))
        self.assertIsNone(re.search(r"\b[0-9a-fA-F]{32}\b", self.text))
        self.assertNotIn("dutybound", self.text.lower())


if __name__ == "__main__":
    unittest.main()
