#!/usr/bin/env python3
"""Structural and anti-overfitting tests for framework playbooks."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PLAYBOOKS = REPO / "framework" / "playbooks"
X11 = PLAYBOOKS / "x11-pivot.md"
README = PLAYBOOKS / "README.md"

HEADERS = [
    "## Huella",
    "## Rutas",
    "## Vectores probados (validado en caja HTB, 2026-12)",
    "## Privesc conocida",
    "## Gotchas",
]


class X11PlaybookTests(unittest.TestCase):
    def test_headers_and_table_are_complete(self) -> None:
        text = X11.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Playbook — Pivot por servidor X11 local sin autenticación"))
        positions = [text.index(header) for header in HEADERS]
        self.assertEqual(positions, sorted(positions))
        table_start = positions[2]
        table_end = text.index(HEADERS[3])
        data_rows = [
            line
            for line in text[table_start:table_end].splitlines()
            if line.strip().startswith("|")
        ][2:]
        self.assertGreaterEqual(len(data_rows), 4)

    def test_catalog_links_the_playbook(self) -> None:
        readme = README.read_text(encoding="utf-8")
        self.assertIn("[x11-pivot.md](x11-pivot.md)", readme)

    def test_no_box_specific_literals(self) -> None:
        text = X11.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\b10\.129\.\d+\.\d+\b", text))
        self.assertIsNone(re.search(r"\b[0-9a-fA-F]{32}\b", text))
        self.assertNotIn("dutybound", text.lower())


if __name__ == "__main__":
    unittest.main()
