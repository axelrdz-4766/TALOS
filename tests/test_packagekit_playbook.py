#!/usr/bin/env python3
"""Tests for the PackageKit playbook preconditions section."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PLAYBOOK = REPO / "framework" / "playbooks" / "packagekit.md"
SECTION = "## Precondiciones y presupuesto de intentos"
VECTORS = "## Vectores probados (validado en caja HTB, 2026-12)"


class PackagekitPlaybookTests(unittest.TestCase):
    def test_preconditions_section_precedes_vectors(self) -> None:
        text = PLAYBOOK.read_text(encoding="utf-8")
        self.assertIn(SECTION, text)
        self.assertIn(VECTORS, text)
        self.assertLess(text.index(SECTION), text.index(VECTORS))

    def test_required_precondition_tokens(self) -> None:
        text = PLAYBOOK.read_text(encoding="utf-8")
        for token in ("loginctl", "allow_active", "packagekit-p2tr", "x11-pivot.md"):
            self.assertIn(token, text)

    def test_dbus_single_connection_gotcha_is_preserved(self) -> None:
        text = PLAYBOOK.read_text(encoding="utf-8")
        self.assertIn("Una conexión por transacción", text)
        self.assertIn("misma conexión D-Bus", text)

    def test_no_box_specific_literals(self) -> None:
        text = PLAYBOOK.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\b10\.129\.\d+\.\d+\b", text))
        self.assertIsNone(re.search(r"\b[0-9a-fA-F]{32}\b", text))
        self.assertNotIn("dutybound", text.lower())


if __name__ == "__main__":
    unittest.main()
