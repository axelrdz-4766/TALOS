#!/usr/bin/env python3
"""Tests for the shared control-plane catalog reader."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from edge_catalog import parse_catalog  # noqa: E402


class EdgeCatalogTests(unittest.TestCase):
    def test_repo_catalog_is_versioned_and_safe(self) -> None:
        data = parse_catalog()
        self.assertTrue(data["version"])
        self.assertEqual(len(data["hash"]), 64)
        self.assertTrue(data["entries"])
        self.assertTrue(all(e["method"] in {"GET", "HEAD"} for e in data["entries"]))
        paths = {entry["path"] for entry in data["entries"]}
        self.assertIn("/status", paths)
        self.assertIn("/robots.txt", paths)

    def test_unsafe_method_and_duplicate_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.tsv"
            path.write_text("POST\t/x\tx\tunsafe\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "método no seguro"):
                parse_catalog(path)
            path.write_text(
                "GET\t/x\tx\tone\nGET\t/x\tx\tduplicate\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "duplicada"):
                parse_catalog(path)


if __name__ == "__main__":
    unittest.main()
