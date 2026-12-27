#!/usr/bin/env python3
"""Tests for the literal secret assignment scan in check-sanitized.sh."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "check-sanitized.sh"


class CheckSanitizedTests(unittest.TestCase):
    def _run(self, setup) -> subprocess.CompletedProcess[str]:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        (root / "scripts").mkdir()
        shutil.copy2(SCRIPT, root / "scripts" / "check-sanitized.sh")
        setup(root)
        return subprocess.run(
            ["bash", "scripts/check-sanitized.sh"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_clean_tree_passes(self) -> None:
        def setup(root: Path) -> None:
            (root / "README.md").write_text("# ok\n", encoding="utf-8")
            (root / "config").mkdir()
            (root / "config" / "harness.env.example").write_text(
                "# DEMO_API_KEY=valor-de-ejemplo\n", encoding="utf-8"
            )

        proc = self._run(setup)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("check-sanitized: OK", proc.stdout)

    def test_literal_secret_assignment_fails_without_leaking_value(self) -> None:
        value = "Q9xZ7w" * 4

        def setup(root: Path) -> None:
            (root / "keys.cfg").write_text(
                f"MY_DEMO_API_KEY={value}\n", encoding="utf-8"
            )

        proc = self._run(setup)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("secret-assign-literal", proc.stderr)
        self.assertNotIn(value, proc.stderr)
        self.assertNotIn(value, proc.stdout)

    def test_commented_and_placeholder_assignments_are_ignored(self) -> None:
        def setup(root: Path) -> None:
            (root / "keys.cfg").write_text(
                "MY_DEMO_API_KEY=...\n"
                "# MY_DEMO_API_KEY=<valor-de-prueba>\n"
                "MY_DEMO_API_KEY=example-value-1234567890\n",
                encoding="utf-8",
            )

        proc = self._run(setup)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
