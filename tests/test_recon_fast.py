#!/usr/bin/env python3
"""Argument safety checks for tools/recon-fast.sh (no network)."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RECON_FAST = REPO / "tools" / "recon-fast.sh"


class ReconFastTests(unittest.TestCase):
    def run_script(self, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(RECON_FAST), *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_help_documents_full_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_script("--help", cwd=Path(tmp))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("--full", proc.stdout)
            self.assertIn("--rate", proc.stdout)

    def test_full_requires_measured_rate_before_touching_the_campaign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proc = self.run_script("10.0.0.5", "--full", cwd=root)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("--rate", proc.stderr)
            self.assertFalse((root / "logs").exists())
            self.assertFalse((root / "notes").exists())

    def test_invalid_top_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_script("10.0.0.5", "--top", "0", cwd=Path(tmp))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("--top", proc.stderr)


if __name__ == "__main__":
    unittest.main()
