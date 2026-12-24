#!/usr/bin/env python3
"""Tests for scripts/review.sh: recon files and coverage summary are included."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NEW_TARGET = REPO / "scripts" / "new-target.sh"
REVIEW = REPO / "scripts" / "review.sh"


class ReviewContextTests(unittest.TestCase):
    def test_review_context_includes_assets_hypotheses_and_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaigns = Path(tmp) / "campaigns"
            env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "AUTONOMY": "low"}
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.9", "reviewbox"],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "reviewbox"
            proc = subprocess.run(
                ["bash", str(REVIEW), str(campaign), "--print"],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("## ASSETS.md", proc.stdout)
            self.assertIn("## HYPOTHESES.md", proc.stdout)
            self.assertIn("## Resumen de cobertura", proc.stdout)
            self.assertIn("Gate:", proc.stdout)
            contexts = list((campaign / "logs").glob("review-context-*.md"))
            self.assertEqual(len(contexts), 1)
            self.assertIn("# ASSETS", contexts[0].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
