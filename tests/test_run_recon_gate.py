#!/usr/bin/env python3
"""End-to-end test: run.sh injects RECON_REVIEW and reverts an early F3 jump."""
from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NEW_TARGET = REPO / "scripts" / "new-target.sh"
RUN = REPO / "scripts" / "run.sh"

FAKE_PI = r"""#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then
  echo "fake-pi 1.0"
  exit 0
fi
if [ "${1:-}" = "auth" ] && [ "${2:-}" = "check" ]; then
  exit 0
fi
if [ "${1:-}" = "auth" ] && [ "${2:-}" = "print-api-key" ]; then
  printf '%s\n' "${VENICE_API_KEY:-}"
  exit 0
fi
if [ "${1:-}" = "--mode" ] && [ "${2:-}" = "json" ]; then
  for arg in "$@"; do last="$arg"; done
  [ -n "${FAKE_PROMPT_FILE:-}" ] && printf '%s' "$last" > "$FAKE_PROMPT_FILE"
  if [ -f STATE.md ]; then
    sed -i 's/^PHASE:.*/PHASE: F3/' STATE.md
  fi
fi
exit 0
"""


class RunReconGateTests(unittest.TestCase):
    def test_gate_review_is_injected_and_f3_is_reverted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaigns = root / "campaigns"
            campaigns.mkdir()
            fake_pi = root / "fake-pi"
            fake_pi.write_text(FAKE_PI, encoding="utf-8")
            fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            prompt_file = root / "last-prompt.txt"
            env = {
                **os.environ,
                "CAMPAIGNS_DIR": str(campaigns),
                "PI_BIN": str(fake_pi),
                "NO_COLOR": "1",
                "MAX_ITERS": "2",
                "TALOS_NO_PROGRESS_WARN": "99",
                "TALOS_NO_PROGRESS_BLOCK": "99",
                "TALOS_FAMILY_FAILS": "99",
                "TALOS_RECON_GATE": "enforce",
                "FAKE_PROMPT_FILE": str(prompt_file),
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.7", "gatebox"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "gatebox"
            proc = subprocess.run(
                ["bash", str(RUN), str(campaign)],
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            logs = "\n".join(
                path.read_text(encoding="utf-8", errors="replace")
                for path in sorted((campaign / "logs").glob("loop-*.log"))
            )
            self.assertIn("RECON: fase revertida F3 -> F1", logs)
            self.assertIn("RECON: revisión de cobertura agregada", logs)
            self.assertIn("# RECON INCOMPLETO", prompt_file.read_text(encoding="utf-8"))
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            self.assertIn("PHASE: F1", state)
            self.assertTrue((campaign / "logs" / "RECON_REVIEW.md").exists())
            runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
            self.assertIn("recon_gate=enforce", runmeta)


if __name__ == "__main__":
    unittest.main()
