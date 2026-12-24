#!/usr/bin/env python3
"""Tests for the `talos hint` / `run.sh --hint` workflow."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NEW_TARGET = REPO / "scripts" / "new-target.sh"
RUN = REPO / "scripts" / "run.sh"
TALOS = REPO / "scripts" / "talos"
STATE_SET = REPO / "scripts" / "state_set.py"


class HintTests(unittest.TestCase):
    def test_hint_records_row_resumes_and_resets_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaigns = Path(tmp) / "campaigns"
            campaigns.mkdir()
            env = {
                **os.environ,
                "CAMPAIGNS_DIR": str(campaigns),
                "PI_BIN": "/no/existe/pi",
                "NO_COLOR": "1",
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.8", "hintbox"],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "hintbox"
            subprocess.run(
                [sys.executable, str(STATE_SET), str(campaign), "STATUS", "BLOCKED"],
                check=True, env=env,
            )
            subprocess.run(
                [sys.executable, str(STATE_SET), str(campaign), "BLOCKERS", "SIN_VECTORES"],
                check=True, env=env,
            )
            progress_path = campaign / "logs" / "progress.json"
            progress_path.write_text(
                json.dumps({"streak": 8, "warned": True, "blocked": True}) + "\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                ["bash", str(RUN), "--hint", "usar /status | upstreams", str(campaign)],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            self.assertIn("STATUS: RUNNING", state)
            self.assertIn("BLOCKERS: ninguno", state)
            self.assertIn('NEXT: PISTA DEL HUMANO (', state)
            self.assertIn("usar /status | upstreams", state)
            hints = (campaign / "HINTS.md").read_text(encoding="utf-8")
            self.assertIn("usar /status \\| upstreams", hints)
            progress = (campaign / "logs" / "progress.json").read_text(encoding="utf-8")
            self.assertIn('"streak": 0', progress)
            self.assertIn('"blocked": false', progress)

            # El wrapper público resuelve la caja por nombre dentro de CAMPAIGNS_DIR.
            wrapped = subprocess.run(
                ["bash", str(TALOS), "hint", "hintbox", "segunda pista"],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(wrapped.returncode, 0, wrapped.stderr + wrapped.stdout)
            hints = (campaign / "HINTS.md").read_text(encoding="utf-8")
            self.assertEqual(hints.count("\n| 20"), 2, hints)

            # Una caja cerrada no se reabre con una pista.
            subprocess.run(
                [sys.executable, str(STATE_SET), str(campaign), "STATUS", "DONE"],
                check=True, env=env,
            )
            refused = subprocess.run(
                ["bash", str(RUN), "--hint", "no", str(campaign)],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertNotEqual(refused.returncode, 0)


if __name__ == "__main__":
    unittest.main()
