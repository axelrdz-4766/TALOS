#!/usr/bin/env python3
"""End-to-end test of the campaign token/USD budget stop in run.sh."""
from __future__ import annotations

import json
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
  printf '%s\n' '{"type":"message_end","message":{"role":"assistant","content":[],"usage":{"input":80,"output":20,"cacheRead":0,"cacheWrite":0,"cost":{"total":0.25}}}}'
fi
exit 0
"""


class RunBudgetTests(unittest.TestCase):
    def _run_budget_case(
        self,
        *,
        name: str,
        budget_tokens: str,
        budget_usd: str,
        expected_tokens_per_iter: int,
        expected_usd_per_iter: float,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaigns = root / "campaigns"
            campaigns.mkdir()
            fake_pi = root / "fake-pi"
            fake_pi.write_text(FAKE_PI, encoding="utf-8")
            fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            env = {
                **os.environ,
                "CAMPAIGNS_DIR": str(campaigns),
                "PI_BIN": str(fake_pi),
                "NO_COLOR": "1",
                "MAX_ITERS": "10",
                "TALOS_NO_PROGRESS_WARN": "99",
                "TALOS_NO_PROGRESS_BLOCK": "99",
                "TALOS_FAMILY_FAILS": "99",
                "TALOS_CAMPAIGN_BUDGET_TOKENS": budget_tokens,
                "TALOS_CAMPAIGN_BUDGET_USD": budget_usd,
                "TALOS_CAMPAIGN_WARN_PCT": "80",
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.11", name],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / name
            proc = subprocess.run(
                ["bash", str(RUN), str(campaign)],
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            self.assertIn("STATUS: BLOCKED", state)
            self.assertIn("BUDGET:CAMPAÑA", state)
            logs = "\n".join(
                path.read_text(encoding="utf-8", errors="replace")
                for path in sorted((campaign / "logs").glob("loop-*.log"))
            )
            self.assertIn("STOP: BUDGET:CAMPAÑA", logs)
            raw_logs = sorted((campaign / "logs").glob("pi-*.jsonl"))
            self.assertEqual(len(raw_logs), 2, "el presupuesto debe cortar antes de la tercera iteración")
            spend_lines = (campaign / "logs" / "spend.jsonl").read_text(encoding="utf-8").splitlines()
            entries = [json.loads(line) for line in spend_lines if line.strip()]
            self.assertEqual(len(entries), 2)
            self.assertEqual(sum(int(e["total_tokens"]) for e in entries), expected_tokens_per_iter * 2)
            self.assertAlmostEqual(sum(float(e["cost_usd"]) for e in entries), expected_usd_per_iter * 2)
            runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
            self.assertIn(f"campaign_budget tokens={budget_tokens} usd={budget_usd}", runmeta)

    def test_usd_budget_blocks_before_third_iteration(self) -> None:
        self._run_budget_case(
            name="budgetusd",
            budget_tokens="0",
            budget_usd="0.5",
            expected_tokens_per_iter=100,
            expected_usd_per_iter=0.25,
        )

    def test_token_budget_blocks_before_third_iteration(self) -> None:
        self._run_budget_case(
            name="budgettok",
            budget_tokens="200",
            budget_usd="0",
            expected_tokens_per_iter=100,
            expected_usd_per_iter=0.25,
        )


if __name__ == "__main__":
    unittest.main()
