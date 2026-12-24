#!/usr/bin/env python3
"""End-to-end test of model failover in run.sh."""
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
if [ "${1:-}" = "--version" ]; then echo "fake-pi 1.0"; exit 0; fi
if [ "${1:-}" = "auth" ] && [ "${2:-}" = "check" ]; then exit 0; fi
if [ "${1:-}" = "auth" ] && [ "${2:-}" = "print-api-key" ]; then printf '%s\n' "${VENICE_API_KEY:-}"; exit 0; fi
model=""; provider=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  if [ "${args[$i]}" = "--model" ]; then model="${args[$((i+1))]}"; fi
  if [ "${args[$i]}" = "--provider" ]; then provider="${args[$((i+1))]}"; fi
done
if [ "${1:-}" = "--mode" ] && [ "${2:-}" = "json" ]; then
  if [ "$model" = "model-a" ] || [ "$model" = "bad1" ] || [ "$model" = "bad2" ]; then
    echo "No API key found for $provider/$model"
    exit 1
  fi
  printf '%s\n' '{"type":"message_end","message":{"role":"assistant","content":[],"usage":{"input":80,"output":20,"cacheRead":0,"cacheWrite":0,"cost":{"total":0.25}}}}'
  touch STOP
fi
exit 0
"""


class RunFallbackTests(unittest.TestCase):
    def _run(self, name: str, chain: str, fallbacks: str = "") -> tuple[str, str, list[dict], int]:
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
                "PI_PROVIDER": "fake",
                "PI_MODEL": "model-a",
                "TALOS_LLM_CHAIN": chain,
                "PI_FALLBACKS": fallbacks,
                "NO_COLOR": "1",
                "MAX_ITERS": "5",
                "TALOS_RECON_GATE": "off",
                "TALOS_NO_PROGRESS_WARN": "99",
                "TALOS_NO_PROGRESS_BLOCK": "99",
                "TALOS_FAMILY_FAILS": "99",
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.12", name],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / name
            proc = subprocess.run(
                ["bash", str(RUN), str(campaign)],
                capture_output=True, text=True, env=env, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            logs = "\n".join(
                path.read_text(encoding="utf-8", errors="replace")
                for path in sorted((campaign / "logs").glob("loop-*.log"))
            )
            spend = []
            spend_path = campaign / "logs" / "spend.jsonl"
            if spend_path.exists():
                spend = [json.loads(line) for line in spend_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
            # Keep artifacts by reading them into the assertion tuple before cleanup.
            raw_count = len(list((campaign / "logs").glob("pi-*.jsonl")))
            return state, logs + "\n---RUNMETA---\n" + runmeta, spend, raw_count

    def test_failover_uses_next_model_and_records_it(self) -> None:
        state, text, spend, raw_count = self._run("fallbackbox", "fake:model-a,fake:model-b")
        self.assertNotIn("STATUS: BLOCKED", state)
        self.assertIn("MODELO: iter 1 intento 1/2 fake/model-a falló (API_AUTH); failover -> fake/model-b", text)
        self.assertIn("MODELO: iter 1 atendida por fake/model-b", text)
        self.assertIn("model_used=fake/model-b attempts=2/2 failovers=1 failover_reason=API_AUTH", text)
        self.assertIn("llm_chain=fake/model-a,fake/model-b", text)
        self.assertEqual(raw_count, 2)
        self.assertEqual(len(spend), 2)
        self.assertEqual([entry["model"] for entry in spend], ["model-a", "model-b"])
        self.assertEqual([entry["rc"] for entry in spend], [1, 0])
        self.assertEqual(spend[0]["attempt"], 1)
        self.assertEqual(spend[1]["attempt"], 2)
        self.assertEqual(spend[0]["failover_reason"], "API_AUTH")
        self.assertEqual(spend[1]["total_tokens"], 100)

    def test_pi_fallbacks_alias_appends_to_primary(self) -> None:
        state, text, spend, raw_count = self._run("fallbackalias", "", "fake:model-b")
        self.assertNotIn("STATUS: BLOCKED", state)
        self.assertIn("llm_chain=fake/model-a,fake/model-b", text)
        self.assertIn("model_used=fake/model-b attempts=2/2 failovers=1", text)
        self.assertEqual(raw_count, 2)
        self.assertEqual([entry["model"] for entry in spend], ["model-a", "model-b"])

    def test_exhausted_chain_blocks_without_infinite_retries(self) -> None:
        state, text, spend, raw_count = self._run("deadchain", "fake:bad1,fake:bad2")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("cadena de 2 modelo(s) agotada", state)
        self.assertIn("MODELO: iter 1 intento 1/2 fake/bad1 falló (API_AUTH); failover -> fake/bad2", text)
        self.assertIn("Cadena de modelos agotada (2/2)", text)
        self.assertEqual(raw_count, 2)
        self.assertEqual(len(spend), 2)


if __name__ == "__main__":
    unittest.main()
