#!/usr/bin/env python3
"""End-to-end tests for the optional planner/worker split (M3.2)."""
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
tools=""; model=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  if [ "${args[$i]}" = "--tools" ]; then tools="${args[$((i+1))]}"; fi
  if [ "${args[$i]}" = "--model" ]; then model="${args[$((i+1))]}"; fi
done
if [ "${1:-}" = "--mode" ] && [ "${2:-}" = "json" ]; then
  if [ "$tools" = "read" ]; then
    if [ "$model" = "badplan" ]; then
      echo "No API key found for planner"
      exit 1
    fi
    printf '%s\n' '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"Objetivo: probar /status\nIntención: I-001\nCriterio: 200 con JSON de upstreams\nRiesgo: —\nAlternativa: /health"}],"usage":{"input":20,"output":10,"cacheRead":0,"cacheWrite":0,"cost":{"total":0.01}}}}'
    exit 0
  fi
  printf '%s\n' '{"type":"message_end","message":{"role":"assistant","content":[],"usage":{"input":80,"output":20,"cacheRead":0,"cacheWrite":0,"cost":{"total":0.25}}}}'
  touch STOP
fi
exit 0
"""


class PlannerWorkerTests(unittest.TestCase):
    def _run(self, name: str, planner_chain: str, worker_chain: str) -> dict:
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
                "PI_MODEL": "work-model",
                "PI_FALLBACKS": "",
                "TALOS_LLM_CHAIN": "",
                "TALOS_PLANNER_WORKER": "1",
                "TALOS_PLANNER_CHAIN": planner_chain,
                "TALOS_WORKER_CHAIN": worker_chain,
                "TALOS_BASH_SANDBOX": "off",
                "TALOS_RECON_GATE": "off",
                "NO_COLOR": "1",
                "MAX_ITERS": "3",
                "TALOS_NO_PROGRESS_WARN": "99",
                "TALOS_NO_PROGRESS_BLOCK": "99",
                "TALOS_FAMILY_FAILS": "99",
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.41", name],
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
            spend_path = campaign / "logs" / "spend.jsonl"
            spend = []
            if spend_path.exists():
                spend = [json.loads(line) for line in spend_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            planner_files = [path.name for path in (campaign / "logs").glob("planner-plan-*.md")]
            return {
                "state": (campaign / "STATE.md").read_text(encoding="utf-8"),
                "logs": logs,
                "spend": spend,
                "runmeta": (campaign / "RUNMETA.md").read_text(encoding="utf-8"),
                "raw_count": len(list((campaign / "logs").glob("pi-*.jsonl"))),
                "planner_files": planner_files,
                "planner_text": (campaign / "logs" / planner_files[0]).read_text(encoding="utf-8") if planner_files else "",
                "analysis": (campaign / "ANALYSIS.md").read_text(encoding="utf-8"),
            }

    def test_planner_runs_first_and_prepends_plan_to_worker(self) -> None:
        result = self._run("plannerbox", "fake:plan-model", "fake:work-model")
        self.assertNotIn("STATUS: BLOCKED", result["state"])
        self.assertIn("PLANNER: iter 1 plan de fake/plan-model", result["logs"])
        self.assertIn("\n# PLAN DEL PLANNER\n\nObjetivo: probar /status", result["logs"])
        self.assertIn("# PLAN PLANNER — iter 1", result["planner_text"])
        self.assertEqual(result["raw_count"], 2)
        self.assertEqual(
            [(entry.get("role"), entry["model"], entry["rc"]) for entry in result["spend"]],
            [("planner", "plan-model", 0), ("worker", "work-model", 0)],
        )
        self.assertIn("role=planner model_used=fake/plan-model", result["runmeta"])
        self.assertIn("model_used=fake/work-model", result["runmeta"])
        self.assertIn("planner_worker=1 worker_chain=fake/work-model planner_chain=fake/plan-model", result["runmeta"])
        self.assertIn("Gasto por rol: planner=1 intento(s), 30 tokens, $0.0100", result["analysis"])
        self.assertIn("worker=1 intento(s), 100 tokens, $0.2500", result["analysis"])

    def test_planner_failure_does_not_stop_worker(self) -> None:
        result = self._run("plannerfail", "fake:badplan", "fake:work-model")
        self.assertNotIn("STATUS: BLOCKED", result["state"])
        self.assertIn("PLANNER: iter 1 falló (API_AUTH)", result["logs"])
        self.assertIn("el worker sigue sin plan", result["logs"])
        self.assertNotIn("\n# PLAN DEL PLANNER\n\n", result["logs"])
        self.assertEqual(
            [(entry.get("role"), entry["model"], entry["rc"]) for entry in result["spend"]],
            [("planner", "badplan", 1), ("worker", "work-model", 0)],
        )
        self.assertEqual(result["raw_count"], 2)


if __name__ == "__main__":
    unittest.main()
