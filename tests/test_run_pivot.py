#!/usr/bin/env python3
"""Tests for PIVOT verdicts wired into the TALOS loop."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

FAKE_PI = r"""#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "fake-pi 1.0"; exit 0; fi
if [ "${1:-}" = "auth" ]; then exit 0; fi
case " $* " in
  *" --mode json "*) ;;
  *) exit 0 ;;
esac
COUNT_FILE="${FAKE_PI_COUNT:?}"
count=0
[ -f "$COUNT_FILE" ] && count=$(cat "$COUNT_FILE")
count=$((count + 1))
printf '%s' "$count" > "$COUNT_FILE"
last=""
for a in "$@"; do last="$a"; done
if [ -n "${FAKE_PROMPT_DIR:-}" ]; then
  mkdir -p "$FAKE_PROMPT_DIR"
  printf '%s' "$last" > "$FAKE_PROMPT_DIR/prompt-$count.txt"
fi
if [ -n "${FAKE_STATE_HELPER:-}" ]; then
  python3 "$FAKE_STATE_HELPER" "$count" "$FAKE_CAMPAIGN" "$TALOS_ROOT/scripts" || exit 0
fi
if [ -n "${FAKE_STOP_AT:-}" ] && [ "$count" = "$FAKE_STOP_AT" ]; then
  touch "$FAKE_CAMPAIGN/STOP"
fi
exit 0
"""

STATE_HELPER = r"""import argparse
import sys
from pathlib import Path

count = int(sys.argv[1])
campaign = Path(sys.argv[2])
scripts = sys.argv[3]
sys.path.insert(0, scripts)
import campaign_state
from campaign_lib import read_table

if count == 1:
    ns = argparse.Namespace(
        sources="F-001", accion="probar", cmd="true", effect="x",
        gate="no", alineacion="F1", creada="", familia="fam-muerta",
    )
    iid = campaign_state.intent_add(ns, campaign)
    ns2 = argparse.Namespace(
        tag="FAILED", hecho="fallo 1", comando="—", artefacto="logs/x", ts="", padre=iid,
    )
    campaign_state.fact_add(ns2, campaign)
elif count == 2:
    _header, rows = read_table(campaign / "INTENTS.md")
    iid = next(row[0] for row in rows if row[1] == "OPEN")
    ns2 = argparse.Namespace(
        tag="FAILED", hecho="fallo 2", comando="—", artefacto="logs/x", ts="", padre=iid,
    )
    campaign_state.fact_add(ns2, campaign)
"""


def _copy_repo(dest: Path) -> Path:
    ignored = shutil.ignore_patterns(
        ".git",
        "__pycache__",
        "*.pyc",
        "campaigns",
        "evidence",
        "tests",
        "logs",
        "loot",
        "harness.env",
    )
    shutil.copytree(REPO, dest, ignore=ignored)
    return dest


class RunPivotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = _copy_repo(self.root / "repo")
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.fake_pi = self.root / "fake-pi"
        self.fake_pi.write_text(FAKE_PI, encoding="utf-8")
        self.fake_pi.chmod(self.fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.helper = self.root / "state-helper.py"
        self.helper.write_text(STATE_HELPER, encoding="utf-8")
        self.prompt_dir = self.root / "prompts"
        self.count_file = self.root / "count"
        self.env = {
            **os.environ,
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "NO_COLOR": "1",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "FAKE_PI_COUNT": str(self.count_file),
            "FAKE_PROMPT_DIR": str(self.prompt_dir),
        }
        for key in (
            "TALOS_AGGRESSIVE",
            "VENICE_API_KEY",
            "TALOS_FAMILY_FAIL_MODE",
            "TALOS_FAMILY_EXHAUST_ACTION",
            "TALOS_NOPROG_EXHAUST_ACTION",
            "TALOS_PIVOT_MAX",
            "TALOS_HYPOTHESIS_MAX_AGE",
            "FAKE_STATE_HELPER",
            "FAKE_STOP_AT",
        ):
            self.env.pop(key, None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def create_campaign(self, name: str) -> Path:
        created = subprocess.run(
            ["bash", str(self.repo / "scripts" / "new-target.sh"), "10.0.0.9", name],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        return self.campaigns / name

    def run_campaign(self, campaign: Path, extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **extra_env, "FAKE_CAMPAIGN": str(campaign)}
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "run.sh"), str(campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )

    def logs_of(self, campaign: Path) -> str:
        return "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((campaign / "logs").glob("loop-*.log"))
        )

    def test_noprogress_pivot_injects_review_and_blocks_when_budget_exhausted(self) -> None:
        campaign = self.create_campaign("pivotbox")
        proc = self.run_campaign(
            campaign,
            {
                "MAX_ITERS": "6",
                "TALOS_NO_PROGRESS_WARN": "2",
                "TALOS_NO_PROGRESS_BLOCK": "2",
                "TALOS_NOPROG_EXHAUST_ACTION": "pivot",
                "TALOS_PIVOT_MAX": "2",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "6")
        prompt3 = (self.prompt_dir / "prompt-3.txt").read_text(encoding="utf-8")
        self.assertIn("# PIVOT OBLIGATORIO DEL HARNESS", prompt3)
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("pivot no disponible", state)
        logs = self.logs_of(campaign)
        self.assertIn("NO-PROGRESO: pivot automático en vez de BLOCKED", logs)
        self.assertIn("STOP: SIN_PROGRESO", logs)
        pivot_state = json.loads(
            (campaign / "logs" / "pivot-state.json").read_text(encoding="utf-8")
        )
        self.assertEqual(pivot_state["consecutive_pivots"], 3)
        self.assertFalse((campaign / "logs" / "PIVOT_REVIEW.md").exists())

    def test_family_pivot_drops_open_intent_and_continues(self) -> None:
        campaign = self.create_campaign("familypivot")
        proc = self.run_campaign(
            campaign,
            {
                "MAX_ITERS": "4",
                "TALOS_FAMILY_FAIL_MODE": "strict",
                "TALOS_FAMILY_EXHAUST_ACTION": "pivot",
                "TALOS_FAMILY_FAILS": "2",
                "TALOS_PIVOT_MAX": "2",
                "FAKE_STATE_HELPER": str(self.helper),
                "FAKE_STOP_AT": "3",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "3")
        prompt3 = (self.prompt_dir / "prompt-3.txt").read_text(encoding="utf-8")
        self.assertIn("# PIVOT OBLIGATORIO DEL HARNESS", prompt3)
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertNotIn("FAMILIA_AGOTADA", state)
        self.assertIn("STATUS: RUNNING", state)
        intents = (campaign / "INTENTS.md").read_text(encoding="utf-8")
        self.assertIn("| I-001 | DROPPED |", intents)
        logs = self.logs_of(campaign)
        self.assertIn("FAMILIA: pivot automático en familia fam-muerta", logs)
        progress = json.loads(
            (campaign / "logs" / "family-progress.json").read_text(encoding="utf-8")
        )
        self.assertEqual(progress["families"]["fam-muerta"]["fails"], 0)
        self.assertFalse(progress["blocked"])
        self.assertFalse((campaign / "logs" / "PIVOT_REVIEW.md").exists())


if __name__ == "__main__":
    unittest.main()
