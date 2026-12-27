#!/usr/bin/env python3
"""Tests for scripts/progress_guard.py (no-progress circuit breaker)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "progress_guard.py"
sys.path.insert(0, str(SCRIPT.parent))
from campaign_lib import FACT_COLUMNS, render_table  # noqa: E402
from progress_guard import is_negative_sweep_fact  # noqa: E402


def stats(verified: int, phase: str = "F4", status: str = "RUNNING") -> str:
    return json.dumps({"facts_verified": verified, "phase": phase, "status": status})


def fact(fid: str, hecho: str, padre: str) -> list[str]:
    return [fid, "VERIFIED", hecho, "cmd", "notes/x.txt", "2026-01-01", padre]


def write_facts(campaign: Path, rows: list[list[str]]) -> None:
    (campaign / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(FACT_COLUMNS, rows) + "\n", encoding="utf-8"
    )


def write_intents(campaign: Path, rows: list[list[str]]) -> None:
    (campaign / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(["ID", "estado", "fase"], rows) + "\n",
        encoding="utf-8",
    )


class ProgressGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        (self.campaign / "logs").mkdir(parents=True)
        self.env = {
            **os.environ,
            "TALOS_NO_PROGRESS_WARN": "2",
            "TALOS_NO_PROGRESS_BLOCK": "4",
        }
        self.env.pop("TALOS_NOPROG_EXHAUST_ACTION", None)
        self.warning = self.campaign / "logs" / "STUCK_REVIEW.md"
        self.progress = self.campaign / "logs" / "progress.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def update(self, before: str, after: str, rejected: str = "0") -> str:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.campaign), before, after, rejected],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def start(self) -> str:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--start", str(self.campaign)],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_soft_warning_then_hard_block_then_reset(self) -> None:
        self.assertEqual(self.update(stats(10), stats(10)), "OK 1 F4")
        self.assertFalse(self.warning.exists())
        self.assertEqual(self.update(stats(10), stats(10)), "WARN 2 F4")
        self.assertTrue(self.warning.exists())
        self.assertIn("Revisión obligatoria", self.warning.read_text(encoding="utf-8"))
        self.assertEqual(self.update(stats(10), stats(10)), "OK 3 F4")
        self.assertEqual(self.update(stats(10), stats(10)), "BLOCK 4 F4")
        self.assertFalse(self.warning.exists())
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["streak"], 4)
        self.assertTrue(state["blocked"])
        self.assertEqual(self.start(), "RESET")
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["streak"], 0)
        self.assertFalse(state["blocked"])

    def test_new_verified_fact_resets_and_clears_warning(self) -> None:
        self.assertEqual(self.update(stats(10), stats(10)), "OK 1 F4")
        self.assertEqual(self.update(stats(10), stats(10)), "WARN 2 F4")
        self.assertTrue(self.warning.exists())
        self.assertEqual(self.update(stats(10), stats(11)), "OK 0 F4")
        self.assertFalse(self.warning.exists())
        self.assertEqual(self.update(stats(11), stats(11)), "OK 1 F4")

    def test_rejection_does_not_increment(self) -> None:
        self.assertEqual(self.update(stats(10), stats(10)), "OK 1 F4")
        self.assertEqual(self.update(stats(10), stats(10), "1"), "OK 1 F4")
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["streak"], 1)

    def test_phase_change_resets(self) -> None:
        self.assertEqual(self.update(stats(10), stats(10, phase="F4")), "OK 1 F4")
        self.assertEqual(self.update(stats(10), stats(10, phase="F5")), "OK 0 F5")
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["streak"], 0)

    def test_done_or_blocked_iteration_is_skipped(self) -> None:
        self.assertEqual(self.update(stats(10), stats(10, status="DONE")), "SKIP")
        self.assertEqual(self.update(stats(10), stats(10, status="BLOCKED")), "SKIP")
        self.assertFalse(self.progress.exists())

    def test_soft_warning_only_once_per_streak(self) -> None:
        self.assertEqual(self.update(stats(10), stats(10)), "OK 1 F4")
        self.assertEqual(self.update(stats(10), stats(10)), "WARN 2 F4")
        self.assertEqual(self.update(stats(10), stats(10)), "OK 3 F4")
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertTrue(state["warned"])

    def test_pivot_action_resets_streak_without_touching_state(self) -> None:
        state_path = self.campaign / "STATE.md"
        state_path.write_text(
            "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F4\nAUTONOMY: low\nSTATUS: RUNNING\n",
            encoding="utf-8",
        )
        before = state_path.read_bytes()
        self.env["TALOS_NOPROG_EXHAUST_ACTION"] = "pivot"
        self.env["TALOS_NO_PROGRESS_BLOCK"] = "2"
        self.env["TALOS_NO_PROGRESS_WARN"] = "10"
        self.assertEqual(self.update(stats(10), stats(10)), "OK 1 F4")
        self.assertEqual(self.update(stats(10), stats(10)), "PIVOT 2 F4")
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["streak"], 0)
        self.assertFalse(state["blocked"])
        self.assertFalse(state["warned"])
        self.assertEqual(state_path.read_bytes(), before)

    def test_negative_sweep_fact_truth_table(self) -> None:
        self.assertTrue(is_negative_sweep_fact("sweep: 69 paths 404"))
        self.assertTrue(
            is_negative_sweep_fact(
                "matriz de 20 variantes sin diferencial (md5 constante)"
            )
        )
        self.assertFalse(
            is_negative_sweep_fact(
                "403 diferencial vs 404 en /.well-known con BASE diferente"
            )
        )
        self.assertFalse(is_negative_sweep_fact("RCE uid=33 confirmado"))

    def test_404_storm_is_not_productive_but_legacy_streak_stays_zero(self) -> None:
        self.env["TALOS_NO_PROGRESS_WARN"] = "99"
        self.env["TALOS_NO_PROGRESS_BLOCK"] = "99"
        write_intents(self.campaign, [["I-001", "OPEN", "F2"]])
        facts = [fact("F-001", "target definido", "—")]
        write_facts(self.campaign, facts)
        self.progress.write_text(
            json.dumps({"seen_verified_ids": ["F-001"]}), encoding="utf-8"
        )
        facts.append(fact("F-002", "barrido de rutas: 60 paths 404", "I-001"))
        write_facts(self.campaign, facts)
        self.assertEqual(
            self.update(stats(1, phase="F2"), stats(2, phase="F2")), "OK 0 F2"
        )
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["streak"], 0)
        self.assertEqual(state["productive_streak"], 1)
        self.assertEqual(state["phase_streak"], 1)
        for index, hecho in enumerate(
            [
                "sweep: 40 paths 404",
                "matriz de 20 variantes sin diferencial (md5 constante)",
            ],
            start=3,
        ):
            facts.append(fact(f"F-{index:03d}", hecho, "I-001"))
            write_facts(self.campaign, facts)
            self.assertEqual(
                self.update(
                    stats(index - 1, phase="F2"), stats(index, phase="F2")
                ),
                "OK 0 F2",
            )
            state = json.loads(self.progress.read_text(encoding="utf-8"))
            self.assertEqual(state["streak"], 0)
            self.assertEqual(state["productive_streak"], index - 1)
        facts.append(fact("F-005", "SQLi confirmada en login", "I-001"))
        write_facts(self.campaign, facts)
        self.assertEqual(
            self.update(stats(4, phase="F2"), stats(5, phase="F2")), "OK 0 F2"
        )
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["productive_streak"], 0)
        self.assertEqual(state["phase_streak"], 0)

    def test_phase_streak_uses_intent_phase(self) -> None:
        self.env["TALOS_NO_PROGRESS_WARN"] = "99"
        self.env["TALOS_NO_PROGRESS_BLOCK"] = "99"
        write_intents(
            self.campaign,
            [["I-web", "OPEN", "F2"], ["I-lpe", "OPEN", "F6"]],
        )
        facts = [fact("F-001", "target definido", "—")]
        write_facts(self.campaign, facts)
        self.progress.write_text(
            json.dumps({"seen_verified_ids": ["F-001"]}), encoding="utf-8"
        )
        self.assertEqual(
            self.update(stats(1, phase="F6"), stats(1, phase="F6")), "OK 1 F6"
        )
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["phase_streak"], 1)
        self.assertEqual(state["productive_streak"], 1)
        facts.append(fact("F-002", "hallazgo parser HTTP", "I-web"))
        write_facts(self.campaign, facts)
        self.assertEqual(
            self.update(stats(1, phase="F6"), stats(2, phase="F6")), "OK 0 F6"
        )
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["productive_streak"], 0)
        self.assertEqual(state["phase_streak"], 2)
        facts.append(fact("F-003", "root por cron", "I-lpe"))
        write_facts(self.campaign, facts)
        self.assertEqual(
            self.update(stats(2, phase="F6"), stats(3, phase="F6")), "OK 0 F6"
        )
        state = json.loads(self.progress.read_text(encoding="utf-8"))
        self.assertEqual(state["productive_streak"], 0)
        self.assertEqual(state["phase_streak"], 0)


if __name__ == "__main__":
    unittest.main()
