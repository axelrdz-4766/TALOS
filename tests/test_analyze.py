#!/usr/bin/env python3
"""Tests for active-time and rejection accounting in analyze.py."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from analyze import build_analysis  # noqa: E402
from campaign_budget import append_iteration, write_budget  # noqa: E402
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    HYPOTHESIS_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]],
        ) + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text("# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n", encoding="utf-8")
    (root / "DEADENDS.md").write_text("# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n", encoding="utf-8")
    rows = [
        ["1", "F1", "0", "0", "1", "10", "0", "60"],
        ["2", "F1", "0", "0", "0", "12", "1", "30"],
        ["3", "F1", "0", "0", "0", "11", "0", "120"],
        ["4", "F1", "0", "0", "0", "9", "0", "80"],
        ["5", "F1", "0", "0", "0", "9", "0", "70"],
    ]
    (root / "metrics.md").write_text("# METRICS\n\n" + render_table(METRIC_COLUMNS, rows) + "\n", encoding="utf-8")
    (root / "TARGET.md").write_text("- IP: 10.0.0.5\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F1\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )
    (root / "logs").mkdir(exist_ok=True)
    (root / "logs" / "loop-a.log").write_text(
        "=== run 2026-01-01T10:00:00+00:00 x ===\n"
        "=== fin 2026-01-01T10:10:00+00:00 ===\n",
        encoding="utf-8",
    )
    (root / "logs" / "loop-b.log").write_text(
        "=== run 2026-01-01T11:00:00+00:00 x ===\n"
        "=== fin 2026-01-01T11:05:00+00:00 ===\n",
        encoding="utf-8",
    )
    raw = "\n".join(
        [
            '{"type":"tool_execution_start","toolName":"bash"}',
            '{"type":"tool_execution_start","toolName":"read"}',
            '{"type":"tool_execution_start","toolName":"write"}',
            '{"type":"tool_execution_start","toolName":"bash"}',
        ]
    )
    (root / "logs" / "pi-20260101-iter1.jsonl").write_text(raw + "\n", encoding="utf-8")


class AnalyzeTests(unittest.TestCase):
    def test_active_time_and_no_progress_exclude_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            text, data = build_analysis(campaign)
        self.assertAlmostEqual(data["runs"]["active_seconds"], 900.0)
        self.assertAlmostEqual(data["runs"]["wall_seconds"], 3900.0)
        self.assertAlmostEqual(data["runs"]["paused_seconds"], 3000.0)
        self.assertEqual(data["executed_iters"], 4)
        self.assertEqual(data["rejected_iters"], 1)
        self.assertEqual(data["zero_streak"], 3)
        self.assertAlmostEqual(data["zero_verified_seconds"], 270.0)
        self.assertAlmostEqual(data["executed_seconds"], 330.0)
        self.assertAlmostEqual(data["rejected_seconds"], 30.0)
        self.assertAlmostEqual(data["zero_verified_pct"], 270.0 / 330.0 * 100.0)
        self.assertEqual(data["call_stats"]["max"], 3)
        self.assertEqual(data["call_stats"]["over_12"], 0)
        self.assertIn("Tiempo activo (ventanas de run)", text)
        self.assertIn("excluye rechazos", text)
        self.assertEqual(data["hints"], [])

    def test_campaign_budget_section_is_rendered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            write_budget(campaign, max_tokens=1000, max_usd=2.0, warn_pct=80)
            append_iteration(
                campaign,
                iteration=1,
                summary={
                    "input_tokens": 700,
                    "output_tokens": 100,
                    "cache_read_tokens": 0,
                    "cache_write_tokens": 0,
                    "cost_usd": 0.5,
                    "rc": 0,
                    "timed_out": False,
                    "tool_calls": 1,
                    "seconds": 1,
                },
                rejected=False,
                provider="test",
                model="model",
                raw_file="pi-test-iter1.jsonl",
            )
            text, data = build_analysis(campaign)
        self.assertIn("## Presupuesto de campaña", text)
        self.assertIn("tokens 800/1000 (80.0%)", text)
        self.assertIn("Costo reportado por Pi por hecho VERIFIED", text)
        self.assertEqual(data["budget"]["totals"]["total_tokens"], 800)
        self.assertEqual(data["budget"]["assessment"]["verdict"], "WARN")

    def test_asset_coverage_section_is_rendered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            (campaign / "ASSETS.md").write_text(
                "# ASSETS\n\n"
                + render_table(
                    ASSET_COLUMNS,
                    [
                        ["A-001", "port", "80/tcp", "—", "nmap", "loot/nmap.txt", "SIN_PROBAR", "F-001"],
                        ["A-002", "service", "http", "A-001", "nmap", "loot/nmap.txt", "CUBIERTO", "F-001"],
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "HYPOTHESES.md").write_text(
                "# HYPOTHESES\n\n"
                + render_table(
                    HYPOTHESIS_COLUMNS,
                    [["H-001", "A-001", "F-001", "probar /status", "200 con JSON", "1", "NUEVA"]],
                )
                + "\n",
                encoding="utf-8",
            )
            text, data = build_analysis(campaign)
        self.assertIn("## Cobertura de activos", text)
        self.assertIn("A-001 [port] 80/tcp", text)
        self.assertIn("Hipótesis abiertas", text)
        self.assertEqual(len(data["assets"]), 2)
        self.assertEqual(len(data["hypotheses"]), 1)


class AnalyzeHintTests(unittest.TestCase):
    def test_hints_are_counted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            (campaign / "HINTS.md").write_text(
                "# HINTS\n\n| fecha | fase | pista |\n| --- | --- | --- |\n"
                "| 2026-01-01T10:00:00+00:00 | F4 | probar /status |\n",
                encoding="utf-8",
            )
            text, data = build_analysis(campaign)
        self.assertEqual(len(data["hints"]), 1)
        self.assertEqual(data["hints"][0]["pista"], "probar /status")
        self.assertIn("Pistas humanas registradas: 1", text)


if __name__ == "__main__":
    unittest.main()
