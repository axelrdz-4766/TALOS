#!/usr/bin/env python3
"""Tests for active-time and rejection accounting in analyze.py."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from analyze import build_analysis, scan_run_windows  # noqa: E402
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


class TokenCostTests(unittest.TestCase):
    def analyze_usage(self, *samples):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_campaign(root)
            messages = [{"role": "user", "usage": {"input": 123456}}]
            messages.extend({"role": "assistant", "usage": sample} for sample in samples)
            events = [json.dumps({"type": "message_end", "message": msg}) for msg in messages]
            (root / "logs" / "pi-20260101-iter1.jsonl").write_text("\n".join(events))
            text, data = build_analysis(root)
            return text, data["raw"]["tokens"]

    def test_price_per_million_and_reported_cost_are_independent(self):
        text, tokens = self.analyze_usage(
            {"input": 1000000, "output": 0, "cacheRead": 1000000, "cacheWrite": 0, "cost": 0.25},
            {"input": 0, "output": 1000000, "cacheRead": 0, "cacheWrite": 0,
             "reasoning": 123, "cost": {"total": 0.125}},
        )
        self.assertEqual(tokens["cost"], 0.375)
        self.assertEqual(tokens["total"], 3000000)
        self.assertIn("Entrada sin caché | 1000000 | 0.075 | $0.075", text)
        self.assertIn("Salida | 1000000 | 0.300 | $0.300", text)
        self.assertIn("Lectura de caché | 1000000 | 0.0037 | $0.0037", text)
        self.assertIn("Estimación de referencia: $0.3787", text)
        self.assertIn("Reportado por Pi: $0.375", text)

    def test_cache_write_unpriced_and_missing_cost(self):
        text, tokens = self.analyze_usage({"input": 0, "output": 0, "cacheRead": 1, "cacheWrite": 9})
        self.assertEqual(tokens["total"], 10)
        self.assertIn("Escritura de caché | 9 | sin tarifa", text)
        self.assertIn("Estimación parcial: $0.0000000037", text)
        self.assertIn("Reportado por Pi: sin dato", text)

    def test_only_unpriced_tokens_do_not_imply_a_free_run(self):
        text, tokens = self.analyze_usage({"cacheWrite": 42, "input": -1, "cost": "NaN"})
        self.assertEqual(tokens["total"], 42)
        self.assertIn("Estimación no disponible", text)
        self.assertIn("Reportado por Pi: sin dato", text)

    def test_zero_cost_incomplete_usage_and_no_samples(self):
        text, _ = self.analyze_usage({"input": 100, "output": 10, "cacheRead": 0,
                                       "cacheWrite": 0, "cost": {"total": 0}})
        self.assertIn("Reportado por Pi: $0.00", text)
        self.assertIn("Estimación de referencia: $0.0000105", text)
        partial, _ = self.analyze_usage({"input": 100, "output": 10, "cost": 0.1}, None)
        self.assertIn("Estimación parcial", partial)
        self.assertIn("Reportado por Pi: $0.10 (parcial", partial)
        empty, _ = self.analyze_usage(None)
        self.assertIn("sin datos de tokens", empty)
        self.assertNotIn("Estimación de referencia: $0", empty)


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

    def test_gate_facts_and_dropped_classes_are_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            facts = [
                ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
                ["F-010", "FAILED", "fallo SQLi; FAILCLASS:SQLI", "curl", "notes/x", "2026-01-01", "I-002"],
                ["F-011", "FAILED", "fallo sin clase", "curl", "notes/x", "2026-01-01", "I-003"],
                ["F-GATE-001", "GATE_APROBADO", "gate aprobado", "—", "notes/x", "2026-01-01", "—"],
                ["F-GATE-002", "GATE_PENDIENTE", "gate pendiente", "—", "notes/x", "2026-01-01", "—"],
            ]
            intents = [
                ["I-002", "DROPPED", "F-001", "probar", "curl", "fallo", "no", "F1", "2026-01-01", "fam-b"],
                ["I-003", "DROPPED", "F-001", "probar2", "curl", "fallo", "no", "F1", "2026-01-01", "fam-c"],
            ]
            (campaign / "FACTS.md").write_text(
                "# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n",
                encoding="utf-8",
            )
            (campaign / "INTENTS.md").write_text(
                "# INTENTS\n\n" + render_table(INTENT_COLUMNS, intents) + "\n",
                encoding="utf-8",
            )
            text, data = build_analysis(campaign)
        self.assertEqual(data["stats"]["facts_non_gate"], 3)
        self.assertEqual(data["stats"]["facts_gate"], 2)
        self.assertIn("3 sin gates", text)
        self.assertIn("2 gates (1 APROBADO, 1 PENDIENTE)", text)
        self.assertIn(
            "DROPPED por clase de fallo: SQLI:1, sin-etiqueta:1", text
        )

    def test_negative_root_mention_is_reported_as_not_obtained(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            facts = [
                ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
                [
                    "F-033",
                    "VERIFIED",
                    "root.txt existe pero Access is denied; PROOF: efecto=denegado",
                    "dir",
                    "notes/x",
                    "2026-01-01",
                    "—",
                ],
            ]
            (campaign / "FACTS.md").write_text(
                "# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n",
                encoding="utf-8",
            )
            text, _data = build_analysis(campaign)
        self.assertIn("Tiempo a root: no obtenido", text)
        self.assertNotIn("Tiempo a root: hecho F-033", text)

    def _campaign_with_roles(self, roles: list[str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        campaign = Path(tmp.name) / "box"
        make_campaign(campaign)
        write_budget(campaign, max_tokens=100000, max_usd=0, warn_pct=80)
        for index, role in enumerate(roles, 1):
            append_iteration(
                campaign,
                iteration=index,
                summary={
                    "input_tokens": 100,
                    "output_tokens": 50,
                    "cache_read_tokens": 0,
                    "cache_write_tokens": 0,
                    "cost_usd": 0.1,
                    "rc": 0,
                    "timed_out": False,
                    "tool_calls": 1,
                    "seconds": 1,
                },
                rejected=False,
                provider="test",
                model="model",
                raw_file=f"pi-test-iter{index}.jsonl",
                role=role,
            )
        return campaign

    def test_gasto_por_rol_includes_branch_and_stagnation(self) -> None:
        campaign = self._campaign_with_roles(
            ["worker", "branch", "planner", "stagnation_review"]
        )
        text, _data = build_analysis(campaign)
        line = next(
            row for row in text.splitlines() if row.startswith("- Gasto por rol:")
        )
        for role in ("planner", "worker", "branch", "stagnation_review"):
            self.assertIn(f"{role}=", line)
        self.assertLess(line.index("planner="), line.index("worker="))
        self.assertLess(line.index("worker="), line.index("branch="))
        self.assertLess(line.index("branch="), line.index("stagnation_review="))

    def test_gasto_por_rol_keeps_planner_then_worker_order(self) -> None:
        campaign = self._campaign_with_roles(["worker", "planner"])
        text, _data = build_analysis(campaign)
        line = next(
            row for row in text.splitlines() if row.startswith("- Gasto por rol:")
        )
        self.assertIn("planner=1 intento(s), 150 tokens, $0.1000", line)
        self.assertIn("worker=1 intento(s), 150 tokens, $0.1000", line)
        self.assertLess(line.index("planner="), line.index("worker="))
        self.assertNotIn("branch=", line)
        self.assertNotIn("stagnation_review=", line)


class AnalyzeReconTests(unittest.TestCase):
    def test_recon_section_has_types_time_cost_and_queues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            (campaign / "FACTS.md").write_text(
                "# FACTS\n\n"
                + render_table(
                    FACT_COLUMNS,
                    [
                        ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
                        ["F-002", "VERIFIED", "top scan", "nmap --top-ports 1000", "notes/nmap-top1000.txt", "2026-01-01", "I-001"],
                        ["F-003", "VERIFIED", "barrido sin hipotesis", "ffuf", "notes/vhosts.txt", "2026-01-01", "I-002"],
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "INTENTS.md").write_text(
                "# INTENTS\n\n"
                + render_table(
                    INTENT_COLUMNS,
                    [
                        ["I-001", "DONE", "F-001", "top scan", "nmap", "efecto", "no", "F1", "2026-01-01", "nmap-top"],
                        ["I-002", "DONE", "F-001", "vhost brute", "ffuf", "efecto", "no", "F1", "2026-01-01", "vhost-brute"],
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "metrics.md").write_text(
                "# METRICS\n\n"
                + render_table(
                    METRIC_COLUMNS,
                    [
                        ["1", "F1", "0", "0", "1", "10", "0", "30"],
                        ["2", "F2", "0", "0", "1", "12", "0", "45"],
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "ASSETS.md").write_text(
                "# ASSETS\n\n"
                + render_table(
                    ASSET_COLUMNS,
                    [["A-001", "port", "22/tcp", "—", "nmap", "notes/nmap-top1000.txt", "CUBIERTO", "F-002", "—"]],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "HYPOTHESES.md").write_text(
                "# HYPOTHESES\n\n"
                + render_table(
                    HYPOTHESIS_COLUMNS,
                    [["H-001", "A-001", "F-002", "probar ssh", "banner", "1", "NUEVA"]],
                )
                + "\n",
                encoding="utf-8",
            )
            (campaign / "logs" / "family-progress.json").write_text(
                '{"families": {"dir-fuzz": {"fails": 999}}}\n', encoding="utf-8"
            )
            write_budget(campaign, max_tokens=1000, max_usd=2.0, warn_pct=80)
            append_iteration(
                campaign,
                iteration=1,
                summary={
                    "input_tokens": 700,
                    "output_tokens": 100,
                    "cache_read_tokens": 0,
                    "cache_write_tokens": 0,
                    "cost_usd": 2.0,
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
        self.assertIn("## Recon", text)
        self.assertIn("| port | 1 | 0 | 0 | 1 | 0 |", text)
        self.assertIn("Tiempo F1: 30s (1 iter) · F2: 45s (1 iter)", text)
        self.assertIn("costo por activo $2.0000", text)
        self.assertIn("**Barridos sin hipótesis:** vhost-brute", text)
        self.assertIn("**Familias de recon agotadas**", text)
        self.assertIn("dir-fuzz", text)
        self.assertEqual(data["recon"]["f1_seconds"], 30.0)
        self.assertEqual(data["recon"]["f2_seconds"], 45.0)
        self.assertIn("vhost-brute", data["recon"]["sweeps_without_hypothesis"])
        self.assertIn("dir-fuzz", data["recon"]["exhausted_families"])

    def test_legacy_campaign_still_gets_recon_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            text, data = build_analysis(campaign)
        self.assertIn("## Recon", text)
        self.assertIn("Sin activos en `ASSETS.md`", text)
        self.assertIn("no evaluables (sin HYPOTHESES.md legacy)", text)
        self.assertIn("Tiempo F1:", text)
        self.assertNotIn("**Barridos sin hipótesis:** vhost-brute", text)
        self.assertIn("recon", data)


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


class ScanRunWindowsTests(unittest.TestCase):
    def test_open_window_closes_at_injected_now(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            logs = campaign / "logs"
            logs.mkdir(parents=True)
            (logs / "loop-test.log").write_text(
                "=== run 2026-12-26T01:00:00-06:00 host ===\n",
                encoding="utf-8",
            )
            runs = scan_run_windows(
                campaign, now=datetime.fromisoformat("2026-12-26T01:10:00-06:00")
            )
        self.assertEqual(runs["runs"], 1)
        self.assertEqual(runs["active_seconds"], 600.0)
        self.assertEqual(runs["wall_seconds"], 600.0)
        self.assertEqual(runs["paused_seconds"], 0.0)

    def test_closed_window_matches_previous_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            logs = campaign / "logs"
            logs.mkdir(parents=True)
            (logs / "loop-test.log").write_text(
                "=== run 2026-12-26T01:00:00-06:00 host ===\n"
                "=== fin 2026-12-26T01:10:00-06:00 ===\n",
                encoding="utf-8",
            )
            runs = scan_run_windows(campaign, now=datetime.fromisoformat("2026-12-26T02:00:00-06:00"))
        self.assertEqual(runs["runs"], 1)
        self.assertEqual(runs["active_seconds"], 600.0)

    def test_new_start_closes_previous_and_stray_fin_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            logs = campaign / "logs"
            logs.mkdir(parents=True)
            (logs / "loop-test.log").write_text(
                "=== fin 2026-12-26T00:00:00-06:00 ===\n"
                "=== run 2026-12-26T01:00:00-06:00 host ===\n"
                "=== run 2026-12-26T01:10:00-06:00 host ===\n",
                encoding="utf-8",
            )
            runs = scan_run_windows(campaign, now=datetime.fromisoformat("2026-12-26T01:20:00-06:00"))
        self.assertEqual(runs["runs"], 2)
        self.assertEqual(runs["active_seconds"], 1200.0)

    def test_invalid_dates_and_missing_logs_do_not_raise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            self.assertEqual(
                scan_run_windows(campaign, now=datetime.fromisoformat("2026-12-26T01:10:00-06:00")),
                {"runs": 0, "active_seconds": 0.0, "wall_seconds": 0.0, "paused_seconds": 0.0},
            )
            logs = campaign / "logs"
            logs.mkdir(parents=True)
            (logs / "loop-test.log").write_text(
                "=== run not-a-date ===\n=== fin also-bad ===\n",
                encoding="utf-8",
            )
            runs = scan_run_windows(campaign, now=datetime.fromisoformat("2026-12-26T01:10:00-06:00"))
        self.assertEqual(runs["runs"], 0)

    def test_preflight_only_open_window_does_not_overlap_real_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            logs = campaign / "logs"
            logs.mkdir(parents=True)
            (logs / "loop-20261226-143107.log").write_text(
                "=== run 2026-12-26T14:31:07-06:00 host ===\n",
                encoding="utf-8",
            )
            (logs / "loop-20261226-143445.log").write_text(
                "=== run 2026-12-26T14:34:45-06:00 host ===\n"
                "=== ITER 1 2026-12-26T14:34:46-06:00 ===\n"
                "=== fin 2026-12-26T15:32:02-06:00 ===\n",
                encoding="utf-8",
            )
            runs = scan_run_windows(
                campaign, now=datetime.fromisoformat("2026-12-26T16:30:00-06:00")
            )
        self.assertEqual(runs["runs"], 1)
        self.assertEqual(runs["active_seconds"], 3437.0)
        self.assertEqual(runs["wall_seconds"], 3437.0)
        self.assertEqual(runs["paused_seconds"], 0.0)

    def test_cross_file_open_window_with_iters_closes_at_next_start(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            logs = campaign / "logs"
            logs.mkdir(parents=True)
            (logs / "loop-a.log").write_text(
                "=== run 2026-12-26T01:00:00-06:00 host ===\n"
                "=== ITER 1 2026-12-26T01:00:01-06:00 ===\n",
                encoding="utf-8",
            )
            (logs / "loop-b.log").write_text(
                "=== run 2026-12-26T01:20:00-06:00 host ===\n"
                "=== fin 2026-12-26T01:50:00-06:00 ===\n",
                encoding="utf-8",
            )
            runs = scan_run_windows(
                campaign, now=datetime.fromisoformat("2026-12-26T02:00:00-06:00")
            )
        self.assertEqual(runs["runs"], 2)
        self.assertEqual(runs["active_seconds"], 3000.0)
        self.assertEqual(runs["wall_seconds"], 3000.0)
        self.assertEqual(runs["paused_seconds"], 0.0)

    def test_overlapping_closed_windows_union_active_time(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            logs = campaign / "logs"
            logs.mkdir(parents=True)
            (logs / "loop-a.log").write_text(
                "=== run 2026-12-26T01:00:00-06:00 host ===\n"
                "=== fin 2026-12-26T01:40:00-06:00 ===\n",
                encoding="utf-8",
            )
            (logs / "loop-b.log").write_text(
                "=== run 2026-12-26T01:10:00-06:00 host ===\n"
                "=== fin 2026-12-26T01:50:00-06:00 ===\n",
                encoding="utf-8",
            )
            runs = scan_run_windows(
                campaign, now=datetime.fromisoformat("2026-12-26T02:00:00-06:00")
            )
        self.assertEqual(runs["runs"], 2)
        self.assertEqual(runs["active_seconds"], 3000.0)
        self.assertEqual(runs["wall_seconds"], 3000.0)

    def test_guard_blocks_state_only_and_effective_actions(self) -> None:
        from analyze import scan_raw

        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            make_campaign(campaign)
            events = [
                {
                    "type": "tool_execution_start",
                    "toolCallId": "c1",
                    "toolName": "bash",
                    "args": {"command": "echo uno"},
                },
                {
                    "type": "tool_execution_end",
                    "toolCallId": "c1",
                    "toolName": "bash",
                    "isError": False,
                    "durationMs": 100,
                    "result": {"content": [{"type": "text", "text": "ok"}]},
                },
                {
                    "type": "tool_execution_start",
                    "toolCallId": "c2",
                    "toolName": "bash",
                    "args": {
                        "command": "python3 campaign_batch.py apply --file notes/ops.json"
                    },
                },
                {
                    "type": "tool_execution_end",
                    "toolCallId": "c2",
                    "toolName": "bash",
                    "isError": False,
                    "durationMs": 200,
                    "result": {"content": [{"type": "text", "text": "ok"}]},
                },
                {
                    "type": "tool_execution_start",
                    "toolCallId": "c3",
                    "toolName": "bash",
                    "args": {"command": "echo tres"},
                },
                {
                    "type": "tool_execution_end",
                    "toolCallId": "c3",
                    "toolName": "bash",
                    "isError": False,
                    "durationMs": 300,
                    "result": {"content": [{"type": "text", "text": "ok"}]},
                },
                {
                    "type": "tool_execution_start",
                    "toolCallId": "c4",
                    "toolName": "bash",
                    "args": {"command": "curl http://10.0.0.5/"},
                },
                {
                    "type": "tool_execution_end",
                    "toolCallId": "c4",
                    "toolName": "bash",
                    "isError": True,
                    "durationMs": None,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": "Presupuesto de acción agotado (16/16 llamadas bash/read)",
                            }
                        ]
                    },
                },
                {
                    "type": "tool_execution_start",
                    "toolCallId": "c5",
                    "toolName": "bash",
                    "args": {"command": "sleep 1"},
                },
                {
                    "type": "tool_execution_start",
                    "toolCallId": "r1",
                    "toolName": "read",
                    "args": {"path": "notes/a.txt"},
                },
                {
                    "type": "tool_execution_end",
                    "toolCallId": "r1",
                    "toolName": "read",
                    "isError": False,
                    "durationMs": 50,
                    "result": {"content": [{"type": "text", "text": "hola"}]},
                },
                {
                    "type": "tool_execution_start",
                    "toolCallId": "r2",
                    "toolName": "read",
                    "args": {"path": "../outside.txt"},
                },
                {
                    "type": "tool_execution_end",
                    "toolCallId": "r2",
                    "toolName": "read",
                    "isError": True,
                    "durationMs": None,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": "Scope bloqueado: hosts=dark.example",
                            }
                        ]
                    },
                },
            ]
            (campaign / "logs" / "pi-20260101-iter1.jsonl").write_text(
                "\n".join(json.dumps(event) for event in events) + "\n",
                encoding="utf-8",
            )
            raw = scan_raw(campaign)
            self.assertEqual(raw["tools"]["bash"]["starts"], 5)
            self.assertEqual(raw["tools"]["bash"]["blocked"], 1)
            self.assertEqual(raw["tools"]["bash"]["calls"], 4)
            self.assertEqual(raw["tools"]["bash"]["state_only"], 1)
            self.assertEqual(raw["tools"]["bash"]["errors"], 0)
            self.assertEqual(raw["tools"]["read"]["starts"], 2)
            self.assertEqual(raw["tools"]["read"]["blocked"], 1)
            self.assertEqual(raw["tools"]["read"]["calls"], 1)
            item = raw["per_iteration"][0]
            self.assertEqual(item["effective_action_calls"], 4)
            self.assertEqual(item["action_calls"], 4)
            self.assertEqual(item["state_only_calls"], 1)
            self.assertEqual(item["blocked_calls"], 2)
            self.assertEqual(item["calls"], 5)
            text, data = build_analysis(campaign)
            self.assertIn(
                "Llamadas bloqueadas por el guard (no ejecutadas): 2", text
            )
            self.assertIn(
                "Bash de estado exentas ejecutadas (no consumen cupo de acción): 1",
                text,
            )
            self.assertIn(
                "Llamadas de acción efectivas (bash/read ejecutadas, sin exentas de estado)",
                text,
            )
            self.assertIn("| bash | 4 |", text)
            self.assertIn("| read | 1 |", text)
            self.assertEqual(data["call_stats"]["max"], 4)


if __name__ == "__main__":
    unittest.main()
