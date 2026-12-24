#!/usr/bin/env python3
"""Tests for campaign-level token/USD budgets and the spend ledger."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from campaign_budget import (  # noqa: E402
    append_iteration,
    assess,
    read_spend,
    status,
    sync_raw_logs,
    write_budget,
)


def summary(tokens: int = 100, cost: float = 0.0) -> dict:
    return {
        "input_tokens": tokens,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "cost_usd": cost,
        "rc": 0,
        "timed_out": False,
        "tool_calls": 1,
        "seconds": 1.0,
    }


class CampaignBudgetTests(unittest.TestCase):
    def test_token_budget_warns_then_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            (campaign / "logs").mkdir(parents=True)
            write_budget(campaign, max_tokens=1000, max_usd=0, warn_pct=80)
            append_iteration(
                campaign,
                iteration=1,
                summary=summary(800),
                rejected=False,
                provider="test",
                model="model",
                raw_file="pi-1-iter1.jsonl",
            )
            data = status(campaign)
            self.assertEqual(data["assessment"]["verdict"], "WARN")
            self.assertEqual(data["totals"]["total_tokens"], 800)
            append_iteration(
                campaign,
                iteration=2,
                summary=summary(200),
                rejected=False,
                provider="test",
                model="model",
                raw_file="pi-1-iter2.jsonl",
            )
            data = status(campaign)
            self.assertEqual(data["assessment"]["verdict"], "BLOCK")
            self.assertEqual(data["totals"]["total_tokens"], 1000)

    def test_usd_budget_is_independent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            (campaign / "logs").mkdir(parents=True)
            write_budget(campaign, max_tokens=0, max_usd=1.0, warn_pct=80)
            append_iteration(
                campaign,
                iteration=1,
                summary=summary(tokens=10, cost=0.8),
                rejected=False,
                provider="test",
                model="model",
                raw_file="pi-1-iter1.jsonl",
            )
            self.assertEqual(status(campaign)["assessment"]["verdict"], "WARN")
            append_iteration(
                campaign,
                iteration=2,
                summary=summary(tokens=10, cost=0.2),
                rejected=False,
                provider="test",
                model="model",
                raw_file="pi-1-iter2.jsonl",
            )
            self.assertEqual(status(campaign)["assessment"]["verdict"], "BLOCK")

    def test_duplicate_raw_file_is_not_counted_twice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            (campaign / "logs").mkdir(parents=True)
            write_budget(campaign, max_tokens=100, max_usd=0, warn_pct=80)
            first = append_iteration(
                campaign,
                iteration=1,
                summary=summary(60),
                rejected=False,
                provider="test",
                model="model",
                raw_file="pi-1-iter1.jsonl",
            )
            second = append_iteration(
                campaign,
                iteration=1,
                summary=summary(60),
                rejected=False,
                provider="test",
                model="model",
                raw_file="pi-1-iter1.jsonl",
            )
            self.assertTrue(first)
            self.assertFalse(second)
            self.assertEqual(len(read_spend(campaign)), 1)

    def test_role_breakdown_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            (campaign / "logs").mkdir(parents=True)
            write_budget(campaign, max_tokens=1000, max_usd=0, warn_pct=80)
            append_iteration(
                campaign,
                iteration=1,
                summary=summary(tokens=30, cost=0.01),
                rejected=False,
                provider="plan",
                model="planner-model",
                raw_file="pi-plan-iter1.jsonl",
                role="planner",
            )
            append_iteration(
                campaign,
                iteration=1,
                summary=summary(tokens=100, cost=0.25),
                rejected=False,
                provider="work",
                model="worker-model",
                raw_file="pi-work-iter1.jsonl",
                role="worker",
            )
            data = status(campaign)
            self.assertEqual(data["totals"]["by_role"]["planner"]["attempts"], 1)
            self.assertEqual(data["totals"]["by_role"]["planner"]["total_tokens"], 30)
            self.assertAlmostEqual(data["totals"]["by_role"]["planner"]["cost_usd"], 0.01)
            self.assertEqual(data["totals"]["by_role"]["worker"]["total_tokens"], 100)
            self.assertEqual(data["totals"]["total_tokens"], 130)

    def test_sync_imports_raw_usage_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            logs = campaign / "logs"
            logs.mkdir(parents=True)
            raw = logs / "pi-20260101-000000-iter3.jsonl"
            raw.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "message_end",
                                "message": {
                                    "role": "assistant",
                                    "usage": {
                                        "input": 100,
                                        "output": 20,
                                        "cacheRead": 30,
                                        "cacheWrite": 0,
                                        "cost": {"total": 0.125},
                                    },
                                },
                            }
                        ),
                        json.dumps({"type": "message_end", "message": {"role": "assistant", "usage": {"input": 10, "output": 5}}}),
                        json.dumps({"type": "message_end", "message": {"role": "user", "usage": {"input": 999}}}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(sync_raw_logs(campaign), 1)
            self.assertEqual(sync_raw_logs(campaign), 0)
            entries = read_spend(campaign)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["iter"], 3)
            self.assertEqual(entries[0]["total_tokens"], 165)
            self.assertAlmostEqual(entries[0]["cost_usd"], 0.125)

    def test_warn_can_be_disabled(self) -> None:
        result = assess(
            {"total_tokens": 80, "cost_usd": 0.0},
            {"max_tokens": 100, "max_usd": 0, "warn_pct": 0},
        )
        self.assertEqual(result["verdict"], "OK")


if __name__ == "__main__":
    unittest.main()
