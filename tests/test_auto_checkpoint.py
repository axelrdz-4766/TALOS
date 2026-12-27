#!/usr/bin/env python3
"""Tests for the deterministic auto-checkpoint of incomplete iterations."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from auto_checkpoint import (  # noqa: E402
    build_checkpoint,
    collect_tool_activity,
    maybe_write,
)
from campaign_lib import (  # noqa: E402
    FACT_COLUMNS,
    INTENT_COLUMNS,
    clean_untrusted_inline,
    render_table,
)

SCRIPT = SCRIPTS / "auto_checkpoint.py"


def _write_tables(campaign: Path, tags: list[str], intent_state: str) -> None:
    facts = [
        [
            f"F-{index:03d}",
            tag,
            f"hecho {index}",
            "cmd",
            "notes/x.txt",
            "2026-01-01",
            "—",
        ]
        for index, tag in enumerate(tags, 1)
    ]
    intents = [
        [
            "I-001",
            intent_state,
            "F-001",
            "probar algo",
            "curl http://127.1/",
            "efecto esperado",
            "no",
            "alineado",
            "2026-01-01",
            "familia",
        ]
    ]
    (campaign / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(FACT_COLUMNS, facts) + "\n", encoding="utf-8"
    )
    (campaign / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, intents) + "\n", encoding="utf-8"
    )


class AutoCheckpointTests(unittest.TestCase):
    def test_clean_untrusted_inline(self) -> None:
        cleaned = clean_untrusted_inline(
            "a\u200b\nb TALOS_UNTRUSTED_DATA ``` [TALOS POLICY] x", 200
        )
        self.assertNotIn("\u200b", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("```", cleaned)
        self.assertNotIn("TALOS_UNTRUSTED_DATA", cleaned)
        self.assertIn("a", cleaned)
        self.assertIn("b", cleaned)
        self.assertLessEqual(len(clean_untrusted_inline("x" * 500, 120)), 120)

    def test_collect_tool_activity_skips_guard_blocks(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        raw = Path(holder.name) / "pi.jsonl"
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
                "result": {"content": [{"type": "text", "text": "salida uno"}]},
            },
            {
                "type": "tool_execution_start",
                "toolCallId": "c2",
                "toolName": "bash",
                "args": {"command": "echo bloqueado"},
            },
            {
                "type": "tool_execution_end",
                "toolCallId": "c2",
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
                "toolCallId": "c3",
                "toolName": "bash",
                "args": {"command": "echo largo"},
            },
            {
                "type": "tool_execution_end",
                "toolCallId": "c3",
                "toolName": "bash",
                "isError": False,
                "result": {"content": [{"type": "text", "text": "y" * 500}]},
            },
            {
                "type": "tool_execution_start",
                "toolCallId": "c4",
                "toolName": "bash",
                "args": {"command": "echo cuatro"},
            },
            {
                "type": "tool_execution_end",
                "toolCallId": "c4",
                "toolName": "bash",
                "isError": False,
                "result": {"content": [{"type": "text", "text": "salida cuatro"}]},
            },
        ]
        raw.write_text(
            "\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8"
        )
        activity = collect_tool_activity(raw)
        self.assertEqual(activity["tool_starts"], 4)
        self.assertEqual(activity["bash_executed"], 3)
        self.assertEqual(
            [call["cmd"] for call in activity["last_calls"]],
            ["echo uno", "echo largo", "echo cuatro"],
        )
        for call in activity["last_calls"]:
            self.assertTrue(call["ok"])
            self.assertLessEqual(len(call["out"]), 125)
        self.assertNotIn("echo bloqueado", [c["cmd"] for c in activity["last_calls"]])

    def test_collect_tool_activity_missing_raw_and_missing_end(self) -> None:
        self.assertEqual(
            collect_tool_activity(None),
            {"tool_starts": 0, "bash_executed": 0, "last_calls": []},
        )
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        raw = Path(holder.name) / "pi.jsonl"
        raw.write_text(
            json.dumps(
                {
                    "type": "tool_execution_start",
                    "toolCallId": "c1",
                    "toolName": "bash",
                    "args": {"command": "sleep 5"},
                }
            )
            + "\n{corrupt line\n",
            encoding="utf-8",
        )
        activity = collect_tool_activity(raw)
        self.assertEqual(activity["bash_executed"], 1)
        self.assertEqual(activity["last_calls"][0]["ok"], None)

    def test_maybe_write_and_clear_cycle(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        campaign = Path(holder.name) / "box"
        campaign.mkdir()
        (campaign / "notes").mkdir()
        (campaign / "notes" / "a.txt").write_text("hola\n", encoding="utf-8")
        _write_tables(campaign, ["VERIFIED", "VERIFIED"], "OPEN")
        action = maybe_write(
            campaign,
            1,
            "TIMEOUT",
            {"rc": 124, "timed_out": True},
            None,
            None,
            2,
        )
        self.assertEqual(action, "written")
        path = campaign / "logs" / "AUTO_CHECKPOINT.json"
        self.assertTrue(path.exists())
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["kind"], "incomplete_checkpoint")
        self.assertEqual(data["schema"], 1)
        self.assertEqual(data["iteration"], 1)
        self.assertEqual(data["reason"], "TIMEOUT")
        self.assertIn("NO prueba exito ni flags", data["provenance"])
        self.assertEqual(data["summary"]["rc"], 124)
        touched = {item["path"] for item in data["files_touched"]}
        self.assertIn("notes/a.txt", touched)
        jsonl = campaign / "logs" / "auto-checkpoint.jsonl"
        self.assertEqual(len(jsonl.read_text(encoding="utf-8").splitlines()), 1)

        _write_tables(campaign, ["VERIFIED", "VERIFIED"], "DONE")
        action = maybe_write(campaign, 2, "TIMEOUT", {}, None, None, 2)
        self.assertEqual(action, "cleared")
        self.assertFalse(path.exists())
        self.assertEqual(len(jsonl.read_text(encoding="utf-8").splitlines()), 1)

        _write_tables(campaign, ["VERIFIED"] * 4, "OPEN")
        action = maybe_write(campaign, 3, "", {}, None, None, 2)
        self.assertEqual(action, "cleared")
        self.assertFalse(path.exists())

    def test_build_checkpoint_summary_selection(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        campaign = Path(holder.name) / "box"
        campaign.mkdir()
        data = build_checkpoint(
            campaign,
            7,
            "MODEL_STALL",
            {"rc": 1, "stalled": True, "extra": "ignored"},
            None,
            None,
        )
        self.assertEqual(data["summary"], {"rc": 1, "stalled": True})
        self.assertEqual(data["iteration"], 7)
        self.assertEqual(data["last_calls"], [])
        self.assertEqual(data["files_touched"], [])

    def test_cli_count_verified_and_maybe(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        campaign = Path(holder.name) / "box"
        campaign.mkdir()
        _write_tables(campaign, ["VERIFIED", "VERIFIED", "INFO"], "OPEN")
        counted = subprocess.run(
            [sys.executable, str(SCRIPT), "count-verified", str(campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(counted.returncode, 0, counted.stderr)
        self.assertEqual(counted.stdout.strip(), "2")
        summary_file = Path(holder.name) / "summary.json"
        summary_file.write_text(
            json.dumps({"rc": 0, "tool_calls": 2}), encoding="utf-8"
        )
        ran = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "maybe",
                "--campaign",
                str(campaign),
                "--iteration",
                "4",
                "--reason",
                "",
                "--summary-file",
                str(summary_file),
                "--verified-before",
                "2",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(ran.returncode, 0, ran.stderr)
        self.assertEqual(ran.stdout.strip(), "written")
        self.assertIn(
            '"kind": "incomplete_checkpoint"',
            (campaign / "logs" / "AUTO_CHECKPOINT.json").read_text(encoding="utf-8"),
        )


if __name__ == "__main__":
    unittest.main()
