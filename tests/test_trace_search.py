#!/usr/bin/env python3
"""Tests for tools/trace-search over Pi JSONL fixtures."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "trace-search"


def write_events(path: Path, events: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n", encoding="utf-8")


class TraceSearchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        (self.campaign / "logs").mkdir(parents=True)
        write_events(
            self.campaign / "logs" / "pi-20260101-iter3.jsonl",
            [
                {
                    "type": "tool_execution_start",
                    "toolCallId": "c1",
                    "toolName": "bash",
                    "args": {"command": "nmap -sV 10.0.0.5 -oN logs/nmap.txt"},
                },
                {
                    "type": "tool_execution_end",
                    "toolCallId": "c1",
                    "toolName": "bash",
                    "isError": True,
                    "durationMs": 1250,
                    "result": {
                        "content": [
                            {"type": "text", "text": "connect to 10.0.0.5:22: Connection refused\nsee logs/nmap.txt"}
                        ]
                    },
                },
                {
                    "type": "message_end",
                    "message": {"role": "assistant", "stopReason": "error", "errorMessage": "HTTP 401 from provider"},
                },
            ],
        )
        write_events(
            self.campaign / "logs" / "pi-20260101-iter4.jsonl",
            [
                {
                    "type": "tool_execution_start",
                    "toolCallId": "c2",
                    "toolName": "read",
                    "args": {"path": "notes/datos.txt"},
                },
                {
                    "type": "tool_execution_end",
                    "toolCallId": "c2",
                    "toolName": "read",
                    "isError": False,
                    "result": {"content": [{"type": "text", "text": "todo correcto"}]},
                },
            ],
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_tool(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(TOOL), str(self.campaign), *args],
            capture_output=True, text=True, timeout=30,
        )

    def test_error_search_returns_iteration_command_and_artifact(self) -> None:
        proc = self.run_tool("connection refused")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("iter 3", proc.stdout)
        self.assertIn("tool bash", proc.stdout)
        self.assertIn("nmap -sV 10.0.0.5 -oN logs/nmap.txt", proc.stdout)
        self.assertIn("logs/nmap.txt", proc.stdout)
        self.assertIn("Connection refused", proc.stdout)
        self.assertIn("1.2s", proc.stdout)

    def test_filters_by_tool_and_iteration(self) -> None:
        proc = self.run_tool("todo", "--tool", "read", "--iter", "4")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("tool read", proc.stdout)
        self.assertIn("notes/datos.txt", proc.stdout)
        self.assertIn("iter 4", proc.stdout)
        proc = self.run_tool("connection refused", "--tool", "read")
        self.assertEqual(proc.returncode, 1)
        proc = self.run_tool("connection refused", "--iter", "4")
        self.assertEqual(proc.returncode, 1)

    def test_assistant_errors_are_searchable(self) -> None:
        proc = self.run_tool("HTTP 401")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("tool assistant", proc.stdout)
        self.assertIn("error yes", proc.stdout)

    def test_json_output(self) -> None:
        proc = self.run_tool("connection refused", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["iter"], 3)
        self.assertEqual(data[0]["tool"], "bash")
        self.assertIn("logs/nmap.txt", data[0]["artifacts"])
        fields = {m["field"] for m in data[0]["matches"]}
        self.assertIn("result", fields)

    def test_invalid_regex_and_no_logs(self) -> None:
        proc = self.run_tool("(")
        self.assertEqual(proc.returncode, 2)
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        proc = subprocess.run(
            [sys.executable, str(TOOL), str(empty), "x"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 1)


if __name__ == "__main__":
    unittest.main()
