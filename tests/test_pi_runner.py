#!/usr/bin/env python3
"""Tests for pi_runner.py timeouts, event accounting and streaming."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RUNNER = REPO / "scripts" / "pi_runner.py"


class PiRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.prompt = self.root / "prompt.txt"
        self.prompt.write_text("hola", encoding="utf-8")
        self.script = self.root / "fake_pi.py"
        self.log = self.root / "log.txt"
        self.summary = self.root / "summary.json"
        self.raw = self.root / "raw.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_script(self, body: str) -> None:
        self.script.write_text(body, encoding="utf-8")

    def run_pi(self, *extra: str) -> tuple[dict, float, subprocess.CompletedProcess[str]]:
        command = [
            sys.executable,
            str(RUNNER),
            "--cwd",
            str(self.root),
            "--prompt-file",
            str(self.prompt),
            "--log-file",
            str(self.log),
            "--summary-file",
            str(self.summary),
            "--raw-file",
            str(self.raw),
            *extra,
            "--",
            sys.executable,
            str(self.script),
        ]
        started = time.monotonic()
        proc = subprocess.run(command, capture_output=True, text=True, timeout=45)
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(self.summary.read_text(encoding="utf-8")), elapsed, proc

    def test_usage_reasoning_and_total_tokens(self) -> None:
        self.write_script(
            "import json\n"
            "print(json.dumps({'type': 'message_end', 'message': {"
            "'role': 'assistant', 'content': [{'type': 'text', 'text': 'ok'}], "
            "'usage': {'input': 10, 'output': 50, 'cacheRead': 20, 'cacheWrite': 0, "
            "'reasoning': 30, 'cost': {'total': 0}}}}), flush=True)\n"
        )
        summary, _elapsed, _proc = self.run_pi("--timeout", "20")
        self.assertEqual(summary["output_tokens"], 50)
        self.assertEqual(summary["reasoning_tokens"], 30)
        self.assertEqual(summary["total_tokens"], 80)
        self.assertFalse(summary["stalled"])
        self.assertFalse(summary["timed_out"])
        self.assertEqual(summary["rc"], 0)
        self.assertIn("mono_seconds", summary)
        self.assertEqual(summary["final_text"], "ok")

    def test_wall_timeout_kills_sleeping_process(self) -> None:
        self.write_script("import time\ntime.sleep(30)\n")
        summary, elapsed, _proc = self.run_pi("--timeout", "2")
        self.assertLess(elapsed, 10)
        self.assertEqual(summary["rc"], 124)
        self.assertTrue(summary["timed_out"])
        self.assertFalse(summary["stalled"])
        self.assertGreaterEqual(summary["seconds"], 2)

    def test_waits_for_pipe_does_not_hang_on_background_child(self) -> None:
        self.write_script(
            "import subprocess, sys\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'])\n"
            "print('{\"type\":\"agent_settled\"}', flush=True)\n"
        )
        _summary, elapsed, _proc = self.run_pi("--timeout", "30")
        self.assertLess(elapsed, 12)

    def test_idle_timeout_cuts_stalled_model(self) -> None:
        self.write_script("import time\ntime.sleep(10)\n")
        summary, elapsed, _proc = self.run_pi("--idle-timeout", "2", "--timeout", "30")
        self.assertLess(elapsed, 10)
        self.assertEqual(summary["rc"], 124)
        self.assertTrue(summary["timed_out"])
        self.assertTrue(summary["stalled"])

    def test_idle_timeout_does_not_cut_while_tool_is_active(self) -> None:
        self.write_script(
            "import json, time\n"
            "print(json.dumps({'type': 'tool_execution_start', 'toolName': 'bash', 'args': {}}), flush=True)\n"
            "time.sleep(5)\n"
        )
        summary, elapsed, _proc = self.run_pi("--idle-timeout", "2", "--timeout", "30")
        self.assertGreaterEqual(elapsed, 4.5)
        self.assertEqual(summary["rc"], 0)
        self.assertFalse(summary["stalled"])
        self.assertFalse(summary["timed_out"])


if __name__ == "__main__":
    unittest.main()
