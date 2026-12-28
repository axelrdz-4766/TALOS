#!/usr/bin/env python3
"""Tests for tools/argv-secret (argv credential sampling)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tools" / "argv-secret"


class ArgvSecretTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.proc = self.root / "proc"
        self.proc.mkdir()
        self._proc("123", ["clickhouse-client", "--user", "default", "--password", "N3v3rs33nD4T4"], 0)
        self._proc("456", ["bash", "-c", "echo hi"], 0)
        self._proc("789", ["python3", "app.py", "--token=abc123"], 1000)

    def _proc(self, pid: str, argv: list[str], uid: int) -> None:
        directory = self.proc / pid
        directory.mkdir()
        (directory / "cmdline").write_bytes(b"\0".join(item.encode() for item in argv) + b"\0")
        (directory / "status").write_text(
            f"Name:\t{argv[0][:15]}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nPPid:\t1\n",
            encoding="utf-8",
        )

    def run_tool(self, *args: str):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--proc-root", str(self.proc), *args],
            cwd=str(self.root),
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_detects_and_redacts_stdout_but_saves_raw_in_0600_file(self) -> None:
        out = self.root / "findings.txt"
        proc = self.run_tool("--out", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("pid=123", proc.stdout)
        self.assertIn("pid=789", proc.stdout)
        self.assertNotIn("pid=456", proc.stdout)
        self.assertNotIn("N3v3rs33nD4T4", proc.stdout)
        self.assertNotIn("abc123", proc.stdout)
        self.assertTrue(out.is_file())
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        raw = out.read_text(encoding="utf-8")
        self.assertIn("N3v3rs33nD4T4", raw)
        self.assertIn("--token=abc123", raw)

    def test_root_only_and_json_are_redacted(self) -> None:
        proc = self.run_tool("--root-only", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["pid"], "123")
        self.assertNotIn("N3v3rs33nD4T4", json.dumps(lines[0]))
        self.assertIn("--password", lines[0]["argv_redacted"])


if __name__ == "__main__":
    unittest.main()
