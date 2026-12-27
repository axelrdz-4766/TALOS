#!/usr/bin/env python3
"""Tests for optional tool detection and its cache."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from tool_caps import (  # noqa: E402
    TOOL_CATALOG,
    capabilities_summary,
    detect_tools,
    get_caps,
)

SCRIPT = SCRIPTS / "tool_caps.py"


class ToolCapsTests(unittest.TestCase):
    def test_detect_tools_with_injected_which(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        home = Path(holder.name)
        env = {
            "HOME": str(home),
            "TALOS_TOOLS_HOME": str(home / ".local" / "share" / "talos"),
        }
        which = lambda name: f"/fake/bin/{name}" if name in {"katana", "luac"} else None
        caps = detect_tools(env, which)
        self.assertEqual(set(caps), set(TOOL_CATALOG))
        self.assertTrue(caps["katana"]["available"])
        self.assertEqual(caps["katana"]["command"], ["/fake/bin/katana"])
        self.assertTrue(caps["luac"]["available"])
        self.assertEqual(caps["luac"]["command"], ["/fake/bin/luac"])
        for key in ("arjun", "ghidra", "browser_pw"):
            self.assertFalse(caps[key]["available"], key)
        present, missing = capabilities_summary(caps)
        joined_present = "\n".join(present)
        self.assertIn("katana", joined_present)
        self.assertIn("luac", joined_present)
        self.assertNotIn("arjun", joined_present)
        self.assertNotIn("ghidra", joined_present)
        self.assertIn("arjun", missing)
        self.assertIn("ghidra", missing)
        self.assertNotIn("luac", missing)
        self.assertNotIn("katana", missing)

    def test_path_detection_without_executing(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        home = Path(holder.name)
        tools_home = home / ".local" / "share" / "talos"
        venv = tools_home / "venvs" / "browser"
        python_path = venv / "bin" / "python"
        python_path.parent.mkdir(parents=True)
        python_path.write_text("#!/bin/sh\n", encoding="utf-8")
        python_path.chmod(0o755)
        (venv / "lib" / "python3.11" / "site-packages" / "playwright").mkdir(
            parents=True
        )
        analyze = home / ".local" / "opt" / "ghidra_12" / "support" / "analyzeHeadless"
        analyze.parent.mkdir(parents=True)
        analyze.write_text("#!/bin/sh\n", encoding="utf-8")
        analyze.chmod(0o755)
        env = {"HOME": str(home), "TALOS_TOOLS_HOME": str(tools_home)}
        caps = detect_tools(env, lambda name: None)
        self.assertTrue(caps["browser_pw"]["available"])
        self.assertEqual(caps["browser_pw"]["command"], [str(python_path)])
        self.assertTrue(caps["ghidra"]["available"])
        self.assertEqual(caps["ghidra"]["command"], [str(analyze)])

    def test_get_caps_cache_avoids_which(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        home = Path(holder.name)
        campaign = home / "box"
        (campaign / "logs").mkdir(parents=True)
        calls: list[str] = []

        def which(name: str) -> str | None:
            calls.append(name)
            return f"/fake/bin/{name}" if name == "katana" else None

        with mock.patch.dict(
            os.environ,
            {
                "HOME": str(home),
                "TALOS_TOOLS_HOME": str(home / ".local" / "share" / "talos"),
            },
        ):
            first = get_caps(campaign, refresh=True, which=which)
            self.assertTrue((campaign / "logs" / "tool-caps.json").is_file())
            self.assertIn("katana", calls)
            calls.clear()

            def boom(name: str) -> str | None:
                raise AssertionError(f"which no debía llamarse para {name}")

            second = get_caps(campaign, refresh=False, which=boom)
            self.assertEqual(first, second)
            self.assertEqual(calls, [])

    def test_cli_list_json(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        home = Path(holder.name)
        campaign = home / "box"
        (campaign / "logs").mkdir(parents=True)
        env = {
            **os.environ,
            "HOME": str(home),
            "TALOS_TOOLS_HOME": str(home / ".local" / "share" / "talos"),
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "list",
                "--campaign",
                str(campaign),
                "--refresh",
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIn("ghidra", payload)
        self.assertIn("katana", payload)
        self.assertIn("browser_pw", payload)


if __name__ == "__main__":
    unittest.main()
