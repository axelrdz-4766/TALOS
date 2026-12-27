#!/usr/bin/env python3
"""Tests for the user-space installer and the tools doctor (dry-run only)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
INSTALL = SCRIPTS / "install-tools.sh"
DOCTOR = SCRIPTS / "tools_doctor.py"

PACKS = [
    "core",
    "re",
    "browser",
    "jwt",
    "web",
    "pwn",
    "crypto",
    "nth",
    "arjun",
    "all",
]


class ToolsInstallTests(unittest.TestCase):
    def test_help_exits_zero_and_mentions_packs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "HOME": str(Path(tmp) / "home")}
            proc = subprocess.run(
                ["bash", str(INSTALL), "--help"],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for token in ("re", "browser", "jwt", "web", "--dry-run"):
            self.assertIn(token, proc.stdout)

    def test_dry_run_all_packs_write_nothing(self) -> None:
        for pack in PACKS:
            with self.subTest(pack=pack), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                tools_home = root / "tools-home-no-exist"
                env = {**os.environ, "HOME": str(home)}
                proc = subprocess.run(
                    [
                        "bash",
                        str(INSTALL),
                        "--pack",
                        pack,
                        "--dry-run",
                        "--tools-home",
                        str(tools_home),
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=60,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("DRY-RUN", proc.stdout)
                self.assertFalse(tools_home.exists())
                self.assertFalse((home / ".local" / "bin").exists())
                if not home.exists():
                    self.assertEqual(list(root.iterdir()), [])

    def test_unknown_pack_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "HOME": str(Path(tmp) / "home")}
            proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL),
                    "--pack",
                    "no-existe",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
        self.assertEqual(proc.returncode, 2)

    def test_doctor_json_structure_without_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            env = {
                **os.environ,
                "HOME": str(home),
                "TALOS_TOOLS_HOME": str(home / ".local" / "share" / "talos"),
            }
            before = sorted(item.name for item in root.iterdir())
            proc = subprocess.run(
                [sys.executable, str(DOCTOR), "--json"],
                cwd=root,
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            after = sorted(item.name for item in root.iterdir())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        for key in ("core", "tools", "landlock_abi", "advisory"):
            self.assertIn(key, payload)
        for key in ("ghidra", "browser_pw", "katana", "httpx_pd"):
            self.assertIn(key, payload["tools"])
            self.assertIsInstance(payload["tools"][key]["available"], bool)
        self.assertEqual(before, after)
        self.assertIn("python3", payload["core"])
        self.assertIsInstance(payload["core"]["python3"]["min_ok"], bool)
        self.assertIsInstance(payload["advisory"], list)


if __name__ == "__main__":
    unittest.main()
