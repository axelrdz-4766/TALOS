#!/usr/bin/env python3
"""Tests for the user-space installer and the tools doctor (dry-run only)."""
from __future__ import annotations

import json
import os
import shutil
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
    "ad",
    "win",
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
        for key in ("core", "tools", "md4", "wrappers", "landlock_abi", "advisory"):
            self.assertIn(key, payload)
        for key in ("ghidra", "browser_pw", "katana", "httpx_pd"):
            self.assertIn(key, payload["tools"])
            self.assertIsInstance(payload["tools"][key]["available"], bool)
        self.assertEqual(before, after)
        self.assertIn("python3", payload["core"])
        self.assertIsInstance(payload["core"]["python3"]["min_ok"], bool)
        self.assertIsInstance(payload["advisory"], list)
        for key in (
            "ok",
            "active",
            "available_via_config",
            "method",
            "config",
            "config_exists",
            "export_command",
            "detail",
        ):
            self.assertIn(key, payload["md4"])
        self.assertTrue(
            payload["md4"]["config"].endswith("config/openssl-legacy.cnf")
        )
        self.assertTrue(payload["md4"]["config_exists"])
        self.assertIn("nxc", payload["wrappers"])
        self.assertIn("ldapdomaindump", payload["wrappers"])
        self.assertIn("starts", payload["wrappers"]["nxc"])

    def test_legacy_config_enables_md4_when_provider_exists(self) -> None:
        if not shutil.which("openssl"):
            self.skipTest("requiere el binario openssl")
        probe = subprocess.run(
            ["openssl", "list", "-providers", "-provider", "legacy"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if probe.returncode != 0 or "legacy" not in probe.stdout.lower():
            self.skipTest("el sistema no trae el proveedor legacy de OpenSSL")
        env = {
            **os.environ,
            "OPENSSL_CONF": str(REPO / "config" / "openssl-legacy.cnf"),
        }
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import hashlib; print(hashlib.new('md4', b'abc').hexdigest())",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(len(proc.stdout.strip()), 32)

    def test_ad_pack_dry_run_and_fallback_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            tools_home = root / "tools-no-exist"
            env = {**os.environ, "HOME": str(home)}
            proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL),
                    "--pack",
                    "ad",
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
            for version in ("1.9.0", "0.13.1", "0.10.0", "5.1.0"):
                self.assertIn(version, proc.stdout)
            self.assertNotIn("pipx install neo4j", proc.stdout.lower())
            self.assertFalse(tools_home.exists())
            self.assertFalse((home / ".local").exists())
            all_proc = subprocess.run(
                [
                    "bash",
                    str(INSTALL),
                    "--pack",
                    "all",
                    "--dry-run",
                    "--tools-home",
                    str(tools_home),
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(all_proc.returncode, 0, all_proc.stderr)
            self.assertNotIn("bloodhound==", all_proc.stdout)
            sys.path.insert(0, str(SCRIPTS))
            import tool_caps

            tools_home.mkdir(parents=True)
            fallback = tools_home / "bin" / "ad" / "secretsdump.py"
            fallback.parent.mkdir(parents=True)
            fallback.write_text("#!/bin/sh\n", encoding="utf-8")
            fallback.chmod(0o755)
            detected = tool_caps.detect_tools(
                environ={"HOME": str(home), "TALOS_TOOLS_HOME": str(tools_home)},
                which=lambda name: None,
            )
            entry = detected["impacket_secretsdump"]
            self.assertTrue(entry["available"])
            self.assertEqual(entry["path"], str(fallback))

    def test_win_pack_dry_run_lists_cli_stack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {**os.environ, "HOME": str(root / "home")}
            proc = subprocess.run(
                ["bash", str(INSTALL), "--pack", "win", "--dry-run"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("DRY-RUN", proc.stdout)
        for token in ("impacket==0.13.1", "bloodhound", "certipy", "netexec", "evil-winrm", "kerbrute"):
            self.assertIn(token, proc.stdout)


if __name__ == "__main__":
    unittest.main()
