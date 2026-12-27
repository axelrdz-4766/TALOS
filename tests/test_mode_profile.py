#!/usr/bin/env python3
"""Tests for the standard/ctf mode profile and related CLI docs."""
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

import aggressive_profile  # noqa: E402
from mode_profile import (  # noqa: E402
    build_prompt_banner,
    default_aggressive_level,
    overrides_for_mode,
    resolve_mode,
    save_mode,
)

MODE_SCRIPT = SCRIPTS / "mode_profile.py"


class ModeProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        (self.campaign / "logs").mkdir(parents=True)

    def test_resolve_mode_precedence_and_corrupt_resume(self) -> None:
        marker = self.campaign / "logs" / "mode-profile.json"
        marker.write_text(json.dumps({"mode": "ctf"}), encoding="utf-8")
        self.assertEqual(
            resolve_mode("ctf", {"TALOS_MODE": "standard"}, self.campaign),
            ("ctf", "cli"),
        )
        self.assertEqual(
            resolve_mode(None, {"TALOS_MODE": "standard"}, self.campaign),
            ("standard", "env"),
        )
        self.assertEqual(
            resolve_mode(None, {}, self.campaign), ("ctf", "resume")
        )
        self.assertEqual(resolve_mode(None, {}, None), ("standard", "default"))
        marker.write_text("{corrupto", encoding="utf-8")
        self.assertEqual(
            resolve_mode(None, {}, self.campaign), ("standard", "default")
        )
        marker.write_text(json.dumps({"mode": "hack"}), encoding="utf-8")
        self.assertEqual(
            resolve_mode(None, {}, self.campaign), ("standard", "default")
        )
        with self.assertRaises(ValueError):
            resolve_mode("hack", {}, self.campaign)

    def test_overrides_default_aggressive_save_and_banner(self) -> None:
        self.assertEqual(overrides_for_mode("standard"), {})
        self.assertEqual(
            overrides_for_mode("ctf"),
            {"TALOS_PROOF_GATE": "enforce", "TALOS_ROOT_SVC_GATE": "warn"},
        )
        self.assertEqual(default_aggressive_level("ctf"), 6)
        self.assertEqual(default_aggressive_level("standard"), 5)
        with self.assertRaises(ValueError):
            overrides_for_mode("x")
        with self.assertRaises(ValueError):
            default_aggressive_level("x")
        save_mode(self.campaign, "ctf", "cli")
        saved = json.loads(
            (self.campaign / "logs" / "mode-profile.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(saved["mode"], "ctf")
        self.assertEqual(saved["source"], "cli")
        self.assertIn("updated", saved)
        self.assertEqual(build_prompt_banner("standard", REPO), "")
        banner = build_prompt_banner("ctf", REPO)
        self.assertTrue(banner.startswith("# MODO CTF ACTIVO"))
        self.assertTrue(banner.endswith("---\n\n"))
        self.assertEqual(build_prompt_banner("ctf", self.root), "")

    def test_cli_formats_and_errors(self) -> None:
        env = {**os.environ, "TALOS_MODE": "standard"}
        base = [sys.executable, str(MODE_SCRIPT)]
        proc = subprocess.run(
            base + ["resolve", "--campaign", str(self.campaign), "--cli-mode", "ctf", "--format", "tsv"],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "ctf\tcli\n")
        proc_json = subprocess.run(
            base + ["resolve", "--campaign", str(self.campaign), "--format", "json"],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(json.loads(proc_json.stdout), {"mode": "standard", "source": "env"})
        overrides = subprocess.run(
            base + ["overrides", "--mode", "ctf", "--format", "tsv"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            overrides.stdout,
            "TALOS_PROOF_GATE\tenforce\nTALOS_ROOT_SVC_GATE\twarn\n",
        )
        empty = subprocess.run(
            base + ["overrides", "--mode", "standard", "--format", "tsv"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(empty.stdout, "")
        default_agg = subprocess.run(
            base + ["default-aggressive", "--mode", "ctf"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(default_agg.stdout, "6\n")
        bad = subprocess.run(
            base + ["default-aggressive", "--mode", "hack"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(bad.returncode, 2)
        self.assertIn("ERROR:", bad.stderr)
        banner = subprocess.run(
            base + ["banner", "--mode", "ctf"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertIn("MODO CTF ACTIVO", banner.stdout)

    def test_aggressive_profile_default_level_knob(self) -> None:
        self.assertEqual(
            aggressive_profile.resolve_level(None, None, {}, default_level=6),
            (6, "default"),
        )
        self.assertEqual(
            aggressive_profile.resolve_level(None, None, {}),
            (5, "default"),
        )
        self.assertEqual(
            aggressive_profile.resolve_level(
                None, None, {"TALOS_AGGRESSIVE": "8"}, default_level=6
            ),
            (8, "env"),
        )
        self.assertEqual(
            aggressive_profile.resolve_level(None, 3, {}, default_level=6),
            (3, "cli"),
        )
        (self.campaign / "logs" / "aggressive.json").write_text(
            json.dumps({"level": 7}), encoding="utf-8"
        )
        self.assertEqual(
            aggressive_profile.resolve_level(
                self.campaign, None, {}, default_level=6
            ),
            (7, "resume"),
        )
        env = {**os.environ}
        env.pop("TALOS_AGGRESSIVE", None)
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "aggressive_profile.py"),
                "resolve",
                "--campaign",
                str(self.campaign),
                "--default-level",
                "6",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        # aggressive.json (level 7) wins over default if present; remove it.
        (self.campaign / "logs" / "aggressive.json").unlink()
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "aggressive_profile.py"),
                "resolve",
                "--campaign",
                str(self.campaign),
                "--default-level",
                "6",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["level"], 6)
        self.assertEqual(data["source"], "default")
        self.assertEqual(data["env"]["TALOS_MAX_TOOL_CALLS"], "20")
        self.assertEqual(data["env"]["TALOS_FAMILY_FAIL_MODE"], "strict")

    def test_help_and_env_example_and_mode_ctf_size(self) -> None:
        run_help = subprocess.run(
            ["bash", str(SCRIPTS / "run.sh"), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(run_help.returncode, 0, run_help.stderr)
        for token in (
            "--mode ctf",
            "mediums",
            "TALOS_MODE",
            "TALOS_PROOF_GATE=enforce",
            "--mode standard",
            "talos --ip <IP> --name <slug> --YOLO --mode ctf",
        ):
            self.assertIn(token, run_help.stdout)
        talos_help = subprocess.run(
            ["bash", str(SCRIPTS / "talos"), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(talos_help.returncode, 0, talos_help.stderr)
        for token in ("--mode", "ctf", "mediums", "--mode ctf"):
            self.assertIn(token, talos_help.stdout)
        example = (REPO / "config" / "harness.env.example").read_text(encoding="utf-8")
        self.assertIn("# TALOS_MODE=standard", example)
        mode_text = (REPO / "framework" / "MODE_CTF.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(mode_text.splitlines()), 12)
        self.assertLessEqual(len(mode_text), 1100)


if __name__ == "__main__":
    unittest.main()
