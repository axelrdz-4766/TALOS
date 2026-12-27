#!/usr/bin/env python3
"""Tests for the canonical aggression profile table and CLI."""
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
sys.path.insert(0, str(SCRIPTS))
from aggressive_profile import (  # noqa: E402
    ENV_BY_FIELD,
    LEGACY_ENV_KEYS,
    NEW_KNOB_ENV_KEYS,
    env_overrides,
    parse_level,
    resolve_level,
    resolve_profile,
)

SCRIPT = SCRIPTS / "aggressive_profile.py"

# Literal table typed independently from the plan (section 3).
EXPECTED = {
    "max_tool_calls": [8, 10, 12, 14, 16, 20, 24, 28, 32, 40],
    "tool_warn_at": [6, 8, 9, 11, 12, 15, 18, 22, 26, 32],
    "bash_timeout": [240, 220, 200, 190, 180, 180, 170, 150, 140, 120],
    "no_progress_warn": [6, 6, 5, 5, 4, 4, 3, 3, 3, 2],
    "no_progress_block": [12, 12, 10, 10, 8, 8, 7, 6, 6, 5],
    "family_fails": [7, 7, 6, 6, 5, 4, 4, 3, 3, 3],
    "family_fail_mode": ["legacy"] * 5 + ["strict"] * 5,
    "family_exhaust_action": ["block"] * 5 + ["pivot"] * 5,
    "noprog_exhaust_action": ["block"] * 7 + ["pivot"] * 3,
    "recon_auto_rps": [1.0, 1.0, 1.0, 1.0, 1.0, 2.0, 3.0, 5.0, 8.0, 10.0],
    "hypothesis_max_age": [0, 0, 0, 0, 0, 5, 4, 3, 2, 2],
    "llm_idle_timeout": [0, 0, 0, 0, 0, 300, 240, 240, 180, 150],
    "transient_retries": [0, 0, 0, 0, 0, 2, 2, 2, 2, 2],
    "pivot_max": [3] * 10,
}


class AggressiveProfileTests(unittest.TestCase):
    def test_all_levels_match_literal_table(self) -> None:
        for level in range(1, 11):
            profile = resolve_profile(level)
            self.assertEqual(profile.level, level)
            for field, values in EXPECTED.items():
                self.assertEqual(
                    getattr(profile, field), values[level - 1], f"{field} nivel {level}"
                )

    def test_level_five_omits_legacy_env_keys(self) -> None:
        overrides = env_overrides(resolve_profile(5))
        self.assertEqual(len(overrides), 8)
        self.assertEqual(set(overrides), set(NEW_KNOB_ENV_KEYS) | {"TALOS_AGGRESSIVE"})
        self.assertTrue(set(overrides).isdisjoint(LEGACY_ENV_KEYS))
        self.assertEqual(overrides["TALOS_FAMILY_FAIL_MODE"], "legacy")
        self.assertEqual(overrides["TALOS_AGGRESSIVE"], "5")
        self.assertNotIn("TALOS_MAX_TOOL_CALLS", overrides)

    def test_level_eight_overrides_match_profile(self) -> None:
        overrides = env_overrides(resolve_profile(8))
        self.assertEqual(len(overrides), 15)
        self.assertEqual(overrides["TALOS_MAX_TOOL_CALLS"], "28")
        self.assertEqual(overrides["TALOS_FAMILY_EXHAUST_ACTION"], "pivot")
        self.assertEqual(overrides["TALOS_NOPROG_EXHAUST_ACTION"], "pivot")
        self.assertEqual(overrides["TALOS_RECON_AUTO_RPS"], "5.0")
        self.assertEqual(overrides["TALOS_LLM_IDLE_TIMEOUT"], "240")
        self.assertEqual(len(ENV_BY_FIELD), 14)

    def test_parse_level_rejects_invalid_values(self) -> None:
        for raw in (0, 11, "5.5", "abc", True, 5.0, "0x5"):
            with self.assertRaises(ValueError, msg=repr(raw)):
                parse_level(raw)
        self.assertEqual(parse_level(None), 5)
        self.assertEqual(parse_level("  "), 5)
        self.assertEqual(parse_level("8"), 8)
        self.assertEqual(parse_level("+8"), 8)

    def test_resolve_level_precedence_and_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            (campaign / "logs").mkdir(parents=True)
            (campaign / "logs" / "aggressive.json").write_text(
                json.dumps({"level": 6, "source": "cli"}), encoding="utf-8"
            )
            self.assertEqual(resolve_level(campaign, 8, {"TALOS_AGGRESSIVE": "7"}), (8, "cli"))
            self.assertEqual(resolve_level(campaign, None, {"TALOS_AGGRESSIVE": "7"}), (7, "env"))
            self.assertEqual(resolve_level(campaign, None, {}), (6, "resume"))
            (campaign / "logs" / "aggressive.json").write_text("{corrupto", encoding="utf-8")
            self.assertEqual(resolve_level(campaign, None, {}), (5, "default"))
        self.assertEqual(resolve_level(None, None, {}), (5, "default"))
        with self.assertRaises(ValueError):
            resolve_level(None, None, {"TALOS_AGGRESSIVE": "99"})

    def test_cli_tsv_and_save(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            campaign.mkdir()
            env = {**os.environ}
            env.pop("TALOS_AGGRESSIVE", None)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "resolve",
                    "--campaign",
                    str(campaign),
                    "--cli-level",
                    "8",
                    "--save",
                    "--format",
                    "tsv",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = proc.stdout.strip().splitlines()
            self.assertEqual(len(lines), 15)
            parsed = dict(line.split("\t") for line in lines)
            self.assertEqual(parsed["TALOS_AGGRESSIVE"], "8")
            self.assertEqual(parsed["TALOS_MAX_TOOL_CALLS"], "28")
            saved = json.loads(
                (campaign / "logs" / "aggressive.json").read_text(encoding="utf-8")
            )
            self.assertEqual(saved["level"], 8)
            self.assertEqual(saved["source"], "cli")

    def test_cli_rejects_invalid_level(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            campaign.mkdir()
            env = {**os.environ}
            env.pop("TALOS_AGGRESSIVE", None)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "resolve",
                    "--campaign",
                    str(campaign),
                    "--cli-level",
                    "0",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("ERROR:", proc.stderr)

    def test_resolve_level_default_level_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            (campaign / "logs").mkdir(parents=True)
            self.assertEqual(
                resolve_level(campaign, None, {}, default_level=6),
                (6, "default"),
            )
            self.assertEqual(
                resolve_level(campaign, None, {"TALOS_AGGRESSIVE": "8"}, default_level=6),
                (8, "env"),
            )
            self.assertEqual(
                resolve_level(campaign, 3, {}, default_level=6),
                (3, "cli"),
            )
            (campaign / "logs" / "aggressive.json").write_text(
                json.dumps({"level": 7}), encoding="utf-8"
            )
            self.assertEqual(
                resolve_level(campaign, None, {}, default_level=6),
                (7, "resume"),
            )
        self.assertEqual(resolve_level(None, None, {}), (5, "default"))


if __name__ == "__main__":
    unittest.main()
