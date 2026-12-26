#!/usr/bin/env python3
"""Tests that docs and the env example stay synchronized with the code."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from aggressive_profile import (  # noqa: E402
    NEW_KNOB_ENV_KEYS,
    env_overrides,
    resolve_profile,
)

EXAMPLE = REPO / "config" / "harness.env.example"
README = REPO / "README.md"
RUN = SCRIPTS / "run.sh"
TALOS = SCRIPTS / "talos"
SCHEMA = REPO / "docs" / "schema.md"

EXPECTED_DEFAULTS = {
    "TALOS_AGGRESSIVE": "5",
    "TALOS_FAMILY_FAIL_MODE": "legacy",
    "TALOS_FAMILY_EXHAUST_ACTION": "block",
    "TALOS_NOPROG_EXHAUST_ACTION": "block",
    "TALOS_HYPOTHESIS_MAX_AGE": "0",
    "TALOS_LLM_IDLE_TIMEOUT": "0",
    "TALOS_TRANSIENT_RETRIES": "0",
    "TALOS_PIVOT_MAX": "3",
    "TALOS_PROFILE": "standard",
}


def parse_example() -> dict[str, list[str]]:
    pairs: dict[str, list[str]] = {}
    for line in EXAMPLE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        pairs.setdefault(key, []).append(value.strip())
    return pairs


def usage_block(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    start = text.index("usage() {")
    end = text.index("\nEOF\n}", start)
    return text[start:end]


class EnvDocsTests(unittest.TestCase):
    def test_example_defaults(self) -> None:
        pairs = parse_example()
        for key, expected in EXPECTED_DEFAULTS.items():
            self.assertIn(key, pairs)
            self.assertEqual(pairs[key], [expected], key)
        self.assertEqual(len(pairs["TALOS_AGGRESSIVE"]), 1)

    def test_example_consistent_with_profile_level5(self) -> None:
        pairs = parse_example()
        profile = resolve_profile(5)
        overrides = env_overrides(profile)
        for key in NEW_KNOB_ENV_KEYS:
            self.assertIn(key, pairs)
            self.assertEqual(pairs[key][-1], overrides[key], key)
        self.assertEqual(pairs["TALOS_AGGRESSIVE"][0], str(profile.level))
        self.assertEqual(pairs["TALOS_PROFILE"][0], "standard")

    def test_readme_flags_and_help_consistency(self) -> None:
        readme = README.read_text(encoding="utf-8")
        self.assertIn("--aggressive", readme)
        self.assertIn("--v1", readme)
        for path in (RUN, TALOS):
            block = usage_block(path)
            self.assertIn("--aggressive", block, path.name)
            self.assertIn("--v1", block, path.name)
            self.assertNotIn("--agresive", block, path.name)
            self.assertNotIn("--aggresive", block, path.name)

    def test_schema_note_present_without_schema_bump(self) -> None:
        text = SCHEMA.read_text(encoding="utf-8")
        self.assertIn("Notas de escritura y cierre del harness", text)
        self.assertIn("metrics_close.py", text)
        self.assertIn("campaign_batch.py", text)

    def test_no_provider_or_model_variant_names_in_tracked_files(self) -> None:
        proc = subprocess.run(
            ["git", "-C", str(REPO), "ls-files"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        forbidden = ("ven" + "ice", "un" + "restricted", "un" + "censored")
        findings: list[str] = []
        for rel in proc.stdout.splitlines():
            path = REPO / rel
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
            for token in forbidden:
                if token in text:
                    findings.append(f"{rel}: contiene un término reservado")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
