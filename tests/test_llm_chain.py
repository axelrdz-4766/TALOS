#!/usr/bin/env python3
"""Tests for the ordered provider/model chain parser."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from llm_chain import build_chain, parse_entries  # noqa: E402

SCRIPT = REPO / "scripts" / "llm_chain.py"


class LLMChainTests(unittest.TestCase):
    def test_default_chain_is_primary_only(self) -> None:
        with patch.dict(os.environ, {"TALOS_LLM_CHAIN": "", "PI_FALLBACKS": ""}, clear=False):
            self.assertEqual(build_chain("customprov", "model"), [("customprov", "model")])

    def test_full_chain_preserves_order_and_deduplicates(self) -> None:
        raw = "customprov:model-a, fake:model-b, customprov:model-a, other/model-c"
        with patch.dict(os.environ, {"TALOS_LLM_CHAIN": raw, "PI_FALLBACKS": ""}, clear=False):
            self.assertEqual(
                build_chain("primary", "default"),
                [("customprov", "model-a"), ("fake", "model-b"), ("other", "model-c")],
            )

    def test_pi_fallbacks_are_appended_to_primary(self) -> None:
        with patch.dict(
            os.environ, {"TALOS_LLM_CHAIN": "", "PI_FALLBACKS": "fake:model-b, other:model-c"}, clear=False
        ):
            self.assertEqual(
                build_chain("customprov", "model-a"),
                [("customprov", "model-a"), ("fake", "model-b"), ("other", "model-c")],
            )

    def test_bare_model_inherits_default_provider_and_colons_survive(self) -> None:
        self.assertEqual(
            parse_entries("model-a, provider:family/model:tag", "default"),
            [("default", "model-a"), ("provider", "family/model:tag")],
        )

    def test_invalid_entries_fall_back_to_primary(self) -> None:
        with patch.dict(os.environ, {"TALOS_LLM_CHAIN": " : ,", "PI_FALLBACKS": ""}, clear=False):
            self.assertEqual(build_chain("customprov", "model"), [("customprov", "model")])

    def test_cli_lines_and_json(self) -> None:
        env = {**os.environ, "TALOS_LLM_CHAIN": "p1:m1, p2:m2", "PI_FALLBACKS": ""}
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--default-provider", "d", "--default-model", "m"],
            capture_output=True, text=True, env=env, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), ["p1\tm1", "p2\tm2"])
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--format", "json"],
            capture_output=True, text=True, env=env, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            json.loads(proc.stdout),
            [{"provider": "p1", "model": "m1"}, {"provider": "p2", "model": "m2"}],
        )


if __name__ == "__main__":
    unittest.main()
