#!/usr/bin/env python3
"""Tests for the seeded opt-in model alloy."""
from __future__ import annotations

import ast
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

from model_alloy import chain_for_iteration, parse_alloy  # noqa: E402

SCRIPT = SCRIPTS / "model_alloy.py"


class ModelAlloyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        (self.campaign / "logs").mkdir(parents=True)

    def test_parse_alloy_shapes_and_weights(self) -> None:
        parsed = parse_alloy("p1:model-a=0.7, p2:family/m:tag=0.3", "defp")
        self.assertEqual(
            parsed,
            [
                ("p1", "model-a", 0.7),
                ("p2", "family/m:tag", 0.3),
            ],
        )
        self.assertEqual(
            parse_alloy("p3/model-c", "defp"), [("p3", "model-c", 1.0)]
        )
        self.assertEqual(
            parse_alloy("p1:model-a=1, p1:model-a=2", "defp"),
            [("p1", "model-a", 3.0)],
        )
        self.assertEqual(parse_alloy("", "defp"), [])
        for raw in (
            "p1:m=0",
            "p1:m=-1",
            "p1:m=nan",
            "p1:m=inf",
            "p1:m=-inf",
            "p1:m=abc",
            ":m=1",
            "p1:=1",
            "p1:m=1,p2:m2=abc",
        ):
            with self.assertRaises(ValueError, msg=raw):
                parse_alloy(raw, "defp")

    def test_chain_for_iteration_order_persistence_and_determinism(self) -> None:
        raw = "p1:m1=1, p2:m2=1"
        base = [("p1", "m1"), ("p2", "m2"), ("p3", "m3")]
        first = chain_for_iteration(
            self.campaign, 1, raw, base, "defp", seed="s1"
        )
        self.assertIn(first[0], {("p1", "m1"), ("p2", "m2")})
        self.assertEqual(set(first), set(base))
        self.assertEqual(len(first), 3)
        self.assertEqual([pair for pair in first[1:]], [
            pair for pair in base if pair != first[0]
        ])
        state = json.loads(
            (self.campaign / "logs" / "model-alloy.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(state["seed"], "s1")
        self.assertEqual(state["choices"]["1"], list(first[0]))
        again = chain_for_iteration(
            self.campaign, 1, raw, base, "defp", seed="OTRA"
        )
        self.assertEqual(first, again)
        state2 = json.loads(
            (self.campaign / "logs" / "model-alloy.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(state2["seed"], "s1")

        second_campaign = self.root / "box2"
        (second_campaign / "logs").mkdir(parents=True)
        iter2_a = chain_for_iteration(
            self.campaign, 2, raw, base, "defp", seed="s1"
        )
        iter2_b = chain_for_iteration(
            second_campaign, 2, raw, base, "defp", seed="s1"
        )
        self.assertEqual(iter2_a, iter2_b)

        # Cross-process reproducibility of the seeded random sequence.
        child_campaign = self.root / "child"
        (child_campaign / "logs").mkdir(parents=True)
        code = (
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "from pathlib import Path; from model_alloy import chain_for_iteration;"
            "print(repr(chain_for_iteration(Path(sys.argv[2]), 1, "
            "'p1:m1=1, p2:m2=1', [('p1','m1'),('p2','m2'),('p3','m3')], "
            "'defp', seed='s1')))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code, str(SCRIPTS), str(child_campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cross = ast.literal_eval(proc.stdout.strip())
        self.assertEqual(cross, first)

    def test_weighted_choice_bias(self) -> None:
        raw = "p1:m1=1000000, p2:m2=0.0001"
        base = [("p1", "m1"), ("p2", "m2")]
        first_count = 0
        for iteration in range(1, 201):
            chosen = chain_for_iteration(
                self.campaign, iteration, raw, base, "defp", seed="w-test"
            )
            if chosen[0] == ("p1", "m1"):
                first_count += 1
        self.assertGreater(first_count / 200, 0.95)

    def test_cli_chain_and_invalid_exit(self) -> None:
        env = {
            **os.environ,
            "TALOS_LLM_CHAIN": "p1:m1,p2:m2",
            "TALOS_MODEL_ALLOY": "",
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "chain",
                "--campaign",
                str(self.campaign),
                "--iteration",
                "1",
                "--default-provider",
                "p1",
                "--default-model",
                "m1",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "p1\tm1\np2\tm2\n")
        self.assertFalse((self.campaign / "logs" / "model-alloy.json").exists())
        bad_env = {**env, "TALOS_MODEL_ALLOY": "p1:m1=0"}
        bad = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "chain",
                "--campaign",
                str(self.campaign),
                "--iteration",
                "1",
                "--default-provider",
                "p1",
                "--default-model",
                "m1",
            ],
            capture_output=True,
            text=True,
            env=bad_env,
            timeout=30,
        )
        self.assertEqual(bad.returncode, 2)
        self.assertIn("ERROR model_alloy:", bad.stderr)
        self.assertNotIn("Traceback", bad.stderr)


if __name__ == "__main__":
    unittest.main()
