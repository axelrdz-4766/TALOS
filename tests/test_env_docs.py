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
EXPECTED_NEW_KNOBS = {
    "TALOS_FS_POLICY": "enforce",
    "TALOS_DLP_GUARD": "enforce",
    "TALOS_LANDLOCK": "off",
    "TALOS_DIGEST_MAX_CHARS": "24000",
    "TALOS_CRED_MIN_INTERVAL": "5",
    "TALOS_CRED_FAIL_PAUSE": "3",
    "TALOS_CRED_PAUSE_S": "300",
    "TALOS_PROOF_RETEST": "0",
    "TALOS_TARGET_HEALTH": "safe",
    "TALOS_TARGET_HEALTH_BACKOFF": "15",
    "TALOS_GATE_REOPEN_MAX": "3",
    "TALOS_STAGNATION_MODEL": "",
    "TALOS_STAGNATION_PROVIDER": "",
    "TALOS_STAGNATION_AFTER": "2",
    "TALOS_STAGNATION_COOLDOWN": "2",
    "TALOS_STAGNATION_TIMEOUT": "300",
    "TALOS_STAGNATION_MAX_CHARS": "4000",
    "TALOS_STAGNATION_SWAP": "0",
    "TALOS_MODEL_ALLOY": "",
    "TALOS_BRANCHES": "1",
    "TALOS_BRANCH_MAX_ROUNDS": "1",
    "TALOS_BRANCH_TIMEOUT": "600",
    "TALOS_BRANCH_PARALLEL": "2",
}
COMMENTED_OPTIONAL_KNOBS = (
    "# TALOS_EXTRA_READ_ROOTS=",
    "# TALOS_DLP_EXTRA_SECRETS_FILE=",
    "# TALOS_BROWSER_PYTHON=",
    "# TALOS_BRANCH_MODEL=",
    "# TALOS_MODEL_ALLOY_SEED=",
)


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

    def test_agent_points_to_credentials_ledger(self) -> None:
        agent = (REPO / "framework" / "AGENT.md").read_text(encoding="utf-8")
        self.assertIn("CREDENTIALS.md", agent)
        self.assertIn("loot/secrets/", agent)
        self.assertNotIn("loot/creds.txt", agent)
        metodologia = (REPO / "framework" / "metodologia.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("loot/creds.txt` es", metodologia)
        self.assertIn("formato legacy de solo lectura", metodologia)

    def test_new_knobs_documented_and_single_assignment(self) -> None:
        pairs = parse_example()
        for key, expected in EXPECTED_NEW_KNOBS.items():
            self.assertEqual(pairs.get(key), [expected], key)
        raw = EXAMPLE.read_text(encoding="utf-8")
        for literal in COMMENTED_OPTIONAL_KNOBS:
            self.assertIn(literal, raw)

    def test_v1_and_new_features_boundaries_consistent(self) -> None:
        readme = README.read_text(encoding="utf-8")
        for token in (
            "strict",
            "TALOS_MODEL_ALLOY",
            "--branches",
            "CREDENTIALS.md",
            "bench_suite.py",
        ):
            self.assertIn(token, readme)
        import json
        import tempfile

        import v1_preflight

        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            (campaign / "logs").mkdir(parents=True)
            base = {
                "TALOS_AGGRESSIVE": "5",
                "TALOS_CAMPAIGN_BUDGET_TOKENS": "45000000",
                "TALOS_CAMPAIGN_BUDGET_USD": "0",
                "TALOS_PROOF_GATE": "enforce",
                "TALOS_ROOT_SVC_GATE": "enforce",
                "TALOS_RECON_GATE": "enforce",
                "TALOS_RECON_AUTO": "safe",
                "TALOS_SCOPE_AUTOPROMOTE": "safe",
                "TALOS_YOLO": "1",
                "TALOS_PLANNER_WORKER": "0",
                "TALOS_STAGNATION_MODEL": "",
                "TALOS_STAGNATION_SWAP": "0",
                "TALOS_MODEL_ALLOY": "",
                "TALOS_BRANCHES": "1",
            }
            marker_config = {
                key: str(base.get(key, "")) for key in v1_preflight.CONFIG_KEYS
            }
            (campaign / "logs" / "v1-run.json").write_text(
                json.dumps(
                    {
                        "commit": "abc",
                        "aggressive": 5,
                        "config": marker_config,
                    }
                ),
                encoding="utf-8",
            )
            repo = Path(tmp) / "no-git"
            ok = v1_preflight.check_v1_config(campaign, base, repo_root=repo)
            self.assertTrue(ok["ok"], ok["errors"])
            for key, value in (
                ("TALOS_MODEL_ALLOY", "prov-a:modelo-x=1"),
                ("TALOS_STAGNATION_MODEL", "otro"),
                ("TALOS_BRANCHES", "2"),
            ):
                bad = {**base, key: value}
                result = v1_preflight.check_v1_config(
                    campaign, bad, repo_root=repo
                )
                self.assertFalse(result["ok"], key)
                self.assertTrue(
                    any(key in error for error in result["errors"]),
                    result["errors"],
                )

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
