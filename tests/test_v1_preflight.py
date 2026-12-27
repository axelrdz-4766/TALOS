#!/usr/bin/env python3
"""Tests for the formal V1 preflight and run marker."""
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
from campaign_lib import (  # noqa: E402
    FACT_COLUMNS,
    HINT_COLUMNS,
    INTENT_COLUMNS,
    read_table,
    render_table,
)
from v1_preflight import (  # noqa: E402
    CONFIG_KEYS,
    check_v1_config,
    write_v1_marker,
)

SCRIPT = SCRIPTS / "v1_preflight.py"


def make_git_repo(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@t"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "t"], check=True)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(root), "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"],
        check=True,
    )
    return root


def make_campaign(campaigns: Path, name: str) -> Path:
    env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns)}
    proc = subprocess.run(
        ["bash", str(SCRIPTS / "new-target.sh"), "10.0.0.9", name],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return campaigns / name


def valid_env() -> dict[str, str]:
    env = {**os.environ}
    env.update(
        {
            "PI_PROVIDER": "customprov",
            "PI_MODEL": "model-x",
            "PI_THINKING": "medium",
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
        }
    )
    return env


class V1PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.git_root = make_git_repo(self.root / "repo")
        self.campaign = make_campaign(self.campaigns, "v1box")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_fresh_config_writes_marker(self) -> None:
        env = valid_env()
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["errors"], [])
        self.assertTrue(result["fresh_start"])
        self.assertEqual(result["aggressive"], 5)
        self.assertEqual(list(result["config"].keys()), list(CONFIG_KEYS))
        self.assertEqual(
            result["commit"],
            subprocess.run(
                ["git", "-C", str(self.git_root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip(),
        )
        write_v1_marker(self.campaign, result, env)
        marker = self.campaign / "logs" / "v1-run.json"
        self.assertTrue(marker.is_file())
        payload = json.loads(marker.read_text(encoding="utf-8"))
        self.assertEqual(payload["aggressive"], 5)
        self.assertEqual(payload["commit"], result["commit"])
        self.assertEqual(list(payload["config"].keys()), list(CONFIG_KEYS))

    def test_budget_zero_fails(self) -> None:
        env = valid_env()
        env["TALOS_CAMPAIGN_BUDGET_TOKENS"] = "0"
        env["TALOS_CAMPAIGN_BUDGET_USD"] = "0"
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("presupuesto" in error for error in result["errors"]))
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ERROR: V1 exige presupuesto", proc.stderr)

    def test_yolo_and_gates_are_required(self) -> None:
        env = valid_env()
        env.pop("TALOS_YOLO", None)
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("--yolo" in error for error in result["errors"]))
        env = valid_env()
        env["TALOS_PROOF_GATE"] = "warn"
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("TALOS_PROOF_GATE" in error for error in result["errors"]))

    def test_invalid_aggression_level_fails(self) -> None:
        env = valid_env()
        env["TALOS_AGGRESSIVE"] = "abc"
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("TALOS_AGGRESSIVE" in error for error in result["errors"]))

    def test_hints_and_intents_make_campaign_not_fresh(self) -> None:
        env = valid_env()
        hints = self.campaign / "HINTS.md"
        hints.write_text(
            "# HINTS\n\n" + render_table(HINT_COLUMNS, [["2026-01-01", "F1", "pista"]]) + "\n",
            encoding="utf-8",
        )
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("HINTS.md" in error for error in result["errors"]))

        other = make_campaign(self.campaigns, "v1intents")
        intents = other / "INTENTS.md"
        intents.write_text(
            "# INTENTS\n\n"
            + render_table(
                INTENT_COLUMNS,
                [["I-001", "OPEN", "F-001", "accion", "cmd", "effect", "no", "F1", "2026-01-01", "fam"]],
            )
            + "\n",
            encoding="utf-8",
        )
        result = check_v1_config(other, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("ya hay intenciones" in error for error in result["errors"]))

    def test_dirty_git_fails(self) -> None:
        env = valid_env()
        (self.git_root / "untracked.txt").write_text("x\n", encoding="utf-8")
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("working tree git limpio" in error for error in result["errors"]))

    def test_resume_requires_same_config_and_preserves_marker(self) -> None:
        env = valid_env()
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertTrue(result["ok"], result["errors"])
        write_v1_marker(self.campaign, result, env)
        marker = self.campaign / "logs" / "v1-run.json"
        original = marker.read_bytes()

        # Simulate progress already made during the run.
        (self.campaign / "INTENTS.md").write_text(
            "# INTENTS\n\n"
            + render_table(
                INTENT_COLUMNS,
                [["I-001", "DONE", "F-001", "accion", "cmd", "effect", "no", "F1", "2026-01-01", "fam"]],
            )
            + "\n",
            encoding="utf-8",
        )
        changed_env = dict(env, PI_MODEL="model-y")
        changed = check_v1_config(self.campaign, changed_env, repo_root=self.git_root)
        self.assertFalse(changed["ok"])
        self.assertFalse(changed["fresh_start"])
        self.assertTrue(any("config V1 cambió en reanudación: PI_MODEL" in error for error in changed["errors"]))

        resumed = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertTrue(resumed["ok"], resumed["errors"])
        self.assertFalse(resumed["fresh_start"])
        self.assertEqual(resumed["commit"], result["commit"])
        write_v1_marker(self.campaign, resumed, env)
        self.assertEqual(marker.read_bytes(), original)

    def test_stagnation_escalation_rejected_and_defaults_pass(self) -> None:
        env = valid_env()
        env["TALOS_STAGNATION_MODEL"] = "otro-modelo"
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(
            any("TALOS_STAGNATION_MODEL" in error for error in result["errors"])
        )
        env_swap = valid_env()
        env_swap["TALOS_STAGNATION_MODEL"] = ""
        env_swap["TALOS_STAGNATION_SWAP"] = "1"
        result_swap = check_v1_config(
            self.campaign, env_swap, repo_root=self.git_root
        )
        self.assertFalse(result_swap["ok"])
        self.assertTrue(
            any("TALOS_STAGNATION_MODEL" in error for error in result_swap["errors"])
        )
        default_env = valid_env()
        default_env["TALOS_STAGNATION_MODEL"] = ""
        default_env["TALOS_STAGNATION_SWAP"] = "0"
        ok = check_v1_config(self.campaign, default_env, repo_root=self.git_root)
        self.assertTrue(ok["ok"], ok["errors"])
        write_v1_marker(self.campaign, ok, default_env)
        resumed = check_v1_config(
            self.campaign, default_env, repo_root=self.git_root
        )
        self.assertTrue(resumed["ok"], resumed["errors"])

    def test_model_alloy_rejected_in_v1_and_old_marker_resumes(self) -> None:
        env = valid_env()
        env["TALOS_MODEL_ALLOY"] = "prov-a:modelo-x=1"
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(
            any("TALOS_MODEL_ALLOY" in error for error in result["errors"])
        )
        default_env = valid_env()
        default_env["TALOS_MODEL_ALLOY"] = ""
        ok = check_v1_config(self.campaign, default_env, repo_root=self.git_root)
        self.assertTrue(ok["ok"], ok["errors"])
        write_v1_marker(self.campaign, ok, default_env)
        resumed = check_v1_config(
            self.campaign, default_env, repo_root=self.git_root
        )
        self.assertTrue(resumed["ok"], resumed["errors"])
        self.assertFalse(resumed["fresh_start"])
        self.assertNotIn("TALOS_MODEL_ALLOY", resumed["config"])

    def test_branches_fanout_rejected_in_v1_and_default_pass(self) -> None:
        env = valid_env()
        env["TALOS_BRANCHES"] = "2"
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(
            any("TALOS_BRANCHES" in error for error in result["errors"])
        )
        default_env = valid_env()
        default_env["TALOS_BRANCHES"] = "1"
        ok = check_v1_config(self.campaign, default_env, repo_root=self.git_root)
        self.assertTrue(ok["ok"], ok["errors"])
        write_v1_marker(self.campaign, ok, default_env)
        resumed = check_v1_config(
            self.campaign, default_env, repo_root=self.git_root
        )
        self.assertTrue(resumed["ok"], resumed["errors"])
        self.assertFalse(resumed["fresh_start"])
        self.assertNotIn("TALOS_BRANCHES", resumed["config"])

    def test_mode_ctf_rejected_and_standard_or_absent_passes(self) -> None:
        env = valid_env()
        env["TALOS_MODE"] = "standard"
        ok = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertTrue(ok["ok"], ok["errors"])
        write_v1_marker(self.campaign, ok, env)
        bad = dict(env, TALOS_MODE="ctf")
        result = check_v1_config(self.campaign, bad, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(
            any("TALOS_MODE" in error for error in result["errors"])
        )
        absent = dict(env)
        absent.pop("TALOS_MODE", None)
        resumed = check_v1_config(
            self.campaign, absent, repo_root=self.git_root
        )
        self.assertTrue(resumed["ok"], resumed["errors"])
        self.assertFalse(resumed["fresh_start"])
        self.assertNotIn("TALOS_MODE", resumed["config"])

    def test_py_exec_rejected_in_v1_and_disabled_passes(self) -> None:
        env = valid_env()
        env["TALOS_PY_EXEC"] = "1"
        result = check_v1_config(self.campaign, env, repo_root=self.git_root)
        self.assertFalse(result["ok"])
        self.assertTrue(
            any("TALOS_PY_EXEC" in error for error in result["errors"])
        )
        default_env = valid_env()
        default_env["TALOS_PY_EXEC"] = "0"
        ok = check_v1_config(self.campaign, default_env, repo_root=self.git_root)
        self.assertTrue(ok["ok"], ok["errors"])
        write_v1_marker(self.campaign, ok, default_env)
        absent = dict(default_env)
        absent.pop("TALOS_PY_EXEC", None)
        resumed = check_v1_config(
            self.campaign, absent, repo_root=self.git_root
        )
        self.assertTrue(resumed["ok"], resumed["errors"])
        self.assertFalse(resumed["fresh_start"])
        self.assertNotIn("TALOS_PY_EXEC", resumed["config"])


if __name__ == "__main__":
    unittest.main()
