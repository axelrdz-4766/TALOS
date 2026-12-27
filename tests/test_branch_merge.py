#!/usr/bin/env python3
"""Tests for the serial adjudicated branch merge and rollback."""
from __future__ import annotations

import argparse
import hashlib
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

import branch_merge  # noqa: E402
import branch_packet  # noqa: E402
import campaign_batch  # noqa: E402
import campaign_state  # noqa: E402
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    HYPOTHESIS_COLUMNS,
    read_table,
    render_table,
)
from state_integrity import snapshot as integrity_snapshot  # noqa: E402
from validate import load as validate_load  # noqa: E402


def _hash_files(campaign: Path, names: list[str]) -> dict[str, str]:
    out = {}
    for name in names:
        path = campaign / name
        out[name] = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else ""
    return out


class BranchMergeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        env = {
            **os.environ,
            "CAMPAIGNS_DIR": str(self.campaigns),
            "NO_COLOR": "1",
        }
        created = subprocess.run(
            ["bash", str(REPO / "scripts" / "new-target.sh"), "10.0.0.8", "mergebox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "mergebox"
        notes = self.campaign / "notes"
        notes.mkdir(exist_ok=True)
        (notes / "fuente.txt").write_text("fuente base\n", encoding="utf-8")

        def cli(*args: str) -> None:
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "campaign_state.py"), "--campaign", str(self.campaign), *args],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        cli(
            "intent", "add", "--sources", "F-001", "--accion", "preparar base",
            "--cmd", "true", "--effect", "base lista", "--alineacion", "F1",
            "--familia", "prep",
        )
        cli(
            "fact", "add", "--tag", "VERIFIED", "--hecho", "fuente base",
            "--artefacto", "notes/fuente.txt", "--padre", "I-001",
        )
        cli("intent", "done", "I-001")
        cli("state", "set", "PHASE", "F2")
        (self.campaign / "ASSETS.md").write_text(
            "# ASSETS\n\n"
            + render_table(
                ASSET_COLUMNS,
                [["A-001", "service", "web", "—", "F-002", "notes/fuente.txt", "CUBIERTO", "F-002", "—"]],
            )
            + "\n",
            encoding="utf-8",
        )
        (self.campaign / "HYPOTHESES.md").write_text(
            "# HYPOTHESES\n\n"
            + render_table(
                HYPOTHESIS_COLUMNS,
                [
                    ["H-001", "A-001", "F-002", "probar panel admin", "200 con datos", "1", "NUEVA"],
                    ["H-002", "A-001", "F-002", "probar parser lua", "ejecucion controlada", "2", "NUEVA"],
                ],
            )
            + "\n",
            encoding="utf-8",
        )
        (self.campaign / "DEADENDS.md").write_text(
            "# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n",
            encoding="utf-8",
        )
        integrity_snapshot(self.campaign)
        self.hyps = branch_packet.select_hypotheses(self.campaign, 2)
        self.assertTrue(len(self.hyps) == 2)

    def _make_batch(self, batch_id: str, tamper: bool = False) -> tuple[Path, list[dict]]:
        canonical = self.campaign
        batch_dir = canonical / "logs" / "branches" / batch_id
        batch_dir.mkdir(parents=True)
        branch_results = []
        for index, hyp in enumerate(self.hyps, 1):
            branch_dir = branch_packet.prepare_branch(
                canonical, batch_dir, batch_id, hyp, index
            )
            artifact = branch_dir / "notes" / f"art-{index}.txt"
            artifact.write_text(f"evidencia rama {index}\n", encoding="utf-8")
            header, rows = read_table(branch_dir / "FACTS.md")
            rows.extend(
                [
                    [
                        f"F-1{index:02d}",
                        "VERIFIED",
                        f"nuevo hallazgo rama {index}",
                        "comando rama",
                        f"notes/art-{index}.txt",
                        "2026-01-01",
                        "I-002",
                    ],
                    [
                        f"F-2{index:02d}",
                        "VERIFIED",
                        "fuente base",
                        "dup",
                        f"notes/art-{index}.txt",
                        "2026-01-01",
                        "I-002",
                    ],
                    [
                        f"F-3{index:02d}",
                        "VERIFIED",
                        f"hallazgo sin artefacto rama {index}",
                        "cmd",
                        "notes/no-existe.txt",
                        "2026-01-01",
                        "I-002",
                    ],
                ]
            )
            (branch_dir / "FACTS.md").write_text(
                "# FACTS\n\n" + render_table(header, rows) + "\n",
                encoding="utf-8",
            )
            (branch_dir / "DEADENDS.md").write_text(
                "# DEADENDS\n\n"
                + render_table(
                    DEADEND_COLUMNS,
                    [[f"D-0{index}0", "scan", f"h{index}", f"deadend rama {index}", "F2", "2026-01-01", "cambiar", f"fam-{index}"]],
                )
                + "\n",
                encoding="utf-8",
            )
            state = (branch_dir / "STATE.md").read_text(encoding="utf-8")
            state = state.replace("STATUS: RUNNING", "STATUS: DONE")
            (branch_dir / "STATE.md").write_text(state, encoding="utf-8")
            res = {
                "branch_id": f"B-{index:02d}",
                "batch_id": batch_id,
                "hyp_id": hyp["id"],
                "hyp": hyp,
                "branch_dir": str(branch_dir),
                "finished": True,
                "scope_tampered": tamper and index == 1,
                "provider": "prov",
                "model": "model-x",
                "raw_file": str(branch_dir / f"raw-{index}.jsonl"),
                "summary_file": str(branch_dir / "summary.json"),
            }
            (branch_dir / "branch-result.json").write_text(
                json.dumps(res), encoding="utf-8"
            )
            branch_results.append(res)
        target_sha = hashlib.sha256((canonical / "TARGET.md").read_bytes()).hexdigest()
        (batch_dir / "batch-summary.json").write_text(
            json.dumps(
                {
                    "batch_id": batch_id,
                    "branches": branch_results,
                    "iteration": 1,
                    "canonical_target_sha256": target_sha,
                }
            ),
            encoding="utf-8",
        )
        return batch_dir, branch_results

    def test_merge_filters_dedupes_and_preserves_canonical_state(self) -> None:
        batch_dir, _results = self._make_batch("merge-ok-1")
        state_before = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        dry_dir = self.root / "dry-batch"
        # Dry run on a copy of the same batch directory layout is not needed:
        # use the same batch before the real merge.
        state_dry = (self.campaign / "FACTS.md").read_bytes()
        dry = branch_merge.merge_batch(self.campaign, batch_dir, dry_run=True)
        self.assertTrue(dry["ok"], dry)
        self.assertEqual(dry["imported_facts"], 2)
        self.assertEqual((self.campaign / "FACTS.md").read_bytes(), state_dry)
        self.assertFalse((self.campaign / "notes" / "branches").exists())
        result = branch_merge.merge_batch(self.campaign, batch_dir)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["imported_facts"], 2, result)
        self.assertEqual(result["imported_intents"], 2, result)
        self.assertEqual(result["imported_deadends"], 2, result)
        self.assertEqual(validate_load(self.campaign)["errors"], [])
        canonical_state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: RUNNING", canonical_state)
        self.assertIn("PHASE: F2", canonical_state)
        self.assertEqual(canonical_state, state_before)
        facts_text = (self.campaign / "FACTS.md").read_text(encoding="utf-8")
        self.assertIn("nuevo hallazgo rama 1", facts_text)
        self.assertIn("nuevo hallazgo rama 2", facts_text)
        self.assertNotIn("hallazgo sin artefacto", facts_text)
        self.assertEqual(facts_text.count("fuente base"), 1)
        for path in (self.campaign / "notes" / "branches" / "merge-ok-1").glob("B-*/art-*.txt"):
            self.assertTrue(path.is_file())
        _, intent_rows = read_table(self.campaign / "INTENTS.md")
        self.assertFalse(any(row[1] == "OPEN" for row in intent_rows))
        self.assertEqual(sum(1 for row in intent_rows if row[1] == "DONE"), 3)
        before = (self.campaign / "FACTS.md").read_bytes()
        again = branch_merge.merge_batch(self.campaign, batch_dir)
        self.assertTrue(again["ok"])
        self.assertEqual(again["imported_facts"], 0)
        self.assertEqual((self.campaign / "FACTS.md").read_bytes(), before)

    def test_rollback_restores_everything_on_apply_failure(self) -> None:
        batch_dir, _results = self._make_batch("merge-rollback-1")
        names = list(branch_merge.STATE_FILES)
        before = _hash_files(self.campaign, names)
        real_apply = campaign_batch.apply_batch
        calls = {"n": 0}

        def flaky(campaign_arg, spec):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("fallo simulado")
            return real_apply(campaign_arg, spec)

        with mock.patch("branch_merge.campaign_batch.apply_batch", side_effect=flaky):
            result = branch_merge.merge_batch(self.campaign, batch_dir)
        self.assertFalse(result["ok"])
        self.assertTrue(result.get("rolled_back"))
        self.assertEqual(before, _hash_files(self.campaign, names))
        self.assertFalse((self.campaign / "notes" / "branches" / "merge-rollback-1").exists())
        self.assertEqual(validate_load(self.campaign)["errors"], [])

    def test_scope_tampered_branch_is_rejected(self) -> None:
        batch_dir, _results = self._make_batch("merge-tamper-1", tamper=True)
        result = branch_merge.merge_batch(self.campaign, batch_dir)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["imported_facts"], 1, result)
        facts_text = (self.campaign / "FACTS.md").read_text(encoding="utf-8")
        self.assertNotIn("nuevo hallazgo rama 1", facts_text)
        self.assertIn("nuevo hallazgo rama 2", facts_text)


if __name__ == "__main__":
    unittest.main()
