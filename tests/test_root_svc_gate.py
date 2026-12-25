#!/usr/bin/env python3
"""Tests for the F6 root-service/D-Bus inventory gate."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GATE = REPO / "scripts" / "root_svc_gate.py"
TOOL = REPO / "tools" / "f6-inventory"
sys.path.insert(0, str(REPO / "scripts"))
from campaign_lib import read_table, render_table  # noqa: E402
from root_svc_gate import evaluate  # noqa: E402


class RootSvcGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaigns = Path(self.tmp.name) / "campaigns"
        self.campaigns.mkdir()
        env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(REPO / "scripts" / "new-target.sh"), "10.0.0.5", "rootbox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "rootbox"
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        state = state.replace("PHASE: F1", "PHASE: F6")
        state = state.replace("FOOTHOLD: no", "FOOTHOLD: yes")
        (self.campaign / "STATE.md").write_text(state, encoding="utf-8")
        self.inventory = self.campaign / "notes" / "f6-inventory-test.txt"
        self.inventory.write_text(
            "== F6 INVENTORY ==\n"
            "== PACKAGES ==\n"
            "openssh-server 9.6p1\n"
            "== SYSTEMD ==\n"
            "packagekit.service\n"
            "== DBUS ==\n"
            "org.freedesktop.PackageKit\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def add_fact(self, hecho: str, artifact: str) -> None:
        header, rows = read_table(self.campaign / "FACTS.md")
        numbers = [
            int(row[0].split("-", 1)[1])
            for row in rows
            if row and row[0].startswith("F-") and row[0][2:].isdigit()
        ]
        new_id = f"F-{max(numbers or [1]) + 1:03d}"
        rows.append(
            [new_id, "VERIFIED", hecho, "tools/f6-inventory", artifact, "2026-01-01", "—"]
        )
        (self.campaign / "FACTS.md").write_text(
            render_table(header, rows) + "\n", encoding="utf-8"
        )

    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GATE), str(self.campaign), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_f6_without_inventory_is_blocked_and_reviewed(self) -> None:
        data = evaluate(self.campaign)
        self.assertTrue(data["applicable"])
        self.assertTrue(any("ROOTSVC" in item for item in data["blockers"]), data)
        proc = self.run_gate("--mode", "enforce", "--write-review")
        self.assertEqual(proc.returncode, 11)
        review = (self.campaign / "logs" / "ROOTSVC_REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("# INVENTARIO F6 INCOMPLETO", review)
        self.assertIn("tools/f6-inventory", review)

    def test_valid_rootsvc_fact_and_artifact_pass(self) -> None:
        self.add_fact(
            "ROOTSVC: packages=2 units=1 dbus=1; inventario root/D-Bus",
            "notes/f6-inventory-test.txt",
        )
        data = evaluate(self.campaign)
        self.assertEqual(data["blockers"], [])
        self.assertEqual(data["metrics"]["valid_inventory_facts"], 1)
        self.assertEqual(self.run_gate("--mode", "enforce").returncode, 0)

    def test_missing_markers_or_artifact_is_blocked(self) -> None:
        self.add_fact(
            "ROOTSVC: packages=2; sólo paquetes",
            "notes/f6-inventory-test.txt",
        )
        data = evaluate(self.campaign)
        self.assertTrue(any("no declara" in item for item in data["blockers"]), data)
        self.inventory.write_text("== F6 INVENTORY ==\n== PACKAGES ==\n", encoding="utf-8")
        self.add_fact(
            "ROOTSVC: packages=2 units=1 dbus=1",
            "notes/no-existe.txt",
        )
        data = evaluate(self.campaign)
        self.assertTrue(any("artefacto" in item for item in data["blockers"]), data)

    def test_legacy_without_assets_auto_mode_is_warn(self) -> None:
        (self.campaign / "ASSETS.md").unlink()
        data = evaluate(self.campaign, "auto")
        self.assertEqual(data["mode"], "warn")
        self.assertTrue(data["applicable"])
        proc = self.run_gate("--mode", "auto")
        self.assertEqual(proc.returncode, 11)
        self.assertIn("PHASE: F6", (self.campaign / "STATE.md").read_text(encoding="utf-8"))

    def test_done_without_inventory_reopens_for_inventory(self) -> None:
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        state = state.replace("PHASE: F6", "PHASE: F9").replace("STATUS: RUNNING", "STATUS: DONE")
        (self.campaign / "STATE.md").write_text(state, encoding="utf-8")
        proc = self.run_gate("--mode", "enforce", "--write-review")
        self.assertEqual(proc.returncode, 11)
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: RUNNING", state)
        self.assertIn("PHASE: F6", state)

    def test_f6_inventory_script_produces_marked_artifact(self) -> None:
        out = self.campaign / "notes" / "tool-inventory.txt"
        proc = subprocess.run(
            ["sh", str(TOOL), str(out)],
            cwd=self.campaign,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(out.is_file())
        text = out.read_text(encoding="utf-8", errors="replace")
        for marker in (
            "== F6 INVENTORY ==",
            "== PACKAGES ==",
            "== SYSTEMD ==",
            "== DBUS ==",
        ):
            self.assertIn(marker, text)

    def test_run_sh_wires_root_gate_and_review(self) -> None:
        source = (REPO / "scripts" / "run.sh").read_text(encoding="utf-8")
        for token in ("TALOS_ROOT_SVC_GATE", "root_svc_gate.py", "ROOTSVC_REVIEW.md"):
            self.assertIn(token, source)


if __name__ == "__main__":
    unittest.main()
