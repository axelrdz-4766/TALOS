#!/usr/bin/env python3
"""Tests for scope.py: vhost auto-promotion, approvals and rejection rules."""
from __future__ import annotations

import json
import ipaddress
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCOPE = REPO / "scripts" / "scope.py"
sys.path.insert(0, str(REPO / "scripts"))
import scope as scope_module  # noqa: E402


class ScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        (self.campaign / "notes" / "recon").mkdir(parents=True)
        (self.campaign / "logs").mkdir()
        (self.campaign / "TARGET.md").write_text(
            "# TARGET\n\n"
            "- IP: 10.0.0.5\n"
            "- Hostname: target.test\n"
            "- VHOSTS: target.test\n"
            "- ALLOWED_HOSTS:\n",
            encoding="utf-8",
        )
        self.evidence = self.campaign / "notes" / "recon" / "record.json"
        self.evidence.write_text(
            json.dumps(
                {
                    "kind": "talos-edge-probe",
                    "vhost_candidates": [
                        "hidden.target.test",
                        "other.target.test",
                        "evil.example",
                    ],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_scope(self, *args: str, extra_env: dict | None = None) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "TALOS_SCOPE_RESOLVE": "0",
            "TALOS_YOLO": "0",
            "TALOS_SCOPE_AUTOPROMOTE": "off",
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(SCOPE), "--campaign", str(self.campaign), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )

    def propose(self, host: str, *extra: str, env: dict | None = None) -> subprocess.CompletedProcess[str]:
        return self.run_scope(
            "propose",
            "--host",
            host,
            "--source",
            "edge-probe",
            "--evidence",
            "notes/recon/record.json",
            *extra,
            extra_env=env,
        )

    def target_text(self) -> str:
        return (self.campaign / "TARGET.md").read_text(encoding="utf-8")

    def test_yolo_safe_auto_approves_anchored_vhost_with_evidence(self) -> None:
        env = {"TALOS_YOLO": "1", "TALOS_SCOPE_AUTOPROMOTE": "safe"}
        proc = self.propose("hidden.target.test", env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("AUTO_APROBADO", proc.stdout)
        target = self.target_text()
        self.assertIn("- ALLOWED_HOSTS: hidden.target.test (scope auto;", target)
        scope = (self.campaign / "SCOPE.md").read_text(encoding="utf-8")
        self.assertIn("| S-001 | hidden.target.test | AUTO_APROBADO |", scope)

        again = self.propose("hidden.target.test", env=env)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("ya está en alcance", again.stdout)
        self.assertEqual(self.target_text().count("hidden.target.test"), 1)

    def test_without_yolo_proposal_stays_pending_and_human_approves(self) -> None:
        proc = self.propose("hidden.target.test")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PENDIENTE", proc.stdout)
        self.assertNotIn("hidden.target.test", self.target_text())

        approved = self.run_scope("approve", "S-001")
        self.assertEqual(approved.returncode, 0, approved.stderr)
        self.assertIn("APROBADO", approved.stdout)
        self.assertIn("hidden.target.test", self.target_text())
        scope = (self.campaign / "SCOPE.md").read_text(encoding="utf-8")
        self.assertIn("| S-001 | hidden.target.test | APROBADO |", scope)

    def test_auto_off_keeps_pending_even_in_yolo(self) -> None:
        env = {"TALOS_YOLO": "1", "TALOS_SCOPE_AUTOPROMOTE": "off"}
        proc = self.propose("hidden.target.test", env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PENDIENTE", proc.stdout)
        self.assertNotIn("hidden.target.test", self.target_text())

    def test_unanchored_external_host_is_rejected_and_logged(self) -> None:
        env = {"TALOS_YOLO": "1", "TALOS_SCOPE_AUTOPROMOTE": "safe"}
        proc = self.propose("evil.example", env=env)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertIn("RECHAZADO", proc.stderr)
        self.assertNotIn("evil.example", self.target_text())
        rejections = (self.campaign / "logs" / "scope-rejections.jsonl").read_text(
            encoding="utf-8"
        )
        self.assertIn("evil.example", rejections)
        self.assertFalse((self.campaign / "SCOPE.md").exists())

    def test_auto_cap_turns_second_host_pending(self) -> None:
        env = {
            "TALOS_YOLO": "1",
            "TALOS_SCOPE_AUTOPROMOTE": "safe",
            "TALOS_SCOPE_AUTO_MAX": "1",
        }
        first = self.propose("hidden.target.test", env=env)
        second = self.propose("other.target.test", env=env)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("AUTO_APROBADO", first.stdout)
        self.assertIn("PENDIENTE", second.stdout)
        target = self.target_text()
        self.assertIn("hidden.target.test", target)
        self.assertNotIn("other.target.test", target)

    def test_extract_proposes_candidates_and_dedups(self) -> None:
        env = {"TALOS_YOLO": "1", "TALOS_SCOPE_AUTOPROMOTE": "safe"}
        proc = self.run_scope(
            "extract",
            "--evidence",
            "notes/recon/record.json",
            "--source",
            "edge-probe",
            extra_env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("AUTO_APROBADO", proc.stdout)
        self.assertIn("RECHAZADO", proc.stderr)
        scope = (self.campaign / "SCOPE.md").read_text(encoding="utf-8")
        self.assertEqual(scope.count("hidden.target.test"), 1)

    def test_existing_allowed_host_and_reason_are_preserved(self) -> None:
        (self.campaign / "TARGET.md").write_text(
            "# TARGET\n\n"
            "- IP: 10.0.0.5\n"
            "- Hostname: target.test\n"
            "- ALLOWED_HOSTS: docs.example (documentación)\n",
            encoding="utf-8",
        )
        env = {"TALOS_YOLO": "1", "TALOS_SCOPE_AUTOPROMOTE": "safe"}
        proc = self.propose("hidden.target.test", env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        target = self.target_text()
        self.assertIn("docs.example (documentación)", target)
        self.assertIn("hidden.target.test (scope auto;", target)

    def test_wildcard_target_already_covers_host(self) -> None:
        (self.campaign / "TARGET.md").write_text(
            "# TARGET\n\n"
            "- IP: 10.0.0.5\n"
            "- Hostname: target.test\n"
            "- VHOSTS: target.test, *.target.test\n"
            "- ALLOWED_HOSTS:\n",
            encoding="utf-8",
        )
        proc = self.propose(
            "hidden.target.test",
            env={"TALOS_YOLO": "1", "TALOS_SCOPE_AUTOPROMOTE": "safe"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ya está en alcance", proc.stdout)
        self.assertFalse((self.campaign / "SCOPE.md").exists())

    def test_invalid_host_and_evidence_outside_campaign_fail(self) -> None:
        invalid = self.propose("bad_host!")
        self.assertEqual(invalid.returncode, 2)
        outside = self.campaign.parent / "outside.txt"
        outside.write_text("hidden.target.test", encoding="utf-8")
        proc = self.run_scope(
            "propose",
            "--host",
            "hidden.target.test",
            "--source",
            "edge-probe",
            "--evidence",
            "../outside.txt",
            extra_env={"TALOS_YOLO": "1", "TALOS_SCOPE_AUTOPROMOTE": "safe"},
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("sale de la campaña", proc.stderr)
        self.assertNotIn("hidden.target.test", self.target_text())

    def test_resolution_to_target_ip_allows_unanchored_host_but_not_outside(self) -> None:
        info = {
            "exact": set(),
            "wildcards": [],
            "networks": [ipaddress.ip_network("10.0.0.5/32")],
        }
        with mock.patch.object(scope_module, "resolve_hosts", return_value=["10.0.0.5"]):
            ok, reason = scope_module.evaluate_safety("external.test", info)
        self.assertTrue(ok, reason)
        with mock.patch.object(scope_module, "resolve_hosts", return_value=["10.0.0.6"]):
            ok, reason = scope_module.evaluate_safety("external.test", info)
        self.assertFalse(ok)
        self.assertIn("fuera de alcance", reason)
        with mock.patch.object(
            scope_module, "resolve_hosts", return_value=["10.0.0.5", "10.0.0.6"]
        ):
            ok, reason = scope_module.evaluate_safety("external.test", info)
        self.assertFalse(ok)
        self.assertIn("fuera de alcance", reason)

    def test_run_sh_yolo_enables_scope_and_explicit_off_still_wins(self) -> None:
        env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaign.parent), "NO_COLOR": "1"}
        env.pop("TALOS_SCOPE_AUTOPROMOTE", None)
        env.pop("TALOS_RECON_AUTO", None)
        created = subprocess.run(
            ["bash", str(REPO / "scripts" / "new-target.sh"), "10.0.0.5", "drybox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        drybox = self.campaign.parent / "drybox"
        yolo = subprocess.run(
            ["bash", str(REPO / "scripts" / "run.sh"), "--yolo", "--dry-run", str(drybox)],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(yolo.returncode, 0, yolo.stderr)
        self.assertIn("scope_autopromote=safe (yolo=1)", yolo.stdout)
        self.assertIn("recon_auto=safe", yolo.stdout)
        explicit = subprocess.run(
            ["bash", str(REPO / "scripts" / "run.sh"), "--yolo", "--dry-run", str(drybox)],
            capture_output=True,
            text=True,
            env={
                **env,
                "TALOS_SCOPE_AUTOPROMOTE": "off",
                "TALOS_RECON_AUTO": "off",
            },
            timeout=60,
        )
        self.assertEqual(explicit.returncode, 0, explicit.stderr)
        self.assertIn("scope_autopromote=off (yolo=1)", explicit.stdout)
        self.assertIn("recon_auto=off", explicit.stdout)


if __name__ == "__main__":
    unittest.main()
