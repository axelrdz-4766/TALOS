#!/usr/bin/env python3
"""Tests for the structured credential ledger and anti-lockout guard."""
from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import (  # noqa: E402
    CRED_COLUMNS,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    read_state,
    read_table,
    render_table,
)
from credentials import (  # noqa: E402
    CredentialsError,
    _write_secret_file,
    add_credential,
    can_try,
    ensure_creds_state_synced,
    read_secret,
    record_attempt,
    record_result,
    summary_for_digest,
)
from validate import load as validate_load  # noqa: E402

SCRIPT = SCRIPTS / "credentials.py"


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n"
        + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]],
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "DEADENDS.md").write_text(
        "# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "metrics.md").write_text(
        "# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "TARGET.md").write_text(
        "- IP: 10.0.0.5\n- Hostname:\n", encoding="utf-8"
    )
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F1\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )


class CredentialsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        make_campaign(self.campaign)

    def test_add_creates_row_secret_permissions_and_sync(self) -> None:
        secret = "s3cr3t-pass-local"
        cred_id = add_credential(
            self.campaign,
            "password",
            "alice",
            secret,
            "F-001",
            ["A-001", "A-002"],
        )
        self.assertEqual(cred_id, "C-001")
        text = (self.campaign / "CREDENTIALS.md").read_text(encoding="utf-8")
        self.assertNotIn(secret, text)
        header, rows = read_table(self.campaign / "CREDENTIALS.md")
        self.assertEqual(header, CRED_COLUMNS)
        self.assertEqual(rows[0][0], "C-001")
        self.assertEqual(rows[0][1], "password")
        self.assertEqual(rows[0][2], "alice")
        self.assertEqual(rows[0][3], "loot/secrets/C-001")
        self.assertEqual(rows[0][4], "F-001")
        self.assertEqual(rows[0][5], "—")
        self.assertEqual(rows[0][6], "A-001,A-002")
        self.assertEqual(rows[0][7], "ACTIVA")
        secret_path = self.campaign / "loot" / "secrets" / "C-001"
        self.assertTrue(secret_path.is_file())
        self.assertEqual(stat.S_IMODE(secret_path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(
                (self.campaign / "loot" / "secrets").stat().st_mode
            ),
            0o700,
        )
        self.assertEqual(read_secret(self.campaign, "C-001"), secret)
        self.assertEqual(read_state(self.campaign / "STATE.md")["CREDS"], "1")
        self.assertFalse((self.campaign / "loot" / "creds.txt").exists())

        second = add_credential(
            self.campaign, "token", "bob", "another-token-value", "manual"
        )
        self.assertEqual(second, "C-002")
        self.assertEqual(read_state(self.campaign / "STATE.md")["CREDS"], "2")
        self.assertEqual(
            ensure_creds_state_synced(self.campaign), 2
        )
        state_path = self.campaign / "STATE.md"
        state_path.write_text(
            state_path.read_text(encoding="utf-8").replace("CREDS: 2", "CREDS: 9"),
            encoding="utf-8",
        )
        self.assertEqual(ensure_creds_state_synced(self.campaign), 2)
        self.assertEqual(read_state(state_path)["CREDS"], "2")

    def test_symlink_is_rejected_for_write_and_read(self) -> None:
        external = self.root / "external.txt"
        external.write_text("valor-externo\n", encoding="utf-8")
        secrets_dir = self.campaign / "loot" / "secrets"
        secrets_dir.mkdir(parents=True)
        os.symlink(external, secrets_dir / "C-099")
        with self.assertRaises(CredentialsError):
            _write_secret_file(self.campaign, "C-099", "nuevo")
        self.assertEqual(external.read_text(encoding="utf-8"), "valor-externo\n")

        add_credential(self.campaign, "password", "alice", "otro-valor", "F-001")
        secret_path = secrets_dir / "C-001"
        secret_path.unlink()
        os.symlink(external, secret_path)
        with self.assertRaises(CredentialsError):
            read_secret(self.campaign, "C-001")
        self.assertEqual(external.read_text(encoding="utf-8"), "valor-externo\n")

    def test_record_result_matrix_and_state_transitions(self) -> None:
        add_credential(
            self.campaign,
            "password",
            "alice",
            "valor-uno",
            "F-001",
            ["A-001", "A-002", "A-003"],
        )
        record_result(self.campaign, "C-001", "A-001", True, "F-001")
        _header, rows = read_table(self.campaign / "CREDENTIALS.md")
        self.assertEqual(rows[0][5], "A-001:F-001")
        self.assertEqual(rows[0][6], "A-002,A-003")
        self.assertEqual(rows[0][7], "ACTIVA")

        record_result(self.campaign, "C-001", "A-002", False, "F-002")
        _header, rows = read_table(self.campaign / "CREDENTIALS.md")
        self.assertEqual(rows[0][5], "A-001:F-001")
        self.assertEqual(rows[0][6], "A-003")
        self.assertEqual(rows[0][7], "ACTIVA")

        add_credential(
            self.campaign, "password", "bob", "valor-dos", "F-001", ["B-001", "B-002"]
        )
        record_result(self.campaign, "C-002", "B-001", False, "F-003")
        _header, rows = read_table(self.campaign / "CREDENTIALS.md")
        self.assertEqual(rows[1][6], "B-002")
        self.assertEqual(rows[1][7], "ACTIVA")
        record_result(self.campaign, "C-002", "B-002", False, "F-004")
        _header, rows = read_table(self.campaign / "CREDENTIALS.md")
        self.assertEqual(rows[1][5], "—")
        self.assertEqual(rows[1][6], "—")
        self.assertEqual(rows[1][7], "AGOTADA")
        record_result(self.campaign, "C-002", "B-001", True, "F-005")
        _header, rows = read_table(self.campaign / "CREDENTIALS.md")
        self.assertEqual(rows[1][5], "B-001:F-005")
        self.assertEqual(rows[1][7], "ACTIVA")

    def test_anti_lockout_interval_cooldown_and_reset(self) -> None:
        campaign = self.campaign
        record_attempt(campaign, "alice", "ssh", False, now_ts=100.0)
        allowed, reason = can_try(
            campaign, "alice", "ssh", min_interval_s=5, now_ts=102.0
        )
        self.assertFalse(allowed)
        self.assertIn("intervalo", reason)
        allowed, _reason = can_try(
            campaign, "alice", "ssh", min_interval_s=5, now_ts=106.0
        )
        self.assertTrue(allowed)

        for ts in (100.0, 106.0, 112.0):
            record_attempt(campaign, "bob", "web", False, now_ts=ts)
        allowed, reason = can_try(
            campaign,
            "bob",
            "web",
            min_interval_s=5,
            max_consecutive_fails=3,
            pause_s=300,
            now_ts=120.0,
        )
        self.assertFalse(allowed)
        self.assertIn("cooldown", reason)
        allowed, _reason = can_try(
            campaign,
            "bob",
            "web",
            min_interval_s=5,
            max_consecutive_fails=3,
            pause_s=300,
            now_ts=415.0,
        )
        self.assertTrue(allowed)

        record_attempt(campaign, "carol", "ssh", False, now_ts=100.0)
        record_attempt(campaign, "carol", "ssh", False, now_ts=106.0)
        record_attempt(campaign, "carol", "ssh", True, now_ts=112.0)
        record_attempt(campaign, "carol", "ssh", False, now_ts=118.0)
        allowed, _reason = can_try(
            campaign,
            "carol",
            "ssh",
            min_interval_s=5,
            max_consecutive_fails=2,
            pause_s=300,
            now_ts=125.0,
        )
        self.assertTrue(allowed)

    def test_validate_flags_corrupted_credentials(self) -> None:
        self.assertEqual(validate_load(self.campaign)["errors"], [])
        add_credential(
            self.campaign, "password", "alice", "valor-prueba", "F-001"
        )
        self.assertEqual(validate_load(self.campaign)["errors"], [])

        path = self.campaign / "CREDENTIALS.md"
        valid_text = path.read_text(encoding="utf-8")
        path.write_text(
            valid_text.replace("| ID | tipo |", "| IX | tipo |"), encoding="utf-8"
        )
        errors = validate_load(self.campaign)["errors"]
        self.assertTrue(any("CREDENTIALS.md" in error for error in errors))

        bad_row = [
            ["C-001", "otro", "alice", "loot/secrets/C-001", "F-001", "—", "—", "ACTIVA"]
        ]
        path.write_text(
            "# CREDENTIALS\n\n" + render_table(CRED_COLUMNS, bad_row) + "\n",
            encoding="utf-8",
        )
        errors = validate_load(self.campaign)["errors"]
        self.assertTrue(any("CREDENTIALS.md" in error for error in errors))
        self.assertTrue(any("tipo inválido" in error for error in errors))

        bad_ref = [
            ["C-001", "password", "alice", "secrets/C-001", "F-001", "—", "—", "ACTIVA"]
        ]
        path.write_text(
            "# CREDENTIALS\n\n" + render_table(CRED_COLUMNS, bad_ref) + "\n",
            encoding="utf-8",
        )
        errors = validate_load(self.campaign)["errors"]
        self.assertTrue(any("CREDENTIALS.md" in error for error in errors))

    def test_summary_for_digest_hides_secret_and_ref(self) -> None:
        secret = "valor-que-no-debe-salir"
        add_credential(
            self.campaign, "password", "alice", secret, "F-001", ["A-001", "A-002"]
        )
        lines = summary_for_digest(self.campaign)
        joined = "\n".join(lines)
        self.assertIn("C-001 [password] principal=alice", joined)
        self.assertIn("verif=0 servicios", joined)
        self.assertIn("pend=2 servicios", joined)
        self.assertNotIn(secret, joined)
        self.assertNotIn("loot/secrets", joined)

    def test_cli_add_from_file_remove_source_and_can_try(self) -> None:
        notes = self.campaign / "notes"
        notes.mkdir()
        source = notes / "cred_tmp_a.txt"
        secret = "valor-desde-archivo"
        source.write_text(secret + "\n", encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--campaign",
                str(self.campaign),
                "add",
                "--tipo",
                "password",
                "--principal",
                "alice",
                "--origen",
                "F-001",
                "--from-file",
                str(source),
                "--remove-source",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "C-001\n")
        self.assertFalse(source.exists())
        self.assertEqual(read_secret(self.campaign, "C-001"), secret)
        self.assertNotIn(
            secret, (self.campaign / "CREDENTIALS.md").read_text(encoding="utf-8")
        )

        record_attempt(self.campaign, "alice", "ssh", False, now_ts=time.time())
        env = {**os.environ, "TALOS_CRED_MIN_INTERVAL": "3600"}
        blocked = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--campaign",
                str(self.campaign),
                "can-try",
                "--principal",
                "alice",
                "--service",
                "ssh",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(blocked.returncode, 3, blocked.stderr)
        self.assertIn("PAUSA:", blocked.stdout)

        listed = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--campaign",
                str(self.campaign),
                "list",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn("C-001 [password]", listed.stdout)
        self.assertNotIn(secret, listed.stdout)


if __name__ == "__main__":
    unittest.main()
