#!/usr/bin/env python3
"""Tests for scripts/chain_plan.py (read-only campaign chain suggestions)."""
from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import chain_plan  # noqa: E402
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)
from credentials import add_credential  # noqa: E402

SECRET = "Top" + "Secret-99"


def make_campaign(
    root: Path,
    facts: list[list[str]] | None = None,
    assets: list[list[str]] | None = None,
    pending: list[str] | None = None,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    rows = [
        ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]
    ]
    rows.extend(facts or [])
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(FACT_COLUMNS, rows) + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n",
        encoding="utf-8",
    )
    (root / "DEADENDS.md").write_text(
        "# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n",
        encoding="utf-8",
    )
    (root / "metrics.md").write_text(
        "# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n",
        encoding="utf-8",
    )
    (root / "TARGET.md").write_text(
        "- IP: 127.0.0.1\n- ALLOWED_IPS: 127.0.0.1\n",
        encoding="utf-8",
    )
    (root / "STATE.md").write_text(
        "TARGET: 127.0.0.1\nSCHEMA: 3\nPHASE: F1\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )
    (root / "ASSETS.md").write_text(
        "# ASSETS\n\n" + render_table(ASSET_COLUMNS, assets or []) + "\n",
        encoding="utf-8",
    )
    if pending is not None:
        add_credential(root, "password", "svc", SECRET, "F-001", pending)
    return root


def run_suggest(campaign: Path) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = chain_plan.main(["suggest", str(campaign)])
    return code, stdout.getvalue(), stderr.getvalue()


class ChainPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_credential_service_chain_cites_ids_and_hides_secret(self) -> None:
        campaign = make_campaign(
            self.root / "box",
            facts=[
                [
                    "F-002",
                    "VERIFIED",
                    f"credencial C-001 con secreto {SECRET} valida en SMB",
                    "nxc smb",
                    "notes/smb.txt",
                    "2026-01-01",
                    "—",
                ]
            ],
            assets=[
                [
                    "A-001",
                    "service",
                    "445/tcp smb",
                    "—",
                    "nmap",
                    "notes/nmap.txt",
                    "SIN_PROBAR",
                    "F-001",
                    "—",
                ]
            ],
            pending=["A-001"],
        )
        code, stdout, stderr = run_suggest(campaign)
        self.assertEqual(code, 0, stderr)
        self.assertIn("cadena(s)", stdout)
        output = (campaign / "notes" / "CHAINS.md").read_text(encoding="utf-8")
        self.assertIn("| cred-service |", output)
        self.assertIn("smb://127.0.0.1:445", output)
        self.assertIn("C-001", output)
        self.assertIn("A-001", output)
        self.assertIn("F-002", output)
        self.assertNotIn(SECRET, output)

    def test_fact_rules_and_negative_exclusion(self) -> None:
        campaign = make_campaign(
            self.root / "rules",
            facts=[
                ["F-002", "VERIFIED", "unidad root con script escribible", "cat", "notes/x", "2026-01-01", "—"],
                ["F-003", "VERIFIED", "XXE confirmado contra 127.0.0.1", "curl", "notes/x", "2026-01-01", "—"],
                ["F-004", "VERIFIED", "Windows con hash admin", "nxc", "notes/x", "2026-01-01", "—"],
                ["F-005", "VERIFIED", "ADCS plantilla ESC1 vulnerable", "certipy", "notes/x", "2026-01-01", "—"],
                ["F-006", "VERIFIED", "upload de webshell php en webroot", "curl", "notes/x", "2026-01-01", "—"],
                ["F-007", "VERIFIED", "XXE probado negativo en loopback", "curl", "notes/x", "2026-01-01", "—"],
            ],
        )
        code, _stdout, stderr = run_suggest(campaign)
        self.assertEqual(code, 0, stderr)
        output = (campaign / "notes" / "CHAINS.md").read_text(encoding="utf-8")
        for chain in (
            "linux-formatter",
            "xxe-loopback",
            "windows-admin-hash",
            "adcs",
            "webshell",
        ):
            self.assertIn(f"| {chain} |", output)
        xxe_line = next(
            line for line in output.splitlines() if line.startswith("| xxe-loopback |")
        )
        self.assertIn("F-003", xxe_line)
        self.assertNotIn("F-007", xxe_line)

    def test_missing_evidence_does_not_invent_chains(self) -> None:
        campaign = make_campaign(self.root / "empty")
        code, _stdout, stderr = run_suggest(campaign)
        self.assertEqual(code, 0, stderr)
        output = (campaign / "notes" / "CHAINS.md").read_text(encoding="utf-8")
        self.assertIn("Sin cadenas sugeridas", output)
        self.assertNotIn("| cred-service |", output)

    def test_suggest_is_deterministic_and_read_only_for_state_files(self) -> None:
        campaign = make_campaign(
            self.root / "stable",
            facts=[
                ["F-002", "VERIFIED", "unidad root con script escribible", "cat", "notes/x", "2026-01-01", "—"]
            ],
            assets=[
                [
                    "A-001",
                    "service",
                    "445/tcp smb",
                    "—",
                    "nmap",
                    "notes/nmap.txt",
                    "SIN_PROBAR",
                    "F-001",
                    "—",
                ]
            ],
            pending=["A-001"],
        )
        watched = [
            campaign / name
            for name in ("STATE.md", "INTENTS.md", "FACTS.md", "ASSETS.md", "CREDENTIALS.md")
        ]
        before = {path: path.read_bytes() for path in watched}
        code, _stdout, stderr = run_suggest(campaign)
        self.assertEqual(code, 0, stderr)
        first = (campaign / "notes" / "CHAINS.md").read_text(encoding="utf-8")
        code, _stdout, stderr = run_suggest(campaign)
        self.assertEqual(code, 0, stderr)
        second = (campaign / "notes" / "CHAINS.md").read_text(encoding="utf-8")
        self.assertEqual(first, second)
        self.assertEqual(before, {path: path.read_bytes() for path in watched})

    def test_invalid_campaign_returns_two(self) -> None:
        code, _stdout, stderr = run_suggest(self.root / "no-existe")
        self.assertEqual(code, 2)
        self.assertIn("no existe", stderr)


if __name__ == "__main__":
    unittest.main()
