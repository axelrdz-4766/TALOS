#!/usr/bin/env python3
"""Tests for the F1/F2 recon coverage gate (recon_gate.py)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    HYPOTHESIS_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    read_table,
    render_table,
)
from edge_catalog import parse_catalog  # noqa: E402
from recon_gate import evaluate  # noqa: E402

GATE = SCRIPTS / "recon_gate.py"


def write_table(path: Path, title: str, columns: list[str], rows: list[list[str]]) -> None:
    path.write_text(f"# {title}\n\n" + render_table(columns, rows) + "\n", encoding="utf-8")


def write_edge_record(
    root: Path,
    base: str,
    *,
    path: str = "notes/recon/edge-test/record.json",
    catalog_hash: str | None = None,
    mode: str = "direct",
    via_endpoint: str | None = None,
) -> str:
    catalog = parse_catalog()
    record = {
        "version": 1,
        "kind": "talos-edge-probe",
        "mode": mode,
        "base": base,
        "via": (
            {
                "endpoint": via_endpoint,
                "method": "POST",
                "headers": ["Content-Type: application/json"],
                "body_template": '{"url":"{url}"}',
                "encoding": "json",
            }
            if via_endpoint
            else None
        ),
        "catalog": {
            "version": catalog["version"],
            "hash": catalog_hash or catalog["hash"],
            "entries": len(catalog["entries"]),
        },
        "probes": [
            {
                "path": "/status",
                "status": 200,
                "bytes": 20,
                "content_type": "application/json",
                "sha256": "test",
                "verdict": "OUTLIER",
            }
        ],
    }
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def make_minimal_f1(root: Path) -> None:
    """F1 with only the target fact and one asset: no R1 scan evidence yet."""
    write_table(
        root / "FACTS.md",
        "FACTS",
        FACT_COLUMNS,
        [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]],
    )
    write_table(
        root / "ASSETS.md",
        "ASSETS",
        ASSET_COLUMNS,
        [["A-001", "host", "10.0.0.5", "—", "manual", "TARGET.md", "CUBIERTO", "F-001", "—"]],
    )
    write_table(root / "HYPOTHESES.md", "HYPOTHESES", HYPOTHESIS_COLUMNS, [])


def make_campaign(root: Path, *, phase: str = "F2", status: str = "RUNNING") -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "logs").mkdir(exist_ok=True)
    (root / "notes").mkdir(exist_ok=True)
    (root / "TARGET.md").write_text("- IP: 10.0.0.5\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        f"TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: {phase}\nAUTONOMY: low\nSTATUS: {status}\n"
        "NEXT: continuar cobertura\n",
        encoding="utf-8",
    )
    facts = [
        ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"],
        ["F-002", "VERIFIED", "VER: OpenSSH 8.9p1; CVE-2023-48795", "nmap -sV -p 22", "notes/nmap-services.txt", "2026-01-01", "—"],
        ["F-003", "VERIFIED", "BASE: / 200 512 text/html; /no-existe 404", "curl -sS -D -", "notes/http-baseline.txt", "2026-01-01", "—"],
        ["F-004", "VERIFIED", "CTRL: checklist control-plane; /status 404; /nginx_status 404", "edge-probe.sh", "notes/recon/edge-test/record.json", "2026-01-01", "—"],
        ["F-005", "VERIFIED", "top-1000: 22/tcp y 80/tcp abiertos", "nmap -Pn -T4 --top-ports 1000", "notes/nmap-top1000.txt", "2026-01-01", "—"],
        ["F-006", "VERIFIED", "full scan -p- completado", "nmap -Pn -p- --min-rate 1000", "notes/nmap-full.txt", "2026-01-01", "—"],
        ["F-007", "VERIFIED", "VER: nginx 1.18.0; sin CVE conocido", "nmap -sV -p 80", "notes/nmap-services.txt", "2026-01-01", "—"],
    ]
    write_table(root / "FACTS.md", "FACTS", FACT_COLUMNS, facts)
    write_edge_record(root, "http://10.0.0.5:80")
    write_table(root / "INTENTS.md", "INTENTS", INTENT_COLUMNS, [])
    write_table(root / "DEADENDS.md", "DEADENDS", DEADEND_COLUMNS, [])
    write_table(root / "metrics.md", "METRICS", METRIC_COLUMNS, [])
    write_table(
        root / "ASSETS.md",
        "ASSETS",
        ASSET_COLUMNS,
        [
            ["A-001", "host", "10.0.0.5", "—", "manual", "TARGET.md", "CUBIERTO", "F-001", "—"],
            ["A-002", "port", "22/tcp", "A-001", "nmap", "notes/nmap-top1000.txt", "CUBIERTO", "F-005", "—"],
            ["A-003", "service", "ssh", "A-002", "nmap", "notes/nmap-services.txt", "CUBIERTO", "F-002", "—"],
            ["A-004", "port", "80/tcp", "A-001", "nmap", "notes/nmap-top1000.txt", "CUBIERTO", "F-005", "—"],
            ["A-005", "service", "http", "A-004", "nmap", "notes/nmap-services.txt", "CUBIERTO", "F-003,F-007", "—"],
        ],
    )
    write_table(
        root / "HYPOTHESES.md",
        "HYPOTHESES",
        HYPOTHESIS_COLUMNS,
        [["H-001", "A-005", "F-007", "probar /status", "200 con JSON de upstreams", "1", "NUEVA"]],
    )
    (root / "notes" / "nmap-top1000.txt").write_text(
        "22/tcp open ssh\n80/tcp open http\n", encoding="utf-8"
    )
    (root / "notes" / "nmap-full.txt").write_text("Nmap done\n", encoding="utf-8")
    (root / "notes" / "nmap-services.txt").write_text("22/tcp ssh\n80/tcp http\n", encoding="utf-8")
    (root / "notes" / "http-baseline.txt").write_text("BASE /\n", encoding="utf-8")
    (root / "notes" / "control-plane.txt").write_text("CTRL\n", encoding="utf-8")


class ReconGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GATE), str(self.campaign), "--mode", "enforce", *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_complete_f2_passes(self) -> None:
        make_campaign(self.campaign)
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(data["applicable"])
        self.assertEqual(data["blockers"], [])
        self.assertEqual(data["warnings"], [])
        self.assertEqual(data["metrics"]["http_bases"], 1)
        self.assertEqual(data["metrics"]["http_bases_covered"], 1)
        proc = self.run_gate("--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_stale_edge_record_is_blocked(self) -> None:
        make_campaign(self.campaign)
        write_edge_record(
            self.campaign, "http://10.0.0.5:80", catalog_hash="0" * 64
        )
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(
            any("edge-probe" in item or "catálogo" in item for item in data["blockers"]),
            data["blockers"],
        )
        self.assertEqual(data["metrics"]["http_bases_covered"], 0)

    def test_ctrl_fact_without_edge_artifact_is_blocked(self) -> None:
        make_campaign(self.campaign)
        header, rows = read_table(self.campaign / "FACTS.md")
        for row in rows:
            if row and row[0] == "F-004":
                row[4] = "notes/control-plane.txt"
        write_table(self.campaign / "FACTS.md", "FACTS", header, rows)
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("edge-probe" in item for item in data["blockers"]), data["blockers"])

    def test_ssrf_asset_requires_via_record(self) -> None:
        make_campaign(self.campaign)
        header, rows = read_table(self.campaign / "ASSETS.md")
        rows.append(
            [
                "A-006",
                "ssrf",
                "https://10.0.0.5/api/validate",
                "A-005",
                "manual",
                "notes/ssrf.txt",
                "CUBIERTO",
                "F-004",
                "—",
            ]
        )
        write_table(self.campaign / "ASSETS.md", "ASSETS", header, rows)
        (self.campaign / "notes" / "ssrf.txt").write_text("SSRF /api/validate\n", encoding="utf-8")
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(
            any("SSRF" in item and "edge-probe --via" in item for item in data["blockers"]),
            data["blockers"],
        )
        self.assertEqual(data["metrics"]["ssrf_assets"], 1)
        self.assertEqual(data["metrics"]["ssrf_covered"], 0)

        write_edge_record(
            self.campaign,
            "http://10.0.0.5:80",
            path="notes/recon/edge-ssrf/record.json",
            mode="via",
            via_endpoint="https://10.0.0.5/api/validate",
        )
        header, rows = read_table(self.campaign / "FACTS.md")
        rows.append(
            [
                "F-008",
                "VERIFIED",
                "CTRL: SSRF /api/validate vía edge-probe --via",
                "edge-probe --via",
                "notes/recon/edge-ssrf/record.json",
                "2026-01-01",
                "—",
            ]
        )
        write_table(self.campaign / "FACTS.md", "FACTS", header, rows)
        data = evaluate(self.campaign, "enforce")
        self.assertFalse(any("SSRF" in item for item in data["blockers"]), data["blockers"])
        self.assertEqual(data["metrics"]["ssrf_covered"], 1)

    def test_service_without_fingerprint_blocks_f2_and_reverts_f3(self) -> None:
        make_campaign(self.campaign, phase="F3")
        facts = (self.campaign / "FACTS.md").read_text(encoding="utf-8")
        (self.campaign / "FACTS.md").write_text(
            facts.replace("VER: OpenSSH 8.9p1; CVE-2023-48795", "ssh detectado"), encoding="utf-8"
        )
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("fingerprint" in item for item in data["blockers"]), data)
        proc = self.run_gate("--write-review")
        self.assertEqual(proc.returncode, 11)
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("PHASE: F2", state)
        review = (self.campaign / "logs" / "RECON_REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("# RECON INCOMPLETO", review)
        self.assertIn("fingerprint", review)

    def test_f1_missing_top_scan_is_blocked(self) -> None:
        make_campaign(self.campaign, phase="F1")
        make_minimal_f1(self.campaign)
        (self.campaign / "notes" / "nmap-top1000.txt").unlink()
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("top-100" in item or "top-1000" in item for item in data["blockers"]), data)
        self.assertIn("PHASE: F1", (self.campaign / "STATE.md").read_text(encoding="utf-8"))

    def test_open_port_without_asset_is_blocked(self) -> None:
        make_campaign(self.campaign, phase="F1")
        make_minimal_f1(self.campaign)
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("puertos abiertos" in item and "80/tcp" in item for item in data["blockers"]), data)

    def test_blocked_with_untested_asset_is_reopened_and_reviewed(self) -> None:
        make_campaign(self.campaign, phase="F2", status="BLOCKED")
        write_table(
            self.campaign / "ASSETS.md",
            "ASSETS",
            ASSET_COLUMNS,
            [
                ["A-001", "host", "10.0.0.5", "—", "manual", "TARGET.md", "CUBIERTO", "F-001", "—"],
                ["A-002", "path", "/admin", "A-001", "autoritativo", "notes/admin.txt", "SIN_PROBAR", "F-001", "—"],
            ],
        )
        write_table(self.campaign / "HYPOTHESES.md", "HYPOTHESES", HYPOTHESIS_COLUMNS, [])
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("pendientes sin motivo" in item for item in data["blockers"]), data)
        proc = self.run_gate("--write-review")
        self.assertEqual(proc.returncode, 11)
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: RUNNING", state)
        self.assertIn("# RECON INCOMPLETO", (self.campaign / "logs" / "RECON_REVIEW.md").read_text(encoding="utf-8"))

    def test_pending_asset_with_reason_is_allowed(self) -> None:
        make_campaign(self.campaign)
        rows = [
            ["A-001", "host", "10.0.0.5", "—", "manual", "TARGET.md", "CUBIERTO", "F-001", "—"],
            ["A-002", "service", "ssh", "A-001", "nmap", "notes/nmap-services.txt", "CUBIERTO", "F-002", "—"],
            ["A-003", "service", "http://10.0.0.5:80", "A-001", "nmap", "notes/nmap-services.txt", "CUBIERTO", "F-003,F-007", "—"],
            ["A-004", "path", "/admin", "A-003", "robots", "notes/robots.txt", "SIN_PROBAR", "F-003", "requiere auth; se prueba tras foothold"],
        ]
        write_table(self.campaign / "ASSETS.md", "ASSETS", ASSET_COLUMNS, rows)
        data = evaluate(self.campaign, "enforce")
        self.assertFalse(any("pendientes sin motivo" in item for item in data["blockers"]), data)

    def test_harness_block_is_not_reopened_by_recon_gate(self) -> None:
        make_campaign(self.campaign, phase="F2", status="BLOCKED")
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        (self.campaign / "STATE.md").write_text(
            state.replace("NEXT:", "BLOCKERS: BUDGET:CAMPAÑA (tokens 1/1)\nNEXT:"),
            encoding="utf-8",
        )
        facts = (self.campaign / "FACTS.md").read_text(encoding="utf-8")
        (self.campaign / "FACTS.md").write_text(
            facts.replace("VER: OpenSSH 8.9p1; CVE-2023-48795", "ssh detectado"),
            encoding="utf-8",
        )
        proc = self.run_gate("--write-review")
        self.assertEqual(proc.returncode, 11)
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("PHASE: F2", state)
        review = (self.campaign / "logs" / "RECON_REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("BLOCKED actual es del harness", review)

    def test_legacy_campaign_without_ledger_is_not_applicable(self) -> None:
        make_campaign(self.campaign)
        (self.campaign / "ASSETS.md").unlink()
        data = evaluate(self.campaign, "enforce")
        self.assertFalse(data["applicable"])
        proc = self.run_gate()
        self.assertEqual(proc.returncode, 0)

    def test_warn_mode_reports_without_reverting_state(self) -> None:
        make_campaign(self.campaign, phase="F3")
        make_minimal_f1(self.campaign)
        (self.campaign / "notes" / "nmap-top1000.txt").unlink()
        data = evaluate(self.campaign, "warn")
        self.assertTrue(data["blockers"])
        proc = subprocess.run(
            [sys.executable, str(GATE), str(self.campaign), "--mode", "warn", "--write-review"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 11)
        self.assertIn("PHASE: F3", (self.campaign / "STATE.md").read_text(encoding="utf-8"))
        self.assertTrue((self.campaign / "logs" / "RECON_REVIEW.md").exists())

    def test_summary_is_always_zero(self) -> None:
        make_campaign(self.campaign, phase="F1")
        make_minimal_f1(self.campaign)
        (self.campaign / "notes" / "nmap-top1000.txt").unlink()
        proc = self.run_gate("--summary")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Gate:", proc.stdout)
        self.assertIn("Activos:", proc.stdout)


if __name__ == "__main__":
    unittest.main()
