#!/usr/bin/env python3
"""Tests for decoy_guard.py and its digest/proof_gate integrations."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
TOOLS = REPO / "tools"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(TOOLS))

import decoy_guard  # noqa: E402
import context_digest  # noqa: E402
from campaign_lib import FACT_COLUMNS, read_table, render_table  # noqa: E402
from proof_gate import evaluate as proof_evaluate  # noqa: E402
from scope import in_scope_ip, target_info  # noqa: E402
from taloslab import http as lab_http  # noqa: E402


def _sample(path: str, body: str, origin: str = "http://box:80", status: int = 200, **extra):
    item = {
        "url": origin + path,
        "path": path,
        "status": status,
        "body": body,
        "evidence_id": extra.pop("evidence_id", "E-0001"),
        "host": "box:80",
        "origin": origin,
    }
    item.update(extra)
    return item


class DecoyGuardPureTests(unittest.TestCase):
    def test_catch_all_reflection_threshold_and_negative(self) -> None:
        samples = [
            _sample(
                f"/path-{i}",
                f'<html><h1>Inicio</h1><script>var r="/path-{i}";</script>'
                "<p>contenido general</p></html>",
                evidence_id=f"E-{i:04d}",
            )
            for i in range(9)
        ]
        alerts = decoy_guard.detect_catch_all(samples)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["kind"], "catch_all_200")
        self.assertGreaterEqual(alerts[0]["path_count"], 8)
        distinct = [
            _sample(f"/real-{i}", f"<html><p>contenido único {i} {i * 17}</p></html>")
            for i in range(9)
        ]
        self.assertEqual(decoy_guard.detect_catch_all(distinct), [])
        five = samples[:5]
        self.assertEqual(decoy_guard.detect_catch_all(five), [])
        self.assertEqual(len(decoy_guard.detect_catch_all(five, min_paths=5)), 1)

    def test_tarpit_cases(self) -> None:
        increasing = [
            {"elapsed_ms": value, "origin": "http://box", "path": "/x", "evidence_id": f"E-{i:04d}"}
            for i, value in enumerate([100, 120, 400, 450, 1700, 1900], 1)
        ]
        alerts = decoy_guard.detect_tarpit({"k": increasing})
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["kind"], "tarpit_suspected")
        flat = [
            {"elapsed_ms": value, "origin": "http://box", "path": "/x"}
            for value in [120, 110, 130, 115, 125, 118]
        ]
        self.assertEqual(decoy_guard.detect_tarpit({"k": flat}), [])
        moderate = [
            {"elapsed_ms": value, "origin": "http://box", "path": "/x"}
            for value in [100, 110, 150, 160, 200, 210]
        ]
        self.assertEqual(decoy_guard.detect_tarpit({"k": moderate}), [])

    def test_server_flip_cases(self) -> None:
        samples = [
            _sample("/x", "a", headers={"server": token}, evidence_id=f"E-{i:04d}")
            for i, token in enumerate(
                ["nginx", "apache", "caddy", "nginx", "apache", "caddy"], 1
            )
        ]
        self.assertEqual(len(decoy_guard.detect_server_flip(samples)), 1)
        two = [
            _sample("/x", "a", headers={"server": token})
            for token in ["nginx", "Apache", "nginx", "Apache", "nginx", "Apache"]
        ]
        self.assertEqual(decoy_guard.detect_server_flip(two), [])
        versions = [
            _sample("/x", "a", headers={"server": token})
            for token in [
                "nginx/1.24.0",
                "nginx/1.24.1",
                "nginx/1.24.0",
                "nginx/1.24.1",
                "nginx/1.24.0",
                "nginx/1.24.1",
            ]
        ]
        self.assertEqual(decoy_guard.detect_server_flip(versions), [])

    def test_generic_cred_facts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            campaign.mkdir()
            (campaign / "notes").mkdir()
            (campaign / "notes" / "login_ok.txt").write_text("success\n", encoding="utf-8")
            (campaign / "FACTS.md").write_text(
                "# FACTS\n\n"
                + render_table(
                    FACT_COLUMNS,
                    [
                        ["F-001", "VERIFIED", "login exitoso con credenciales admin", "cmd", "notes/login_ok.txt", "2026-01-01", "—"],
                        ["F-002", "VERIFIED", "puerto 22 abierto", "cmd", "notes/login_ok.txt", "2026-01-01", "—"],
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
            alerts = decoy_guard.detect_generic_cred_facts(campaign)
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["kind"], "generic_success_only")
            self.assertIn("F-001", alerts[0]["fact_ids"])
            (campaign / "notes" / "login_ok.txt").write_text(
                "success\ncontrol_negativo: 401 vs autenticado 200 con username=admin\n",
                encoding="utf-8",
            )
            self.assertEqual(decoy_guard.detect_generic_cred_facts(campaign), [])


class DecoyGuardIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(SCRIPTS / "new-target.sh"), "127.0.0.1", "decoybox"],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "decoybox"

    def _serve(self) -> tuple[ThreadingHTTPServer, str]:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path.startswith("/catch/"):
                    body = (
                        '<html><h1>Inicio</h1><script>var r="'
                        + self.path
                        + '";</script><p>contenido general de la app</p></html>'
                    ).encode()
                else:
                    body = (
                        f"<html><p>contenido real {self.path} {hash(self.path)}</p></html>"
                    ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "nginx/1.24.0")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    def test_e1_real_catch_all_digest_and_invalid_bundle(self) -> None:
        self.assertTrue(
            in_scope_ip("127.0.0.1", target_info(self.campaign)),
            target_info(self.campaign),
        )
        _server, base = self._serve()
        for index in range(1, 11):
            result = lab_http.request(
                "GET", f"{base}/catch/ruta{index}", campaign=self.campaign,
                record=True, tag="catch",
            )
            self.assertTrue(result["ok"], result)
        for index in range(1, 3):
            result = lab_http.request(
                "GET", f"{base}/real/{index}", campaign=self.campaign,
                record=True, tag="real",
            )
            self.assertTrue(result["ok"], result)
        bad = self.campaign / "notes" / "evidence" / "E-999"
        bad.mkdir(parents=True)
        (bad / "record.json").write_text("{esto no es json", encoding="utf-8")
        result = decoy_guard.evaluate(self.campaign)
        self.assertGreaterEqual(result["checked_bundles"], 12)
        kinds = [alert["kind"] for alert in result["alerts"]]
        self.assertIn("catch_all_200", kinds)
        digest = context_digest.build(self.campaign)
        self.assertIn("## ALERTAS ANTI-SEÑUELO / FAKE WINS", digest)
        self.assertIn("catch_all_200", digest)
        (self.campaign / "logs" / "DECOY_ALERTS.json").unlink()
        digest2 = context_digest.build(self.campaign)
        self.assertNotIn("## ALERTAS ANTI-SEÑUELO / FAKE WINS", digest2)

    def test_proof_gate_strict_decoy_block_opt_in(self) -> None:
        _server, base = self._serve()
        for index in range(1, 10):
            result = lab_http.request(
                "GET", f"{base}/catch/ruta{index}", campaign=self.campaign,
                record=True, tag="catch",
            )
            self.assertTrue(result["ok"], result)
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        (self.campaign / "STATE.md").write_text(
            state.replace("PHASE: F1", "PHASE: F9")
            .replace("FOOTHOLD: no", "FOOTHOLD: yes")
            .replace("STATUS: RUNNING", "STATUS: DONE"),
            encoding="utf-8",
        )
        (self.campaign / "notes" / "foothold.txt").write_text("uid=1000(www-data)\n", encoding="utf-8")
        (self.campaign / "notes" / "root.txt").write_text("uid=0(root)\n", encoding="utf-8")
        (self.campaign / "notes" / "scan.py").write_text("print('scan')\n", encoding="utf-8")
        (self.campaign / "loot").mkdir(exist_ok=True)
        (self.campaign / "loot" / "user.txt").write_text("flag-user-local\n", encoding="utf-8")
        (self.campaign / "loot" / "root.txt").write_text("flag-root-local\n", encoding="utf-8")
        header, rows = read_table(self.campaign / "FACTS.md")
        rows.append(["F-002", "VERIFIED", "foothold PROOF: efecto=uid=1000; check=id; acceso=shell", "cmd", "notes/foothold.txt", "2026-01-01", "—"])
        rows.append(["F-003", "VERIFIED", "root PROOF: efecto=uid=0; check=id", "cmd", "notes/root.txt", "2026-01-01", "—"])
        rows.append(["F-004", "VERIFIED", "endpoint admin PROOF: efecto=diferencial; check=control", "cmd", "notes/evidence/E-0001/record.json; notes/scan.py", "2026-01-01", "—"])
        (self.campaign / "FACTS.md").write_text(render_table(header, rows) + "\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"TALOS_DECOY_STRICT_BLOCK": "0"}, clear=False):
            baseline = proof_evaluate(self.campaign, "strict")
        self.assertFalse(any("anti-decoy" in item for item in baseline["blockers"]), baseline["blockers"])
        with mock.patch.dict(os.environ, {"TALOS_DECOY_STRICT_BLOCK": "1"}, clear=False):
            blocked = proof_evaluate(self.campaign, "strict")
            self.assertTrue(
                any("anti-decoy" in item for item in blocked["blockers"]),
                blocked["blockers"],
            )
            enforce = proof_evaluate(self.campaign, "enforce")
            self.assertFalse(any("anti-decoy" in item for item in enforce["blockers"]))


if __name__ == "__main__":
    unittest.main()
