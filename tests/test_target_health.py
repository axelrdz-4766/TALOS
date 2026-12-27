#!/usr/bin/env python3
"""Tests for target_health.py probes and decision logic."""
from __future__ import annotations

import json
import os
import socket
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
sys.path.insert(0, str(SCRIPTS))

import target_health  # noqa: E402
from campaign_lib import ASSET_COLUMNS, render_table  # noqa: E402

SCRIPT = SCRIPTS / "target_health.py"


def make_campaign(root: Path, ports: list[str]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "STATE.md").write_text(
        "TARGET: 127.0.0.1\nSCHEMA: 3\nPHASE: F1\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )
    (root / "TARGET.md").write_text(
        "- IP: 127.0.0.1\n- ALLOWED_IPS: 127.0.0.1\n", encoding="utf-8"
    )
    rows = []
    for index, value in enumerate(ports, 1):
        rows.append(
            [
                f"A-{index:03d}",
                "port",
                value,
                "—",
                "F-001",
                "notes/x",
                "CUBIERTO",
                "F-001",
                "—",
            ]
        )
    (root / "ASSETS.md").write_text(
        "# ASSETS\n\n" + render_table(ASSET_COLUMNS, rows) + "\n", encoding="utf-8"
    )


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args) -> None:  # noqa: A003
        pass

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/503"):
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/429"):
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class TargetHealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        make_campaign(self.campaign, ["22/tcp", "80/tcp", "10.0.0.5:8080"])

    def test_parse_port_from_asset(self) -> None:
        self.assertEqual(target_health.parse_port_from_asset("22/tcp"), 22)
        self.assertEqual(target_health.parse_port_from_asset("80/tcp"), 80)
        self.assertEqual(
            target_health.parse_port_from_asset("10.0.0.5:8080"), 8080
        )
        self.assertEqual(target_health.parse_port_from_asset("ssh (22)"), 22)
        self.assertIsNone(target_health.parse_port_from_asset("sin puerto"))

    def test_probe_tcp_open_and_closed(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        self.addCleanup(listener.close)
        ok, elapsed = target_health.probe_tcp("127.0.0.1", port, timeout=1.0)
        self.assertTrue(ok)
        self.assertGreaterEqual(elapsed, 0)
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        ok_closed, _ = target_health.probe_tcp("127.0.0.1", closed_port, timeout=0.5)
        self.assertFalse(ok_closed)

    def test_http_scope_and_statuses(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        self.assertEqual(
            target_health.probe_http_status(base + "/", 2.0, campaign=self.campaign),
            (200, ""),
        )
        self.assertEqual(
            target_health.probe_http_status(base + "/503", 2.0, campaign=self.campaign),
            (503, "waf-or-unavailable"),
        )
        self.assertEqual(
            target_health.probe_http_status(base + "/429", 2.0, campaign=self.campaign),
            (429, "rate-limit"),
        )
        self.assertEqual(
            target_health.probe_http_status(
                "http://192.0.2.9/", 2.0, campaign=self.campaign
            ),
            (0, "out-of-scope"),
        )

    def test_evaluate_tcp_and_http_rules(self) -> None:
        with mock.patch.object(target_health, "probe_tcp", return_value=(False, 3.0)) as tcp:
            data = target_health.evaluate(self.campaign, max_ports=2)
            self.assertEqual(data["state"], "DEGRADED")
            self.assertFalse(data["ok"])
            self.assertTrue(data["reasons"])
            self.assertEqual(tcp.call_count, 2)
        with mock.patch.object(
            target_health, "probe_tcp", side_effect=[(True, 1.0), (False, 2.0)]
        ):
            data = target_health.evaluate(self.campaign, max_ports=2)
            self.assertEqual(data["state"], "HEALTHY")
        with mock.patch.object(
            target_health, "probe_tcp", side_effect=[(True, 1.0), (True, 1.0)]
        ), mock.patch.object(
            target_health, "probe_http_status", return_value=(503, "waf-or-unavailable")
        ):
            data = target_health.evaluate(
                self.campaign, http_url="http://127.0.0.1/", http_gate=False
            )
            self.assertEqual(data["state"], "HEALTHY")
        with mock.patch.object(
            target_health, "probe_tcp", return_value=(False, 3.0)
        ), mock.patch.object(
            target_health, "probe_http_status", return_value=(503, "waf-or-unavailable")
        ):
            data = target_health.evaluate(
                self.campaign, http_url="http://127.0.0.1/", http_gate=True
            )
            self.assertEqual(data["state"], "DEGRADED")

    def test_evaluate_unknown_without_ports(self) -> None:
        campaign2 = self.root / "box2"
        make_campaign(campaign2, [])
        with mock.patch.object(target_health, "probe_tcp") as tcp:
            data = target_health.evaluate(campaign2)
        self.assertEqual(data["state"], "UNKNOWN")
        tcp.assert_not_called()

    def test_cli_degrades_and_writes_state(self) -> None:
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        campaign2 = self.root / "box3"
        make_campaign(campaign2, [f"{port}/tcp"])
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "check", str(campaign2), "--timeout", "0.5"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["state"], "DEGRADED")
        health = json.loads(
            (campaign2 / "logs" / "TARGET_HEALTH.json").read_text(encoding="utf-8")
        )
        self.assertEqual(health["state"], "DEGRADED")


if __name__ == "__main__":
    unittest.main()
