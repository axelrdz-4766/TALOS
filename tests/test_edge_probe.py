#!/usr/bin/env python3
"""Tests for tools/edge-probe against local mock HTTP servers."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "edge-probe.sh"
REAL_TOOL = REPO / "tools" / "edge-probe"
SCRIPTS = REPO / "scripts"
import sys  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
from edge_catalog import parse_catalog  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401 - silencia el servidor de prueba
        return

    def reply(self, body: bytes, ctype: str = "text/html", status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - nombre impuesto por http.server
        if self.path == "/status":
            body = b'{"service":"edge","upstreams":[{"host":"hidden.example"}]}'
            self.reply(body, "application/json")
        elif self.path == "/vhost":
            host = self.headers.get("Host", "")
            self.reply(f"vhost-seen: {host}".encode(), "text/plain")
        else:
            self.reply(b"<!doctype html><title>spa catch-all</title>")

    def do_POST(self) -> None:  # noqa: N802 - nombre impuesto por http.server
        if self.path != "/api/validate":
            self.reply(b"not found", "text/plain", 404)
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self.reply(b'{"ok":false}', "application/json", 400)
            return
        internal = urlsplit(str(payload.get("url", "")))
        if internal.path == "/status":
            body = json.dumps(
                {
                    "fetched_status": 200,
                    "preview": '{"upstreams":[{"host":"hidden.example"}]}',
                }
            ).encode()
        else:
            body = json.dumps(
                {"fetched_status": 404, "preview": "not found"}
            ).encode()
        self.reply(body, "application/json")


class EdgeProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def run_probe(self, *args: str) -> subprocess.CompletedProcess[str]:
        if not shutil.which("curl"):
            self.skipTest("curl no está instalado")
        env = {**os.environ, "EDGE_PROBE_TIMEOUT": "2"}
        return subprocess.run(
            ["bash", str(TOOL), self.base, *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=self.work,
            timeout=60,
        )

    def read_record(self, artifact_dir: Path) -> dict:
        return json.loads((artifact_dir / "record.json").read_text(encoding="utf-8"))

    def test_status_is_outlier_against_spa_baseline(self) -> None:
        artifact = self.work / "direct-artifacts"
        proc = self.run_probe("--artifact-dir", str(artifact))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        status_line = next(
            (line for line in proc.stdout.splitlines() if line.startswith("/status ")),
            "",
        )
        self.assertIn("OUTLIER", status_line, proc.stdout)
        self.assertIn("application/json", status_line, proc.stdout)
        self.assertIn("=== END EDGE PROBE ===", proc.stdout)
        same_line = next(
            (line for line in proc.stdout.splitlines() if line.startswith("/server-status ")),
            "",
        )
        self.assertIn("SAME", same_line, proc.stdout)

        record = self.read_record(artifact)
        catalog = parse_catalog()
        self.assertEqual(record["kind"], "talos-edge-probe")
        self.assertEqual(record["mode"], "direct")
        self.assertEqual(record["catalog"]["hash"], catalog["hash"])
        self.assertEqual(record["catalog"]["version"], catalog["version"])
        self.assertEqual(record["base"], self.base)
        self.assertIn("hidden.example", record["vhost_candidates"])
        self.assertTrue((artifact / "000-baseline.body").is_file())

    def test_via_ssrf_replays_catalog_and_registers_template(self) -> None:
        artifact = self.work / "via-artifacts"
        registry = self.work / "logs" / "recon" / "ssrf.jsonl"
        proc = self.run_probe(
            "--artifact-dir",
            str(artifact),
            "--via",
            f"{self.base}/api/validate",
            "--via-body",
            '{"url":"{url}","format":"csv"}',
            "--via-header",
            "Content-Type: application/json",
            "--register-ssrf",
            str(registry),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        status_line = next(
            (line for line in proc.stdout.splitlines() if line.startswith("/status ")),
            "",
        )
        self.assertIn("OUTLIER", status_line, proc.stdout)
        record = self.read_record(artifact)
        self.assertEqual(record["mode"], "via")
        self.assertEqual(record["via"]["endpoint"], f"{self.base}/api/validate")
        self.assertEqual(record["via"]["method"], "POST")
        self.assertEqual(record["via"]["encoding"], "json")
        self.assertIn("hidden.example", record["vhost_candidates"])
        self.assertEqual(record["baseline"]["status"], 200)

        rows = [json.loads(line) for line in registry.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "talos-ssrf-template")
        self.assertEqual(rows[0]["via"]["endpoint"], f"{self.base}/api/validate")
        self.assertEqual(rows[0]["catalog"]["hash"], record["catalog"]["hash"])

    def test_vhost_header_and_json_output_path(self) -> None:
        catalog = self.work / "custom.tsv"
        catalog.write_text(
            "# version: test\nGET\t/vhost\ttest\tHost header\n", encoding="utf-8"
        )
        artifact = self.work / "vhost-artifacts"
        json_path = self.work / "custom-record.json"
        proc = self.run_probe(
            "--artifact-dir",
            str(artifact),
            "--catalog",
            str(catalog),
            "--vhost",
            "test.lab",
            "--json",
            str(json_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        record = json.loads(json_path.read_text(encoding="utf-8"))
        probe = record["probes"][0]
        self.assertIn("vhost-seen: test.lab", probe["preview"])
        self.assertTrue((artifact / "000-baseline.body").is_file())


if __name__ == "__main__":
    unittest.main()
