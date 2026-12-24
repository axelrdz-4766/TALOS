#!/usr/bin/env python3
"""Test for tools/edge-probe.sh against a local mock HTTP server."""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "tools" / "edge-probe.sh"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401 - silencia el servidor de prueba
        return

    def do_GET(self) -> None:  # noqa: N802 - nombre impuesto por http.server
        if self.path == "/status":
            body = b'{"service":"edge","upstreams":[{"host":"hidden.example"}]}'
            ctype = "application/json"
        else:
            body = b"<!doctype html><title>spa catch-all</title>"
            ctype = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EdgeProbeTests(unittest.TestCase):
    def test_status_is_outlier_against_spa_baseline(self) -> None:
        if not shutil.which("curl"):
            self.skipTest("curl no está instalado")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            env = {**os.environ, "EDGE_PROBE_TIMEOUT": "2"}
            proc = subprocess.run(
                ["bash", str(TOOL), base],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        status_line = next((line for line in proc.stdout.splitlines() if line.startswith("/status ")), "")
        self.assertIn("OUTLIER", status_line, proc.stdout)
        self.assertIn("application/json", status_line, proc.stdout)
        self.assertIn("=== END EDGE PROBE ===", proc.stdout)
        same_line = next((line for line in proc.stdout.splitlines() if line.startswith("/server-status ")), "")
        self.assertIn("SAME", same_line, proc.stdout)


if __name__ == "__main__":
    unittest.main()
