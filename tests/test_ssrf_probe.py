#!/usr/bin/env python3
"""Tests for tools/ssrf-probe and the internal target catalog."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.machinery import SourceFileLoader
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "ssrf-probe"
CATALOG = REPO / "framework" / "recon" / "ssrf-targets.tsv"
TOKEN = "tok-" + "Local-12345"
SECRET_KEY = "aws-secret-" + "local-77"


def load_tool():
    loader = SourceFileLoader("talos_ssrf_probe", str(TOOL))
    spec = importlib.util.spec_from_loader("talos_ssrf_probe", loader)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Handler(BaseHTTPRequestHandler):
    seen_targets: list[str] = []
    seen_payloads: list[dict] = []

    def log_message(self, fmt, *args) -> None:  # noqa: A003
        pass

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/fetch":
            self._send(404, b'{"error":"not found"}')
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            payload = {}
        target = str(payload.get("url", ""))
        self.seen_targets.append(target)
        self.seen_payloads.append(payload)
        if "/metadata" in target:
            body = json.dumps(
                {
                    "access_token": TOKEN,
                    "SecretAccessKey": SECRET_KEY,
                    "ok": True,
                }
            ).encode()
            self._send(200, body)
        else:
            self._send(404, b'{"error":"not found"}')


class SsrfProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        self.campaign.mkdir()
        (self.campaign / "TARGET.md").write_text(
            "- IP: 127.0.0.1\n- ALLOWED_IPS: 127.0.0.1\n", encoding="utf-8"
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]
        self.via = f"http://127.0.0.1:{self.port}/fetch"
        Handler.seen_targets = []
        Handler.seen_payloads = []
        self.catalog = self.root / "targets.tsv"
        self.catalog.write_text(
            "local-token\tGET\t"
            f"http://127.0.0.1:{self.port}/metadata\t"
            '{"Metadata":"true"}\tloopback,token\n'
            "local-missing\tGET\t"
            f"http://127.0.0.1:{self.port}/missing\t-\tloopback\n"
            "external\tGET\thttp://192.0.2.77/secret\t-\texternal\n",
            encoding="utf-8",
        )

    def run_probe(self, *args: str):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            cwd=str(self.root),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_catalog_parses_real_internal_targets(self) -> None:
        tool = load_tool()
        entries, digest = tool.load_catalog(CATALOG)
        names = {entry["name"] for entry in entries}
        for name in (
            "aws-imds-v1-roles",
            "azure-imds-token",
            "gcp-metadata-token",
            "k8s-api-version",
            "loopback-root",
        ):
            self.assertIn(name, names)
        self.assertEqual(len(digest), 64)
        self.assertTrue(tool.internal_target("http://169.254.169.254/latest/")[0])
        self.assertFalse(tool.internal_target("http://192.0.2.77/")[0])
        self.assertNotIn("Local-12345", tool.redact_text(json.dumps({"token": TOKEN})))

    def test_probe_redacts_token_marks_outliers_and_skips_external(self) -> None:
        out = self.campaign / "notes" / "ssrf-evidence.json"
        proc = self.run_probe(
            "--via",
            self.via,
            "--body-template",
            '{"url":"{url}","method":"{method}","headers":{headers}}',
            "--encoding",
            "json",
            "--header",
            "Content-Type: application/json",
            "--targets",
            str(self.catalog),
            "--campaign",
            str(self.campaign),
            "--out",
            str(out),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        record = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(record["counts"]["total"], 3)
        self.assertEqual(record["counts"]["probed"], 2)
        self.assertEqual(record["counts"]["skipped"], 1)
        self.assertEqual(record["outliers"], ["local-token"])
        by_name = {item["name"]: item for item in record["results"]}
        self.assertEqual(by_name["local-token"]["verdict"], "OUTLIER")
        self.assertEqual(by_name["local-missing"]["verdict"], "SAME")
        self.assertEqual(by_name["external"]["verdict"], "SKIPPED")
        self.assertEqual(by_name["local-token"]["response"]["status"], 200)
        self.assertEqual(by_name["local-token"]["response"]["bytes"], len(
            json.dumps(
                {
                    "access_token": TOKEN,
                    "SecretAccessKey": SECRET_KEY,
                    "ok": True,
                }
            ).encode()
        ))
        self.assertEqual(len(by_name["local-token"]["response"]["sha256"]), 64)
        self.assertIn("***REDACTED***", by_name["local-token"]["response"]["preview"])
        self.assertNotIn("192.0.2.77", " ".join(Handler.seen_targets))
        payload = next(
            item
            for item in Handler.seen_payloads
            if str(item.get("url", "")).endswith("/metadata")
        )
        self.assertEqual(payload.get("method"), "GET")
        self.assertEqual(payload.get("headers"), {"Metadata": "true"})
        self.assertNotIn(TOKEN, proc.stdout)
        self.assertNotIn(SECRET_KEY, proc.stdout)
        self.assertNotIn(TOKEN, out.read_text(encoding="utf-8"))
        for path in self.campaign.rglob("*"):
            if path.is_file():
                self.assertNotIn(TOKEN, path.read_text(encoding="utf-8", errors="ignore"))
                self.assertNotIn(SECRET_KEY, path.read_text(encoding="utf-8", errors="ignore"))

    def test_via_out_of_scope_returns_four_and_queries_nothing(self) -> None:
        proc = self.run_probe(
            "--via",
            "http://192.0.2.77/fetch",
            "--body-template",
            '{"url":"{url}"}',
            "--targets",
            str(self.catalog),
            "--campaign",
            str(self.campaign),
            "--out",
            str(self.campaign / "notes" / "blocked.json"),
        )
        self.assertEqual(proc.returncode, 4, proc.stderr + proc.stdout)
        self.assertEqual(Handler.seen_targets, [])
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["scope_blocked"])


if __name__ == "__main__":
    unittest.main()
