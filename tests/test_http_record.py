#!/usr/bin/env python3
"""Tests for tools/http-record and scripts/evidence.py."""
from __future__ import annotations

import hashlib
import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "http-record"
EVIDENCE = REPO / "scripts" / "evidence.py"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401
        return

    def reply(self, body: bytes, ctype: str, status: int = 200, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Test", "yes")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        request_body = self.rfile.read(length)
        if self.path == "/binary":
            self.reply(b"\x00\x01\xfe\xff", "application/octet-stream")
            return
        if self.path == "/redirect":
            self.reply(b"redirect", "text/plain", 302, {"Location": "/api"})
            return
        if self.path == "/api" or self.path.startswith("/api?"):
            payload = {
                "method": self.command,
                "host": self.headers.get("Host", ""),
                "authorization": self.headers.get("Authorization", ""),
                "content_type": self.headers.get("Content-Type", ""),
                "body": request_body.decode("utf-8", errors="replace"),
                "token": "test-token-value",
            }
            self.reply(json.dumps(payload).encode(), "application/json")
            return
        self.reply(b"not found", "text/plain", 404)

    def do_GET(self) -> None:  # noqa: N802
        self.handle_any()

    def do_POST(self) -> None:  # noqa: N802
        self.handle_any()


class HttpRecordTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name) / "campaign"
        self.work.mkdir()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def run_record(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [str(TOOL), *args],
            cwd=self.work,
            capture_output=True,
            timeout=60,
        )

    def run_evidence(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(EVIDENCE), *args],
            cwd=self.work,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def first_record(self) -> tuple[Path, dict]:
        record_dir = self.work / "notes" / "evidence" / "E-0001"
        record = json.loads((record_dir / "record.json").read_text(encoding="utf-8"))
        return record_dir, record

    def test_post_json_creates_verifiable_har_bundle(self) -> None:
        proc = self.run_record(
            "--url",
            f"http://vhost.test:{self.port}/api",
            "--resolve",
            f"vhost.test:{self.port}:127.0.0.1",
            "--method",
            "POST",
            "--header",
            "Content-Type: application/json",
            "--header",
            "Authorization: Bearer test-token",
            "--header",
            "X-Extra: yes",
            "--data",
            '{"hello":"world"}',
            "--tag",
            "ssrf",
            "--note",
            "POST de prueba",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        body = json.loads(proc.stdout)
        self.assertEqual(body["method"], "POST")
        self.assertEqual(body["host"], f"vhost.test:{self.port}")
        self.assertEqual(body["body"], '{"hello":"world"}')
        self.assertEqual(body["content_type"], "application/json")

        record_dir, record = self.first_record()
        log = record["log"]
        self.assertEqual(log["version"], "1.2")
        entry = log["entries"][0]
        self.assertEqual(entry["request"]["method"], "POST")
        self.assertEqual(entry["request"]["url"], f"http://vhost.test:{self.port}/api")
        self.assertEqual(entry["request"]["postData"]["text"], '{"hello":"world"}')
        request_headers = {h["name"].lower(): h["value"] for h in entry["request"]["headers"]}
        self.assertEqual(request_headers["host"], f"vhost.test:{self.port}")
        self.assertEqual(request_headers["authorization"], "Bearer test-token")
        self.assertIn("x-extra", request_headers)
        self.assertEqual(entry["response"]["status"], 200)
        self.assertEqual(
            json.loads(entry["response"]["content"]["text"])["host"],
            f"vhost.test:{self.port}",
        )
        talos = entry["_talos"]
        self.assertEqual(talos["id"], "E-0001")
        self.assertEqual(talos["tag"], "ssrf")
        self.assertEqual(talos["catalog"], None)
        for relative in talos["artifacts"].values():
            self.assertTrue((record_dir / relative).is_file(), relative)
        expected = hashlib.sha256((record_dir / "response.body").read_bytes()).hexdigest()
        self.assertEqual(talos["hashes"]["response_body"], expected)
        self.assertEqual(
            (record_dir / "request.body").read_bytes(), b'{"hello":"world"}'
        )
        self.assertIn("POST /api HTTP/1.1", (record_dir / "request.trace").read_text())

        verify = self.run_evidence("verify")
        self.assertEqual(verify.returncode, 0, verify.stderr + verify.stdout)
        self.assertIn("OK", verify.stdout)
        index = self.run_evidence("index")
        self.assertEqual(index.returncode, 0, index.stderr)
        table = (self.work / "EVIDENCE.md").read_text(encoding="utf-8")
        self.assertIn("| E-0001 |", table)
        self.assertIn("POST", table)

    def test_tampered_body_fails_verify(self) -> None:
        proc = self.run_record("--url", f"{self.base}/api")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        record_dir, _ = self.first_record()
        with (record_dir / "response.body").open("ab") as handle:
            handle.write(b"tamper")
        verify = self.run_evidence("verify")
        self.assertEqual(verify.returncode, 1)
        self.assertIn("hash distinto", verify.stderr)

    def test_redirect_is_not_followed(self) -> None:
        proc = self.run_record("--url", f"{self.base}/redirect")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertEqual(proc.stdout, b"redirect")
        _, record = self.first_record()
        entry = record["log"]["entries"][0]
        self.assertEqual(entry["response"]["status"], 302)
        self.assertEqual(entry["response"]["redirectURL"], "/api")

    def test_binary_body_is_preserved_and_not_inlined(self) -> None:
        proc = self.run_record("--url", f"{self.base}/binary")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertEqual(proc.stdout, b"\x00\x01\xfe\xff")
        record_dir, record = self.first_record()
        entry = record["log"]["entries"][0]
        self.assertEqual((record_dir / "response.body").read_bytes(), b"\x00\x01\xfe\xff")
        self.assertNotIn("text", entry["response"]["content"])
        self.assertEqual(
            entry["_talos"]["hashes"]["response_body"],
            hashlib.sha256(b"\x00\x01\xfe\xff").hexdigest(),
        )

    def test_missing_endpoint_still_records_attempt(self) -> None:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        proc = self.run_record(
            "--url", f"http://127.0.0.1:{port}/never", "--timeout", "1"
        )
        self.assertNotEqual(proc.returncode, 0)
        _, record = self.first_record()
        entry = record["log"]["entries"][0]
        self.assertNotEqual(entry["_talos"]["curl_rc"], 0)
        self.assertEqual(entry["response"]["status"], 0)

    def test_export_har_redacts_headers_and_tokens(self) -> None:
        proc = self.run_record(
            "--url",
            f"{self.base}/api?token=query-secret",
            "--header",
            "Authorization: Bearer header-secret",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        out = self.work / "redacted.har"
        export = self.run_evidence("export-har", "--out", str(out), "--redact")
        self.assertEqual(export.returncode, 0, export.stderr)
        har = json.loads(out.read_text(encoding="utf-8"))
        entry = har["log"]["entries"][0]
        headers = {h["name"].lower(): h["value"] for h in entry["request"]["headers"]}
        self.assertEqual(headers["authorization"], "<redacted>")
        self.assertNotIn("query-secret", entry["request"]["url"])
        self.assertIn("token=%3Credacted%3E", entry["request"]["url"])
        # The raw artifact remains exact; sharing uses the redacted export.
        record_dir, _ = self.first_record()
        self.assertIn(
            "Bearer header-secret",
            (record_dir / "request.trace").read_text(encoding="utf-8"),
        )
        self.assertNotIn("test-token-value", entry["response"]["content"]["text"])
        self.assertIn("<redacted>", entry["response"]["content"]["text"])
        self.assertIn(
            "test-token-value",
            (record_dir / "response.body").read_text(encoding="utf-8"),
        )

    def test_vhost_header_and_data_file(self) -> None:
        data_file = self.work / "payload.bin"
        data_file.write_bytes(b"\x00data-bytes\xff")
        proc = self.run_record(
            "--url",
            f"{self.base}/api",
            "--vhost",
            "vhost.test",
            "--data-file",
            str(data_file),
            "--header",
            "Content-Type: application/octet-stream",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["host"], "vhost.test")
        self.assertEqual(payload["body"], "\u0000data-bytes\ufffd")
        record_dir, record = self.first_record()
        entry = record["log"]["entries"][0]
        self.assertEqual((record_dir / "request.body").read_bytes(), b"\x00data-bytes\xff")
        self.assertEqual(entry["_talos"]["vhost"], "vhost.test")
        self.assertNotIn("text", entry["request"]["postData"])


if __name__ == "__main__":
    unittest.main()
