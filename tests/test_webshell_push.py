#!/usr/bin/env python3
"""Tests for tools/webshell-push (upload, differential verify, cleanup)."""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.machinery import SourceFileLoader
from pathlib import Path
from urllib.parse import parse_qs

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "webshell-push"


def load_tool():
    loader = SourceFileLoader("talos_webshell_push", str(TOOL))
    spec = importlib.util.spec_from_loader("talos_webshell_push", loader)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def extract_token(content: bytes) -> str:
    for pattern in (
        rb"\$t = '([^']+)'",
        rb'String t = "([^"]+)"',
        rb'string t = "([^"]+)"',
    ):
        match = re.search(pattern, content)
        if match:
            return match.group(1).decode()
    return ""


class Handler(BaseHTTPRequestHandler):
    files: dict[str, bytes] = {}
    uploads: list[tuple[str, bytes]] = []
    forms: list[dict[str, str]] = []

    def log_message(self, fmt, *args) -> None:  # noqa: A003
        pass

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length)
        if self.path == "/uploads/" and self.headers.get(
            "Content-Type", ""
        ).startswith("multipart/form-data"):
            boundary = self.headers.get("Content-Type", "").split("boundary=", 1)[1]
            boundary = boundary.strip().strip('"')
            for part in body.split(b"--" + boundary.encode()):
                if b'filename="' not in part:
                    continue
                header, _, data = part.partition(b"\r\n\r\n")
                match = re.search(rb'filename="([^"]+)"', header)
                if not match:
                    continue
                name = match.group(1).decode()
                data = data.rstrip(b"\r\n")
                self.files[name] = data
                self.uploads.append((name, data))
            self._send(201, b'{"ok":true}')
            return
        if self.path.startswith("/uploads/"):
            name = self.path.rsplit("/", 1)[-1]
            if name not in self.files:
                self._send(404, b"not found")
                return
            form = {
                key: values[-1]
                for key, values in parse_qs(body.decode("utf-8")).items()
                if values
            }
            self.forms.append(form)
            if form.get("d") is not None:
                self.files.pop(name, None)
                self._send(200, b"TALOS:DELETED")
                return
            if form.get("t") == extract_token(self.files[name]):
                command = form.get("c", "")
                self._send(200, ("TALOS:fake-" + command).encode())
            else:
                self._send(200, b"")
            return
        self._send(404, b"not found")

    def do_PUT(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length)
        if self.path.startswith("/uploads/"):
            name = self.path.rsplit("/", 1)[-1]
            self.files[name] = body
            self.uploads.append((name, body))
            self._send(201, b'{"ok":true}')
            return
        self._send(404, b"not found")


class WebShellPushTests(unittest.TestCase):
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
        Handler.files = {}
        Handler.uploads = []
        Handler.forms = []
        self.upload_url = f"http://127.0.0.1:{self.port}/uploads/"
        self.token_file = self.campaign / "loot" / "secrets" / "webshell.token"
        self.out = self.campaign / "notes" / "webshell.json"

    def run_tool(self, *args: str):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            cwd=str(self.root),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_templates_contain_token_and_marker(self) -> None:
        tool = load_tool()
        token = "token" + "12345"
        for kind in ("php", "jsp", "aspx"):
            content = tool.render_shell(kind, token)
            self.assertIn(token, content)
            self.assertIn("TALOS:", content)
            self.assertIn("DELETED", content)

    def test_upload_verify_cleanup_and_secret_redaction(self) -> None:
        proc = self.run_tool(
            "--kind",
            "php",
            "--upload-url",
            self.upload_url,
            "--field",
            "file",
            "--method",
            "POST",
            "--remote-name",
            "shell.php",
            "--token-file",
            str(self.token_file),
            "--verify-cmd",
            "whoami",
            "--cleanup",
            "--campaign",
            str(self.campaign),
            "--out",
            str(self.out),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        result = json.loads(proc.stdout)
        self.assertTrue(result["ok"])
        self.assertTrue(result["uploaded"])
        self.assertTrue(result["verified"])
        self.assertTrue(result["cleanup"]["ok"])
        token = self.token_file.read_text(encoding="utf-8").strip()
        self.assertTrue(token)
        self.assertEqual(self.token_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(Handler.uploads), 1)
        self.assertEqual(Handler.uploads[0][0], "shell.php")
        self.assertIn(token.encode(), Handler.uploads[0][1])
        self.assertNotIn("shell.php", Handler.files)
        self.assertNotIn(token, proc.stdout)
        self.assertNotIn(token, proc.stderr)
        output_text = self.out.read_text(encoding="utf-8")
        self.assertNotIn(token, output_text)
        self.assertIn("d=1", result["cleanup_command"])
        self.assertIn(str(self.token_file), result["cleanup_command"])
        self.assertNotIn(token, result["cleanup_command"])
        forms = Handler.forms
        self.assertTrue(
            any(
                form.get("t") == token
                and form.get("c") == "whoami"
                and "d" not in form
                for form in forms
            )
        )
        self.assertTrue(
            any(
                form.get("t") != token
                and form.get("c") == "whoami"
                for form in forms
            )
        )
        self.assertTrue(any(form.get("d") == "1" and form.get("t") == token for form in forms))
        for path in self.campaign.rglob("*"):
            if not path.is_file() or path == self.token_file:
                continue
            self.assertNotIn(
                token, path.read_text(encoding="utf-8", errors="ignore")
            )

    def test_out_of_scope_upload_does_not_contact_target(self) -> None:
        proc = self.run_tool(
            "--kind",
            "php",
            "--upload-url",
            "http://192.0.2.77/uploads/",
            "--remote-name",
            "shell.php",
            "--token-file",
            str(self.token_file),
            "--campaign",
            str(self.campaign),
            "--out",
            str(self.campaign / "notes" / "blocked.json"),
        )
        self.assertEqual(proc.returncode, 4, proc.stderr + proc.stdout)
        result = json.loads(proc.stdout)
        self.assertTrue(result["scope_blocked"])
        self.assertEqual(Handler.uploads, [])


if __name__ == "__main__":
    unittest.main()
