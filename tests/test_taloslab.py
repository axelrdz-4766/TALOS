#!/usr/bin/env python3
"""Tests for the stdlib taloslab library (no Pi, no external network)."""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import py_compile
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)
from taloslab import codec, crypto, http, probe, scope, state  # noqa: E402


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
    intent = [
        [
            "I-001",
            "OPEN",
            "F-001",
            "probar algo",
            "curl http://127.0.0.1/",
            "respuesta observable",
            "no",
            "F1",
            "2026-01-01",
            "fam",
        ]
    ]
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, intent) + "\n",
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
        "- IP: 127.0.0.1\n- ALLOWED_IPS: 127.0.0.1\n", encoding="utf-8"
    )
    (root / "STATE.md").write_text(
        "TARGET: 127.0.0.1\nSCHEMA: 3\nPHASE: F1\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )


class _Handler(BaseHTTPRequestHandler):
    seen_paths: list[str] = []
    seen_bodies: list[bytes] = []
    seen_headers: list[dict] = []

    def log_message(self, fmt, *args) -> None:  # noqa: A003
        pass

    def _send(self, status: int, body: bytes, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "sess=lab")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self.seen_paths.append(self.path)
        if self.path.startswith("/redir"):
            self._send(302, b"", {"Location": "http://192.0.2.123/"})
            return
        if self.path.startswith("/file"):
            self._send(200, b"binario-de-prueba")
            return
        self._send(200, b"hola-desde-servidor")

    def do_POST(self) -> None:  # noqa: N802
        self.seen_paths.append(self.path)
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length)
        self.seen_bodies.append(body)
        self.seen_headers.append({k: v for k, v in self.headers.items()})
        self._send(200, f"len={len(body)}".encode("ascii"))


class TaloslabTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        make_campaign(self.campaign)
        _Handler.seen_paths = []
        _Handler.seen_bodies = []
        _Handler.seen_headers = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def test_package_compiles(self) -> None:
        for path in (REPO / "tools" / "taloslab").glob("*.py"):
            py_compile.compile(str(path), doraise=True)

    def test_crypto_matches_hashlib(self) -> None:
        for message in (
            b"",
            b"abc",
            b"a" * 55,
            b"b" * 56,
            b"c" * 63,
            b"d" * 64,
            b"e" * 65,
            b"x" * 120,
            b"y" * 130,
        ):
            self.assertEqual(
                crypto.sha256_raw(message), hashlib.sha256(message).hexdigest()
            )
            self.assertEqual(
                crypto.sha512_raw(message), hashlib.sha512(message).hexdigest()
            )
        original = b"user=guest&id=10"
        for key_len in (1, 11, 16, 32, 45):
            key = b"K" * key_len
            for name, hash_fn in (("sha256", hashlib.sha256), ("sha512", hashlib.sha512)):
                digest, extension = crypto.length_extend(
                    name,
                    hash_fn(key + original).hexdigest(),
                    original,
                    b"&admin=true",
                    key_len,
                )
                self.assertEqual(
                    digest, hash_fn(key + original + extension).hexdigest()
                )
        wrong, extension = crypto.length_extend(
            "sha256",
            hashlib.sha256(b"K" * 11 + original).hexdigest(),
            original,
            b"&admin=true",
            12,
        )
        self.assertNotEqual(
            wrong, hashlib.sha256(b"K" * 11 + original + extension).hexdigest()
        )
        candidates = crypto.length_extend_key_search(
            "sha256", hashlib.sha256(b"K" * 11 + original).hexdigest(), original, b"x", [1, 11]
        )
        self.assertEqual([c["key_len"] for c in candidates], [1, 11])
        self.assertIn("append_hex", candidates[0])

    def test_codec_roundtrips_and_jwt(self) -> None:
        self.assertEqual(codec.b64d(codec.b64e("hola ñ")), "hola ñ".encode("utf-8"))
        self.assertEqual(codec.url_u(codec.url_q("a b&c")), "a b&c")
        self.assertEqual(codec.hex_d(codec.hex_e(b"abc")), b"abc")
        self.assertEqual(codec.xor(b"\x00\x01", b"\x01"), b"\x01\x00")
        with self.assertRaises(ValueError):
            codec.xor(b"a", b"")
        header = base64.urlsafe_b64encode(
            json.dumps({"alg": "none"}).encode()
        ).rstrip(b"=")
        payload = base64.urlsafe_b64encode(
            json.dumps({"sub": "alice"}).encode()
        ).rstrip(b"=")
        token = header.decode() + "." + payload.decode() + ".sig"
        decoded = codec.jwt_decode(token)
        self.assertEqual(decoded["payload"]["sub"], "alice")
        self.assertTrue(decoded["signature_present"])
        encoded = base64.b64encode(gzip.compress(b"clave=valor123"))
        results = codec.auto_decode_layers(encoded)
        self.assertTrue(results)
        self.assertIn("clave=valor123", results[0]["preview"])
        self.assertIn("base64 -> gzip", results[0]["recipe"])

    def test_probe_result_requires_controls_and_artifacts(self) -> None:
        artifact = self.campaign / "notes" / "artefacto.txt"
        artifact.parent.mkdir(parents=True)
        artifact.write_text("evidencia\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            probe.build_result(
                tag="t",
                verdict="CONFIRMED",
                observed="algo",
                controls=["c1"],
                artifacts=["notes/artefacto.txt"],
                campaign=self.campaign,
            )
        result = probe.build_result(
            tag="t",
            verdict="INCONCLUSIVE",
            observed="algo",
            controls=["c1"],
            artifacts=["notes/artefacto.txt"],
            campaign=self.campaign,
        )
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        with self.assertRaises(ValueError):
            probe.build_result(
                tag="t",
                verdict="REFUTED",
                observed="x",
                controls=["c1"],
                artifacts=["notes/no-existe.txt"],
                campaign=self.campaign,
            )
        out = self.campaign / "notes" / "result.json"
        written = probe.write_result(
            out,
            tag="t",
            verdict="CONFIRMED",
            observed="ok",
            controls=["baseline", "confirmacion"],
            artifacts=["notes/artefacto.txt"],
            campaign=self.campaign,
        )
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")), written)

    def test_scope_blocks_out_of_scope(self) -> None:
        self.assertTrue(scope.check_url(self.base + "/status", self.campaign)[0])
        allowed, _reason = scope.check_url("http://192.0.2.123/", self.campaign)
        self.assertFalse(allowed)
        blocked = http.request("GET", "http://192.0.2.123/", campaign=self.campaign)
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["error"].startswith("scope_blocked:"))
        self.assertEqual(_Handler.seen_paths, [])
        self.assertTrue(
            (self.campaign / "logs" / "http-scope-blocks.jsonl").exists()
        )

    def test_record_backend_creates_verified_e1(self) -> None:
        result = http.request(
            "POST",
            self.base + "/api?x=1",
            body=b'{"a": 1}',
            headers={"Content-Type": "application/json", "Cookie": "sess=lab"},
            tag="t1",
            campaign=self.campaign,
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["status"], 200)
        self.assertTrue(result["recorded"])
        self.assertTrue(result["evidence_id"].startswith("E-"))
        self.assertIsNone(result.get("error") or None)
        from evidence import verify_record  # noqa: E402

        self.assertEqual(verify_record(Path(result["evidence_dir"])), [])
        verify = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "evidence.py"),
                "verify",
                str(self.campaign),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
        self.assertIn("OK", verify.stdout)
        self.assertEqual(_Handler.seen_bodies, [b'{"a": 1}'])

    def test_redirect_not_followed_by_default(self) -> None:
        result = http.request(
            "GET", self.base + "/redir", campaign=self.campaign, raw=True
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], 302)
        self.assertFalse(result["recorded"])

    def test_raw_backend_redacts_headers_and_body(self) -> None:
        secret_header = "Bearer token-super-secreto-lab"
        secret_body = b'password="secreto123"'
        result = http.request(
            "POST",
            self.base + "/echo",
            body=secret_body,
            headers={"Authorization": secret_header, "Content-Type": "text/plain"},
            raw=True,
            redact_body=True,
            tag="raw1",
            campaign=self.campaign,
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["status"], 200)
        self.assertIn("len=", result["body"])
        self.assertEqual(_Handler.seen_bodies[-1], secret_body)
        logs = list((self.campaign / "notes" / "raw-http").glob("*.json"))
        self.assertTrue(logs)
        log_text = logs[0].read_text(encoding="utf-8")
        self.assertNotIn("token-super-secreto-lab", log_text)
        self.assertNotIn("secreto123", log_text)
        self.assertIn("***REDACTED***", log_text)

    def test_download_file_is_not_executable(self) -> None:
        target = self.campaign / "notes" / "d.bin"
        result = http.download_file(
            self.base + "/file", target, campaign=self.campaign
        )
        self.assertTrue(result["ok"], result)
        self.assertTrue(target.is_file())
        self.assertEqual(target.read_bytes(), b"binario-de-prueba")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode) & 0o111, 0)
        self.assertEqual(
            result["sha256"],
            hashlib.sha256(b"binario-de-prueba").hexdigest(),
        )

    def test_session_roundtrip(self) -> None:
        http.save_session(self.campaign, "web", {"sid": "abc"})
        loaded = http.load_session(self.campaign, "web")
        self.assertEqual(loaded, {"sid": "abc"})
        session_path = self.campaign / "loot" / "sessions" / "web.json"
        self.assertEqual(stat.S_IMODE(session_path.stat().st_mode), 0o600)

    def test_state_apply_batch_with_assets(self) -> None:
        results = state.apply(
            [
                {
                    "op": "fact_add",
                    "tag": "VERIFIED",
                    "hecho": "hecho desde taloslab",
                    "artefacto": "notes/x",
                    "padre": "I-001",
                },
                {
                    "op": "asset_add",
                    "tipo": "service",
                    "valor": "http://127.0.0.1:80",
                    "origen": "F-002",
                    "evidencia": "notes/x",
                    "hechos": "F-002",
                },
            ],
            self.campaign,
        )
        self.assertEqual(results, ["F-002", "A-001"])
        valid = subprocess.run(
            [sys.executable, str(SCRIPTS / "validate.py"), str(self.campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(valid.returncode, 0, valid.stdout + valid.stderr)
        facts = state.facts_matching("taloslab", campaign=self.campaign)
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["id"], "F-002")


if __name__ == "__main__":
    unittest.main()
