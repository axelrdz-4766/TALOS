#!/usr/bin/env python3
"""Tests for deterministic proof_check.py and its evidence verifier."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)
from proof_check import (  # noqa: E402
    choose_ssti_operands,
    evaluate_timing,
    escape_variants,
    normalize_text,
    recompute_verdict,
    strip_reflections,
    verify_summary_file,
)

PROOF = SCRIPTS / "proof_check.py"


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n"
        + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target", "—", "TARGET.md", "2026-01-01", "—"]],
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n", encoding="utf-8"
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
    def log_message(self, fmt, *args) -> None:  # noqa: A003
        pass

    def _send(self, body: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        query = parse_qs(parts.query, keep_blank_values=True)
        q = (query.get("q") or [""])[0]
        p = (query.get("p") or [""])[0]
        d = (query.get("d") or ["0"])[0]
        if parts.path == "/ssti_vuln":
            import re

            match = re.fullmatch(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", q)
            if match:
                product = int(match.group(1)) * int(match.group(2))
                self._send(f"<html><p>resultado: {product}</p><p>eco: {q}</p></html>")
            else:
                self._send(f"<html><p>eco: {q}</p></html>")
            return
        if parts.path == "/ssti_echo_only":
            self._send(f"<html><p>eco: {q}</p></html>")
            return
        if parts.path == "/ssti_static49":
            self._send("<html><p>49</p></html>")
            return
        if parts.path == "/lfi":
            if "passwd" in p:
                self._send("root:x:0:0:root:/root:/bin/bash\notros")
            else:
                self._send("archivo no encontrado")
            return
        if parts.path == "/lfi_public":
            self._send("root:x:0:0:root:/root:/bin/bash\notros")
            return
        if parts.path == "/sleep":
            try:
                delay = float(d)
            except ValueError:
                delay = 0.0
            if delay > 0:
                time.sleep(min(delay, 2.0))
            self._send("ok")
            return
        if parts.path == "/sleep_off":
            self._send("ok")
            return
        self._send("no")


class ProofCheckPureTests(unittest.TestCase):
    def test_escape_variants_and_strip_reflections(self) -> None:
        sent = '"><script>alert(1)</script>'
        variants = escape_variants(sent)
        self.assertEqual(len(variants), len(set(variants)))
        lengths = [len(item) for item in variants]
        self.assertEqual(lengths, sorted(lengths, reverse=True))
        response = (
            "pre "
            + sent
            + " mid "
            + __import__("html").escape(sent, quote=True)
            + " "
            + __import__("urllib.parse", fromlist=["quote"]).quote(sent, safe="")
            + " "
            + json.dumps(sent)[1:-1]
            + " Eres 49 post"
        )
        cleaned = strip_reflections(response, [sent])
        for form in escape_variants(sent):
            self.assertNotIn(form, cleaned)
        self.assertIn("Eres 49", cleaned)
        self.assertIn("pre", cleaned)
        self.assertIn("post", cleaned)

    def test_normalize_text(self) -> None:
        text = normalize_text(
            "2026-01-02T03:04:05Z token " + "ab" * 10 + " id "
            + "12345678-1234-1234-1234-1234567890ab" + "  fin   x"
        )
        self.assertNotIn("2026-01-02T03:04:05Z", text)
        self.assertNotIn("ab" * 10, text)
        self.assertNotIn("12345678-1234", text)
        self.assertIn("fin x", text)

    def test_choose_ssti_operands(self) -> None:
        pairs = choose_ssti_operands("pagina con 49 y 2026", seed=7)
        self.assertEqual(len(pairs), 2)
        products = [x * y for x, y in pairs]
        self.assertNotEqual(products[0], products[1])
        self.assertGreaterEqual(min(products), 1000)
        for product in products:
            self.assertNotIn(str(product), "pagina con 49 y 2026")

    def test_evaluate_timing(self) -> None:
        samples = (
            [("ctrl", ms, 200) for ms in (110, 105, 115, 108)]
            + [("short", ms, 200) for ms in (2150, 2080, 2200)]
            + [("long", ms, 200) for ms in (5120, 5050, 5210)]
        )
        verdict, metrics = evaluate_timing(samples, 2.0, 5.0)
        self.assertEqual(verdict, "CONFIRMED")
        self.assertIn("ctrl_median_ms", metrics)
        noisy = (
            [("ctrl", ms, 200) for ms in (100, 1500, 100, 1500)]
            + [("short", ms, 200) for ms in (2150, 2080, 2200)]
            + [("long", ms, 200) for ms in (5120, 5050, 5210)]
        )
        verdict_noisy, metrics_noisy = evaluate_timing(noisy, 2.0, 5.0)
        self.assertNotEqual(verdict_noisy, "CONFIRMED")
        self.assertEqual(metrics_noisy.get("reason"), "high_jitter")
        flat = (
            [("ctrl", ms, 200) for ms in (110, 105, 115, 108)]
            + [("short", ms, 200) for ms in (120, 130, 115)]
            + [("long", ms, 200) for ms in (118, 122)]
        )
        verdict_flat, _ = evaluate_timing(flat, 2.0, 5.0)
        self.assertEqual(verdict_flat, "REFUTED")

    def test_recompute_verdict_ssti(self) -> None:
        summary = {
            "subcommand": "ssti",
            "proof_rule": {
                "kind": "ssti",
                "prod1": 1961,
                "prod2": 2537,
                "literal_marker": "litabcd1234",
            },
            "observations": [
                {"label": "baseline1", "sent_value": "tesc1"},
                {"label": "baseline2", "sent_value": "tesc1"},
                {"label": "p1", "sent_value": "{{ 37*53 }}"},
                {"label": "literal", "sent_value": "litabcd1234"},
                {"label": "p2", "sent_value": "{{ 43*59 }}"},
                {"label": "p1_repeat", "sent_value": "{{ 37*53 }}"},
            ],
        }
        bodies = [
            "estable",
            "estable",
            "resultado 1961 eco {{ 37*53 }}",
            "eco litabcd1234",
            "resultado 2537 eco {{ 43*59 }}",
            "resultado 1961 eco {{ 37*53 }}",
        ]
        self.assertEqual(recompute_verdict(summary, bodies), "CONFIRMED")
        echo_bodies = [
            "estable",
            "estable",
            "eco {{ 37*53 }}",
            "eco litabcd1234",
            "eco {{ 43*59 }}",
            "eco {{ 37*53 }}",
        ]
        self.assertNotEqual(
            recompute_verdict(summary, echo_bodies), "CONFIRMED"
        )


class ProofCheckHttpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        make_campaign(self.campaign)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def _run(self, *args: str):
        proc = subprocess.run(
            [sys.executable, str(PROOF), *args],
            capture_output=True,
            text=True,
            timeout=90,
        )
        return proc

    def test_ssti_confirmed_and_tamper_detection(self) -> None:
        proc = self._run(
            "ssti",
            "--campaign",
            str(self.campaign),
            "--url",
            self.base + "/ssti_vuln",
            "--param",
            "q",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "CONFIRMED")
        summary_path = Path(payload["summary"])
        ok, reason = verify_summary_file(summary_path, self.campaign)
        self.assertTrue(ok, reason)
        bundles = list((self.campaign / "notes" / "evidence").glob("E-*"))
        self.assertGreaterEqual(len(bundles), 6)
        verify = subprocess.run(
            [sys.executable, str(SCRIPTS / "evidence.py"), "verify", str(self.campaign)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
        self.assertIn("OK", verify.stdout)

        original = summary_path.read_text(encoding="utf-8")
        data = json.loads(original)
        data["verdict"] = "REFUTED"
        summary_path.write_text(json.dumps(data), encoding="utf-8")
        ok, _reason = verify_summary_file(summary_path, self.campaign)
        self.assertFalse(ok)

        data = json.loads(original)
        data["observations"][0]["sent_value"] = "valor-inventado"
        summary_path.write_text(json.dumps(data), encoding="utf-8")
        ok, _reason = verify_summary_file(summary_path, self.campaign)
        self.assertFalse(ok)
        summary_path.write_text(original, encoding="utf-8")
        self.assertTrue(verify_summary_file(summary_path, self.campaign)[0])

        evidence_dir = Path(original and json.loads(original)["observations"][0]["evidence_dir"])
        record_path = self.campaign / evidence_dir / "response.body"
        body_before = record_path.read_bytes()
        record_path.write_bytes(body_before + b"x")
        ok, _reason = verify_summary_file(summary_path, self.campaign)
        self.assertFalse(ok)
        record_path.write_bytes(body_before)

    def test_ssti_echo_and_static_are_not_confirmed(self) -> None:
        for path, expected_reason in (
            ("/ssti_echo_only", None),
            ("/ssti_static49", "parameter_not_reflected_in_output"),
        ):
            proc = self._run(
                "ssti",
                "--campaign",
                str(self.campaign),
                "--url",
                self.base + path,
                "--param",
                "q",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertNotEqual(payload["verdict"], "CONFIRMED")
            if expected_reason:
                self.assertEqual(payload["reason"], expected_reason)
            ok, _reason = verify_summary_file(Path(payload["summary"]), self.campaign)
            self.assertTrue(ok, _reason)

    def test_lfi_confirmed_and_public_baseline(self) -> None:
        proc = self._run(
            "lfi",
            "--campaign",
            str(self.campaign),
            "--url",
            self.base + "/lfi",
            "--param",
            "p",
            "--value",
            "../../etc/passwd",
            "--baseline-value",
            "noexiste123",
            "--expect-contains",
            "root:x:0:0:",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "CONFIRMED")
        self.assertTrue(
            verify_summary_file(Path(payload["summary"]), self.campaign)[0]
        )
        public = self._run(
            "lfi",
            "--campaign",
            str(self.campaign),
            "--url",
            self.base + "/lfi_public",
            "--param",
            "p",
            "--value",
            "../../etc/passwd",
            "--baseline-value",
            "noexiste123",
            "--expect-contains",
            "root:x:0:0:",
        )
        self.assertEqual(public.returncode, 0, public.stderr)
        public_payload = json.loads(public.stdout)
        self.assertEqual(public_payload["verdict"], "INCONCLUSIVE")
        self.assertEqual(public_payload["reason"], "literal_present_in_baseline")
        self.assertTrue(
            verify_summary_file(Path(public_payload["summary"]), self.campaign)[0]
        )

    def test_timing_dose_response_and_disabled(self) -> None:
        proc = self._run(
            "timing",
            "--campaign",
            str(self.campaign),
            "--url",
            self.base + "/sleep",
            "--param",
            "d",
            "--payload-template",
            "{delay}",
            "--sleep-short",
            "0.5",
            "--sleep-long",
            "1.2",
            "--dose-reps",
            "2",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "CONFIRMED", payload)
        self.assertTrue(
            verify_summary_file(Path(payload["summary"]), self.campaign)[0]
        )
        disabled = self._run(
            "timing",
            "--campaign",
            str(self.campaign),
            "--url",
            self.base + "/sleep_off",
            "--param",
            "d",
            "--payload-template",
            "{delay}",
            "--sleep-short",
            "0.5",
            "--sleep-long",
            "1.2",
            "--dose-reps",
            "2",
        )
        self.assertEqual(disabled.returncode, 0, disabled.stderr)
        disabled_payload = json.loads(disabled.stdout)
        self.assertEqual(disabled_payload["verdict"], "REFUTED", disabled_payload)
        self.assertTrue(
            verify_summary_file(Path(disabled_payload["summary"]), self.campaign)[0]
        )


if __name__ == "__main__":
    unittest.main()
