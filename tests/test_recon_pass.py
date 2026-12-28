#!/usr/bin/env python3
"""Tests for the automatic recon preflight (recon_pass.py)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parent.parent
RECON = REPO / "scripts" / "recon_pass.py"
CONTEXT = REPO / "scripts" / "context_digest.py"
sys.path.insert(0, str(REPO / "scripts"))
from campaign_lib import read_table, render_table  # noqa: E402
from recon_pass import edge_timeout, request_delay, seen_error_recent  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401
        return

    def reply(self, body: bytes, ctype: str = "text/html", status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/status":
            body = b'{"upstreams":[{"host":"hidden.target.test"}]}'
            self.reply(body, "application/json")
        else:
            self.reply(b"<!doctype html><title>spa catch-all</title>")

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/validate":
            self.reply(b"not found", "text/plain", 404)
            return
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        internal = urlsplit(str(payload.get("url", "")))
        if internal.path == "/status":
            body = json.dumps(
                {
                    "fetched_status": 200,
                    "preview": '{"upstreams":[{"host":"hidden.target.test"}]}',
                }
            ).encode()
        else:
            body = json.dumps(
                {"fetched_status": 404, "preview": "not found"}
            ).encode()
        self.reply(body, "application/json")


class ReconPassTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.env = {
            **os.environ,
            "CAMPAIGNS_DIR": str(self.campaigns),
            "TALOS_RECON_AUTO": "safe",
            "TALOS_RECON_AUTO_RPS": "0",
            "TALOS_RECON_AUTO_TIMEOUT": "30",
            "TALOS_RECON_AUTO_MAX_BASES": "5",
            "TALOS_SCOPE_RESOLVE": "0",
            "TALOS_YOLO": "1",
            "TALOS_SCOPE_AUTOPROMOTE": "safe",
            "TALOS_SCOPE_AUTO_MAX": "20",
        }
        created = subprocess.run(
            ["bash", str(REPO / "scripts" / "new-target.sh"), "127.0.0.1", "autobox"],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "autobox"
        target = (self.campaign / "TARGET.md").read_text(encoding="utf-8")
        target = target.replace("- Hostname:", "- Hostname: target.test")
        (self.campaign / "TARGET.md").write_text(target, encoding="utf-8")
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        (self.campaign / "STATE.md").write_text(
            state.replace("PHASE: F1", "PHASE: F2"), encoding="utf-8"
        )
        header, rows = read_table(self.campaign / "ASSETS.md")
        rows += [
            ["A-001", "host", "127.0.0.1", "—", "manual", "TARGET.md", "CUBIERTO", "F-001", "—"],
            [
                "A-002",
                "service",
                self.base,
                "A-001",
                "nmap",
                "notes/nmap-services.txt",
                "CUBIERTO",
                "F-001",
                "—",
            ],
        ]
        (self.campaign / "ASSETS.md").write_text(
            render_table(header, rows) + "\n", encoding="utf-8"
        )
        (self.campaign / "notes" / "nmap-services.txt").write_text(
            f"80/tcp open http\n", encoding="utf-8"
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def run_pass(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(RECON), str(self.campaign)],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )

    def latest(self) -> dict:
        return json.loads(
            (self.campaign / "logs" / "recon" / "latest.json").read_text(encoding="utf-8")
        )

    def test_direct_pass_finds_outlier_proposes_vhost_and_is_idempotent(self) -> None:
        proc = self.run_pass()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("recon_auto bases=1/1", proc.stdout)
        self.assertIn("outliers=1", proc.stdout)
        self.assertIn("scope_auto=1", proc.stdout)
        data = self.latest()
        self.assertEqual(data["bases_total"], 1)
        self.assertEqual(data["bases_probed"], 1)
        self.assertEqual(len(data["records"]), 1)
        record = data["records"][0]
        self.assertEqual(record["mode"], "direct")
        self.assertEqual(record["outliers"][0]["path"], "/status")
        self.assertIn("hidden.target.test", record["vhost_candidates"])
        self.assertTrue((self.campaign / "logs" / "RECON_AUTO.md").is_file())
        self.assertIn(
            "| S-001 | hidden.target.test | AUTO_APROBADO |",
            (self.campaign / "SCOPE.md").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "hidden.target.test", (self.campaign / "TARGET.md").read_text(encoding="utf-8")
        )
        digest = subprocess.run(
            [sys.executable, str(CONTEXT), str(self.campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(digest.returncode, 0, digest.stderr)
        self.assertIn("## RECON AUTO (último pass)", digest.stdout)

        again = self.run_pass()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("recon_auto bases=0/1", again.stdout)
        self.assertEqual(len(self.latest()["records"]), 0)
        auto_dirs = list((self.campaign / "logs" / "recon" / "auto").iterdir())
        self.assertEqual(len(auto_dirs), 1, auto_dirs)

    def test_registered_ssrf_template_runs_through_the_fetch_endpoint(self) -> None:
        first = self.run_pass()
        self.assertEqual(first.returncode, 0, first.stderr)
        ssrf = self.campaign / "logs" / "recon" / "ssrf.jsonl"
        ssrf.write_text(
            json.dumps(
                {
                    "version": 1,
                    "kind": "talos-ssrf-template",
                    "base": self.base,
                    "via": {
                        "endpoint": f"{self.base}/api/validate",
                        "method": "POST",
                        "headers": ["Content-Type: application/json"],
                        "body_template": '{"url":"{url}","format":"csv"}',
                        "encoding": "json",
                    },
                    "resolve": [],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        proc = self.run_pass()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ssrf=1/1", proc.stdout)
        data = self.latest()
        self.assertEqual(data["ssrf_total"], 1)
        self.assertEqual(data["ssrf_probed"], 1)
        self.assertEqual(data["records"][0]["mode"], "via")
        self.assertEqual(data["records"][0]["via"]["endpoint"], f"{self.base}/api/validate")
        self.assertEqual(data["records"][0]["outliers"][0]["path"], "/status")

    def test_rps_means_requests_per_second_and_failures_are_cooled_down(self) -> None:
        self.assertEqual(request_delay(2.0), 0.5)
        self.assertEqual(request_delay(0), 0.0)
        self.assertEqual(request_delay(10.0), 0.1)
        self.assertTrue(
            seen_error_recent({"status": "error", "ts": 100.0}, 200.0, 1800)
        )
        self.assertFalse(
            seen_error_recent({"status": "error", "ts": 100.0}, 3000.0, 1800)
        )
        self.assertFalse(seen_error_recent("2026-12-27T00:00:00-06:00", 200.0, 1800))
        # 33 rutas del catálogo a 2 rps: 16.5 s de pausa + margen, no 66 s.
        self.assertEqual(edge_timeout(33, 0.5, 180.0), 36.5)
        self.assertEqual(edge_timeout(33, 0.5, 10.0), 10.0)

    def test_failed_base_is_not_retried_every_iteration(self) -> None:
        header, rows = read_table(self.campaign / "ASSETS.md")
        rows.append(
            [
                "A-003",
                "url",
                "http://127.0.0.1:1/",
                "—",
                "manual",
                "notes/x",
                "SIN_PROBAR",
                "F-001",
                "—",
            ]
        )
        (self.campaign / "ASSETS.md").write_text(
            render_table(header, rows) + "\n", encoding="utf-8"
        )
        first = self.run_pass()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("errors=1", first.stdout)
        seen = json.loads(
            (self.campaign / "logs" / "recon" / "seen.json").read_text(encoding="utf-8")
        )
        self.assertTrue(
            any(
                isinstance(value, dict) and value.get("status") == "error"
                for value in seen.values()
            )
        )
        second = self.run_pass()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("errors=0", second.stdout)
        self.assertIn("bases=0/2", second.stdout)

    def test_run_sh_invokes_pass_and_injects_review(self) -> None:
        fake_pi = self.root / "fake-pi"
        fake_pi.write_text(
            "#!/usr/bin/env bash\n"
            "if [ \"${1:-}\" = \"--version\" ]; then echo fake-pi; exit 0; fi\n"
            "if [ \"${1:-}\" = \"auth\" ]; then exit 0; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        env = {
            **self.env,
            "PI_BIN": str(fake_pi),
            "NO_COLOR": "1",
            "MAX_ITERS": "1",
            "TALOS_RECON_AUTO": "safe",
            "TALOS_RECON_AUTO_RPS": "0",
            "TALOS_SCOPE_AUTOPROMOTE": "safe",
            "TALOS_RECON_GATE": "warn",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
        }
        proc = subprocess.run(
            ["bash", str(REPO / "scripts" / "run.sh"), "--yolo", str(self.campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        logs = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((self.campaign / "logs").glob("loop-*.log"))
        )
        self.assertIn("RECON_AUTO: recon_auto bases=1/1", logs)
        self.assertIn("RECON_AUTO: resumen agregado al prompt", logs)
        self.assertFalse((self.campaign / "logs" / "RECON_AUTO.md").exists())
        runmeta = (self.campaign / "RUNMETA.md").read_text(encoding="utf-8")
        self.assertIn("recon_auto=safe", runmeta)
        self.assertIn("recon_auto bases=1/1", runmeta)


if __name__ == "__main__":
    unittest.main()
