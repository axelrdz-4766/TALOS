#!/usr/bin/env python3
"""Tests for clean_room.py retest and its proof_gate integration."""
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
from urllib.parse import parse_qs, urlsplit

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import FACT_COLUMNS, INTENT_COLUMNS, read_table, render_table  # noqa: E402
from clean_room import run_spec  # noqa: E402
from proof_gate import evaluate  # noqa: E402

CLEAN = SCRIPTS / "clean_room.py"

REPRO_SCRIPT = """import sys
import urllib.request

print(urllib.request.urlopen(sys.argv[1], timeout=10).read().decode())
"""
ECHO_SCRIPT = """import sys

print(sys.argv[1])
"""


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args) -> None:  # noqa: A003
        pass

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if parts.path == "/item":
            item = (query.get("id") or [""])[0]
            body = "FLAG-LAB-ITEM-1" if item == "1" else "public"
        elif parts.path in {"/fake", "/fake2"}:
            body = '{"success": true}'
        else:
            body = "no"
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class CleanRoomTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        (self.campaign / "notes").mkdir(parents=True)
        (self.campaign / "notes" / "repro.py").write_text(
            REPRO_SCRIPT, encoding="utf-8"
        )
        (self.campaign / "notes" / "echo.py").write_text(
            ECHO_SCRIPT, encoding="utf-8"
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def _spec(self, **overrides) -> Path:
        spec = {
            "script": "notes/repro.py",
            "args": [self.base + "/item?id=1"],
            "control_args": [self.base + "/item?id=2"],
            "expect_regex": "FLAG-LAB-ITEM-1",
            "timeout_s": 10,
        }
        spec.update(overrides)
        path = self.campaign / "notes" / "spec.json"
        path.write_text(json.dumps(spec), encoding="utf-8")
        return path

    def test_differential_reproduced(self) -> None:
        spec = self._spec()
        result = run_spec(self.campaign, spec)
        self.assertEqual(result["verdict"], "reproduced", result)
        self.assertTrue(result["positive_ok"])
        self.assertTrue(result["control_cleared"])
        proc = subprocess.run(
            [sys.executable, str(CLEAN), "run", str(self.campaign), str(spec)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["verdict"], "reproduced")
        self.assertTrue(
            (self.campaign / "logs" / "clean-room-ultimo.json").is_file()
        )
        self.assertTrue((self.campaign / "logs" / "clean-room.jsonl").is_file())

    def test_fake_success_control_rejects(self) -> None:
        spec = self._spec(
            args=[self.base + "/fake"],
            control_args=[self.base + "/fake2"],
            expect_regex="success",
        )
        result = run_spec(self.campaign, spec)
        self.assertEqual(result["verdict"], "not_reproduced")
        self.assertFalse(result["control_cleared"])
        self.assertEqual(result["detail"], "control_negativo_reprodujo_efecto")
        proc = subprocess.run(
            [sys.executable, str(CLEAN), "run", str(self.campaign), str(spec)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 1)

    def test_invalid_specs(self) -> None:
        same = self._spec(control_args=[self.base + "/item?id=1"])
        self.assertEqual(run_spec(self.campaign, same)["verdict"], "invalid_spec")
        short = self._spec(expect_regex=".*")
        self.assertEqual(run_spec(self.campaign, short)["verdict"], "invalid_spec")
        traversal = self._spec(script="../../x.py")
        self.assertEqual(
            run_spec(self.campaign, traversal)["verdict"], "invalid_spec"
        )
        bad_regex = self._spec(expect_regex="[")
        self.assertEqual(
            run_spec(self.campaign, bad_regex)["verdict"], "invalid_spec"
        )

    def test_echo_of_args_is_not_reproduced(self) -> None:
        spec = self._spec(
            script="notes/echo.py",
            args=["flag_falsa_str"],
            control_args=["otra-cosa-distinta"],
            expect_regex="flag_falsa_str",
        )
        result = run_spec(self.campaign, spec)
        self.assertEqual(result["verdict"], "not_reproduced")
        self.assertFalse(result["positive_ok"])
        self.assertEqual(result["detail"], "match_solo_echo_de_args")

    def test_proof_gate_clean_room_retest_opt_in(self) -> None:
        campaigns = self.root / "campaigns"
        campaigns.mkdir()
        env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(REPO / "scripts" / "new-target.sh"), "127.0.0.1", "cleanbox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        campaign = campaigns / "cleanbox"
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        state = state.replace("PHASE: F1", "PHASE: F9").replace(
            "FOOTHOLD: no", "FOOTHOLD: yes"
        )
        (campaign / "STATE.md").write_text(state, encoding="utf-8")
        (campaign / "OBJECTIVE.md").write_text("Obtener root y flags.\n", encoding="utf-8")
        (campaign / "loot").mkdir(parents=True, exist_ok=True)
        flag_root = "flag_root_local_test_B"
        (campaign / "loot" / "root.txt").write_text(flag_root + "\n", encoding="utf-8")
        (campaign / "notes").mkdir(exist_ok=True)
        (campaign / "notes" / "poc.py").write_text(
            "print('uid=0(root)')\n", encoding="utf-8"
        )
        (campaign / "notes" / "out.txt").write_text(
            f"uid=0(root) {flag_root}\n", encoding="utf-8"
        )
        (campaign / "notes" / "repro.py").write_text(
            REPRO_SCRIPT, encoding="utf-8"
        )
        spec_path = campaign / "notes" / "clean-room.json"
        spec_path.write_text(
            json.dumps(
                {
                    "script": "notes/repro.py",
                    "args": [self.base + "/item?id=1"],
                    "control_args": [self.base + "/item?id=2"],
                    "expect_regex": "FLAG-LAB-ITEM-1",
                    "timeout_s": 10,
                }
            ),
            encoding="utf-8",
        )
        header, rows = read_table(campaign / "FACTS.md")
        rows.append(
            [
                "F-101",
                "VERIFIED",
                "foothold PROOF: efecto=uid=33; check=id; acceso=shell",
                "comando",
                "notes/poc.py;notes/out.txt",
                "2026-01-01",
                "—",
            ]
        )
        rows.append(
            [
                "F-102",
                "VERIFIED",
                "root PROOF: efecto=uid=0(root) y root.txt; check=id; second=md5",
                f"python3 scripts/clean_room.py run . notes/clean-room.json",
                "notes/poc.py;notes/out.txt;loot/root.txt",
                "2026-01-01",
                "—",
            ]
        )
        (campaign / "FACTS.md").write_text(
            render_table(header, rows) + "\n", encoding="utf-8"
        )
        with mock.patch.dict(os.environ, {"TALOS_PROOF_RETEST": "1"}):
            data = evaluate(campaign, "strict")
            self.assertEqual(data["blockers"], [], data)
            self.assertEqual(data["metrics"]["clean_room_verdict"], "reproduced")
            spec_path.write_text(
                json.dumps(
                    {
                        "script": "notes/repro.py",
                        "args": [self.base + "/item?id=1"],
                        "control_args": [self.base + "/item?id=1"],
                        "expect_regex": "FLAG-LAB-ITEM-1",
                    }
                ),
                encoding="utf-8",
            )
            data_bad = evaluate(campaign, "strict")
            self.assertTrue(
                any("clean-room" in item for item in data_bad["blockers"]),
                data_bad,
            )


if __name__ == "__main__":
    unittest.main()
