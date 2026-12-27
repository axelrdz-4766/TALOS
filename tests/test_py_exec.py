#!/usr/bin/env python3
"""Tests for the opt-in persistent Python REPL."""
from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
TOOLS = REPO / "tools"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(TOOLS))

import jobs  # noqa: E402
import py_exec  # noqa: E402
from campaign_lib import FACT_COLUMNS, read_table, render_table  # noqa: E402

SCRIPT = SCRIPTS / "py_exec.py"


def _pid_alive(pid: int) -> bool:
    info = jobs.stat_info(pid)
    return bool(info and info["state"] != "Z")


class PurePyExecTests(unittest.TestCase):
    def test_capped_stringio(self) -> None:
        buf = py_exec.CappedStringIO(limit=100)
        self.assertEqual(buf.write("a" * 250), 250)
        text, truncated = buf.getvalue_capped()
        self.assertEqual(len(text), 100)
        self.assertTrue(truncated)
        buf2 = py_exec.CappedStringIO(limit=100)
        self.assertEqual(buf2.write("abc"), 3)
        self.assertEqual(buf2.getvalue_capped(), ("abc", False))

    def test_exec_in_namespace_persistence_errors_and_repr(self) -> None:
        ns: dict = {}
        first = py_exec.exec_in_namespace("valor = 21 * 2\nvalor", ns)
        self.assertTrue(first["ok"], first)
        self.assertEqual(first["result_repr"], "42")
        second = py_exec.exec_in_namespace("valor + 8", ns)
        self.assertEqual(second["result_repr"], "50")
        multi = py_exec.exec_in_namespace(
            "def f(x):\n    return x*3\nr = f(4)\nr", ns
        )
        self.assertEqual(multi["result_repr"], "12")
        big = py_exec.exec_in_namespace('print("x" * 2000000)', ns)
        self.assertTrue(big["ok"])
        self.assertLessEqual(len(big["stdout"]), py_exec.MAX_RESULT_STDOUT)
        self.assertTrue(big["stdout_truncated"])
        py_exec.exec_in_namespace("a = 7", ns)
        exit_res = py_exec.exec_in_namespace("raise SystemExit(3)", ns)
        self.assertFalse(exit_res["ok"])
        self.assertTrue(exit_res["exit_caught"])
        self.assertIn("SystemExit", exit_res["error"])
        self.assertEqual(py_exec.exec_in_namespace("a", ns)["result_repr"], "7")
        div = py_exec.exec_in_namespace("1/0", ns)
        self.assertFalse(div["ok"])
        self.assertIn("ZeroDivisionError", div["error"])
        self.assertEqual(py_exec.exec_in_namespace("a+1", ns)["result_repr"], "8")
        bad_repr = py_exec.exec_in_namespace(
            "class Bad:\n    def __repr__(self):\n        raise RuntimeError('boom')\nBad()",
            ns,
        )
        self.assertTrue(bad_repr["ok"])
        self.assertEqual(bad_repr["result_repr"], "<repr-error>")

    def test_frames_roundtrip_and_oversize_header(self) -> None:
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        payload = {"code": "print('ñ')\n1+1", "meta": ["a", 2]}
        py_exec.send_frame(left, payload)
        self.assertEqual(py_exec.recv_frame(right), payload)
        right.settimeout(2.0)
        left.sendall(struct.pack("!I", py_exec.MAX_FRAME_BYTES + 1))
        started = time.monotonic()
        with self.assertRaises(ValueError):
            py_exec.recv_frame(right)
        self.assertLess(time.monotonic() - started, 1.0)

    def test_session_client_cookies_and_e1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaigns = root / "campaigns"
            campaigns.mkdir()
            env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "NO_COLOR": "1"}
            created = subprocess.run(
                ["bash", str(SCRIPTS / "new-target.sh"), "127.0.0.1", "sessbox"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "sessbox"
            seen_cookies: list[str] = []

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    pass

                def do_GET(self):
                    if self.path == "/login":
                        body = b"ok"
                        self.send_response(200)
                        self.send_header("Set-Cookie", "sid=abc12345; Path=/")
                        self.send_header("Set-Cookie", "csrf=tok98765; Path=/")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        cookie = self.headers.get("Cookie", "")
                        seen_cookies.append(cookie)
                        body = json.dumps({"cookie": cookie}).encode()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.shutdown)
            self.addCleanup(server.server_close)
            base = f"http://127.0.0.1:{server.server_address[1]}"
            client = py_exec.SessionClient(campaign)
            first = client.get(base + "/login")
            self.assertEqual(first["status"], 200)
            second = client.get(base + "/who")
            self.assertEqual(second["status"], 200)
            self.assertIn("sid=abc12345", second["body"])
            self.assertIn("csrf=tok98765", second["body"])
            self.assertTrue(seen_cookies)
            self.assertIn("sid=abc12365" if False else "sid=abc12345", seen_cookies[0])
            self.assertTrue(second.get("evidence_id"))
            from evidence import verify_record

            self.assertEqual(verify_record(Path(second["evidence_dir"])), [])


class DaemonPyExecTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(SCRIPTS / "new-target.sh"), "10.0.0.5", "pybox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "pybox"
        self.env = {
            **os.environ,
            "NO_COLOR": "1",
            "TALOS_PY_EXEC": "1",
            "HOME": str(self.root / "home"),
        }
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        for campaign in (self.campaign,):
            try:
                subprocess.run(
                    [
                        sys.executable, str(SCRIPT), "stop",
                        "--campaign", str(campaign),
                    ],
                    capture_output=True,
                    timeout=30,
                )
            except Exception:
                pass
            try:
                jobs.stop_all_jobs(campaign, grace_s=0.5)
            except Exception:
                pass

    def _cli(self, *args: str, env_extra: dict | None = None):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            env={**self.env, **(env_extra or {})},
            timeout=120,
        )

    def test_disabled_has_no_side_effects(self) -> None:
        proc = self._cli(
            "eval", "--campaign", str(self.campaign), "--code", "1+1",
            env_extra={"TALOS_PY_EXEC": "0"},
        )
        self.assertEqual(proc.returncode, 3, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload.get("disabled"))
        self.assertFalse((self.campaign / "logs" / "pyexec-daemon.json").exists())
        self.assertFalse((self.campaign / "logs" / "jobs").exists())

    def test_persistence_timeout_reset_massive_output_stop_and_jobs(self) -> None:
        first = self._cli(
            "eval", "--campaign", str(self.campaign), "--code",
            "base_num = 40\nbase_num",
        )
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
        r1 = json.loads(first.stdout)
        self.assertEqual(r1["result_repr"], "40")
        self.assertFalse(r1["state_reset"])
        second = self._cli(
            "eval", "--campaign", str(self.campaign), "--code", "base_num + 2"
        )
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        r2 = json.loads(second.stdout)
        self.assertEqual(r2["result_repr"], "42")
        self.assertEqual(r1["worker_pid"], r2["worker_pid"])
        exit_call = self._cli(
            "eval", "--campaign", str(self.campaign), "--code",
            "raise SystemExit(2)",
        )
        self.assertEqual(exit_call.returncode, 1)
        third = self._cli(
            "eval", "--campaign", str(self.campaign), "--code", "base_num"
        )
        self.assertEqual(json.loads(third.stdout)["result_repr"], "40")
        self.assertEqual(json.loads(third.stdout)["worker_pid"], r1["worker_pid"])

        started = time.monotonic()
        timeout_call = self._cli(
            "eval", "--campaign", str(self.campaign), "--code",
            "import time\ntime.sleep(60)\nprint('nunca')",
            "--timeout-s", "2",
        )
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 15)
        self.assertEqual(timeout_call.returncode, 10, timeout_call.stderr + timeout_call.stdout)
        timeout_payload = json.loads(timeout_call.stdout)
        self.assertTrue(timeout_payload["timeout"])
        self.assertTrue(timeout_payload["state_reset"])
        self.assertTrue(timeout_payload["worker_restarted"])
        after = self._cli(
            "eval", "--campaign", str(self.campaign), "--code", "base_num"
        )
        self.assertEqual(after.returncode, 1)
        after_payload = json.loads(after.stdout)
        self.assertIn("NameError", after_payload["error"])
        self.assertNotEqual(after_payload["worker_pid"], r1["worker_pid"])

        big = self._cli(
            "eval", "--campaign", str(self.campaign), "--code",
            'print("y" * 5000000)',
        )
        self.assertEqual(big.returncode, 0, big.stderr + big.stdout)
        self.assertLess(len(big.stdout.encode("utf-8")), 13000)
        big_payload = json.loads(big.stdout)
        self.assertTrue(big_payload["stdout_truncated"])

        listed = jobs.list_jobs(self.campaign, active_only=True)
        self.assertTrue(
            any(
                str(item.get("name", "")).startswith("pyexec-daemon")
                for item in listed
            ),
            listed,
        )
        state = json.loads(
            (self.campaign / "logs" / "pyexec-daemon.json").read_text(
                encoding="utf-8"
            )
        )
        stopped = self._cli(
            "stop", "--campaign", str(self.campaign),
            env_extra={"TALOS_PY_EXEC": "0"},
        )
        self.assertEqual(stopped.returncode, 0, stopped.stderr + stopped.stdout)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and _pid_alive(int(state["pid"])):
            time.sleep(0.2)
        self.assertFalse(_pid_alive(int(state["pid"])))
        self.assertFalse((self.campaign / "logs" / "pyexec-daemon.json").exists())

    def test_code_file_confined_to_campaign(self) -> None:
        outside = self.root / "outside.py"
        outside.write_text("x = 1\n", encoding="utf-8")
        proc = self._cli(
            "eval", "--campaign", str(self.campaign),
            "--code-file", str(outside),
        )
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("campaña", proc.stdout)

    def test_jobs_stop_all_stops_daemon(self) -> None:
        proc = self._cli(
            "eval", "--campaign", str(self.campaign), "--code", "1"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        state = json.loads(
            (self.campaign / "logs" / "pyexec-daemon.json").read_text(
                encoding="utf-8"
            )
        )
        jobs.stop_all_jobs(self.campaign, grace_s=0.5)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and _pid_alive(int(state["pid"])):
            time.sleep(0.2)
        self.assertFalse(_pid_alive(int(state["pid"])))
        self.assertFalse((self.campaign / "logs" / "pyexec-daemon.json").exists())


if __name__ == "__main__":
    unittest.main()
