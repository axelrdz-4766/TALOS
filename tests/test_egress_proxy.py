#!/usr/bin/env python3
"""Tests for egress_proxy.py (pure + loopback proxy + optional bwrap)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import socketserver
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
sys.path.insert(0, str(SCRIPTS))

import egress_proxy  # noqa: E402
import scope  # noqa: E402


def _bwrap_cap_probe() -> bool:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False
    try:
        inner = (
            "import sys; "
            f"sys.path.insert(0, {str(SCRIPTS)!r}); "
            "import egress_proxy; egress_proxy.bring_loopback_up()"
        )
        proc = subprocess.run(
            [
                bwrap, "--unshare-user", "--uid", "0", "--gid", "0",
                "--cap-add", "CAP_NET_ADMIN", "--unshare-net", "--unshare-pid",
                "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                "--", sys.executable, "-c", inner,
            ],
            cwd=str(REPO),
            capture_output=True,
            timeout=15,
        )
        return proc.returncode == 0
    except Exception:
        return False


BWRAP_OK = _bwrap_cap_probe()


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                break
            self.request.sendall(data)


class _EchoServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class EgressProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        campaigns = self.root / "campaigns"
        campaigns.mkdir()
        env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(SCRIPTS / "new-target.sh"), "127.0.0.1", "egbox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = campaigns / "egbox"
        self.echo = _EchoServer(("127.0.0.1", 0), _EchoHandler)
        self.echo_port = self.echo.server_address[1]
        threading.Thread(target=self.echo.serve_forever, daemon=True).start()
        self.addCleanup(self.echo.server_close)
        self.addCleanup(self.echo.shutdown)
        self.requests: list[dict] = []
        requests_log = self.requests

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                requests_log.append(
                    {"path": self.path, "headers": dict(self.headers)}
                )
                body = b"OKBODY"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http_port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def _proxy(self, **kwargs):
        srv = egress_proxy.make_proxy_server(
            ("127.0.0.1", 0), self.campaign, **kwargs
        )
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def test_check_connect_dest(self) -> None:
        self.assertTrue(
            scope.in_scope_ip("127.0.0.1", scope.target_info(self.campaign))
        )
        self.assertEqual(
            egress_proxy.check_connect_dest("127.0.0.1", 80, self.campaign),
            (True, "ok", ["127.0.0.1"]),
        )
        self.assertFalse(
            egress_proxy.check_connect_dest("192.0.2.50", 80, self.campaign)[0]
        )
        self.assertEqual(
            egress_proxy.check_connect_dest(
                "ok.test", 80, self.campaign,
                resolve_fn=lambda _host: ["127.0.0.1"],
            ),
            (True, "ok", ["127.0.0.1"]),
        )
        ok, _reason, ips = egress_proxy.check_connect_dest(
            "mix.test", 80, self.campaign,
            resolve_fn=lambda _host: ["127.0.0.1", "192.0.2.50"],
        )
        self.assertFalse(ok)
        self.assertEqual(ips, [])
        self.assertFalse(
            egress_proxy.check_connect_dest(
                "empty.test", 80, self.campaign, resolve_fn=lambda _h: []
            )[0]
        )
        self.assertFalse(
            egress_proxy.check_connect_dest(
                "x\r\nInjected: 1", 80, self.campaign
            )[0]
        )
        self.assertFalse(
            egress_proxy.check_connect_dest("127.0.0.1", 0, self.campaign)[0]
        )
        self.assertFalse(
            egress_proxy.check_connect_dest("127.0.0.1", 70000, self.campaign)[0]
        )

    def test_bwrap_command_and_proxychains(self) -> None:
        cmd = egress_proxy.build_bwrap_command(
            Path("/tmp/wd"), Path("/tmp/run"), Path("/tmp/run/eg.sock"),
            18080, ["echo", "hola"],
        )
        joined = " ".join(cmd)
        self.assertIn("--unshare-net", cmd)
        self.assertIn("--cap-add", cmd)
        self.assertIn("CAP_NET_ADMIN", cmd)
        self.assertIn("--unshare-pid", cmd)
        self.assertNotIn("--tmpfs", cmd)
        self.assertEqual(cmd[cmd.index("--", cmd.index("_netns_runner")) + 1 :], ["echo", "hola"])
        conf = egress_proxy.make_proxychains_config(18080)
        self.assertIn("socks5 127.0.0.1 18080", conf)
        self.assertIn("strict_chain", conf)
        self.assertNotIn("proxy_dns", conf)

    def _unix_pipes(self, line: str) -> int:
        return len(__import__("re").findall(r"(?<!\\)\|", line))

    def test_http_connect_and_absolute_get(self) -> None:
        proxy = self._proxy()
        port = proxy.server_address[1]
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        sock.sendall(
            f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode()
        )
        data = b""
        while b"\r\n\r\n" not in data:
            data += sock.recv(4096)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"))
        sock.sendall(b"hola-tunel")
        echoed = b""
        while len(echoed) < len(b"hola-tunel"):
            echoed += sock.recv(4096)
        self.assertEqual(echoed, b"hola-tunel")
        sock.close()
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        request = (
            f"GET http://127.0.0.1:{self.http_port}/api/x?a=1 HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\nProxy-Authorization: Basic Zm9v\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode()
        sock.sendall(request)
        response = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            response += chunk
        sock.close()
        self.assertIn(b" 200 ", response.split(b"\r\n", 1)[0])
        self.assertIn(b"OKBODY", response)
        self.assertEqual(self.requests[-1]["path"], "/api/x?a=1")
        headers = {key.lower(): value for key, value in self.requests[-1]["headers"].items()}
        self.assertNotIn("proxy-authorization", headers)
        self.assertEqual(headers.get("connection"), "close")

    def test_denials_and_socks5(self) -> None:
        resolve_calls: list[str] = []

        def resolve(host: str):
            resolve_calls.append(host)
            if host == "allowed.test":
                return ["127.0.0.1"]
            return []

        proxy = self._proxy(resolve_fn=resolve)
        port = proxy.server_address[1]
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        sock.sendall(b"CONNECT 192.0.2.99:80 HTTP/1.1\r\nHost: 192.0.2.99\r\n\r\n")
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        sock.close()
        self.assertTrue(data.startswith(b"HTTP/1.1 403"))

        def socks_connect(host: str, dest_port: int, domain: bool = False):
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(s.recv(2), b"\x05\x00")
            if domain:
                raw = host.encode()
                req = b"\x05\x01\x00\x03" + bytes([len(raw)]) + raw + (
                    dest_port.to_bytes(2, "big")
                )
            else:
                req = (
                    b"\x05\x01\x00\x01"
                    + socket.inet_aton(host)
                    + dest_port.to_bytes(2, "big")
                )
            s.sendall(req)
            resp = s.recv(10)
            return s, resp

        s, resp = socks_connect("192.0.2.99", 80)
        self.assertEqual(resp[0], 5)
        self.assertEqual(resp[1], 2)
        s.close()
        s, resp = socks_connect("127.0.0.1", self.echo_port)
        self.assertEqual(resp[1], 0)
        s.sendall(b"eco-socks")
        self.assertEqual(s.recv(1024), b"eco-socks")
        s.close()
        s, resp = socks_connect("allowed.test", self.echo_port, domain=True)
        self.assertEqual(resp[1], 0)
        s.sendall(b"eco-domain")
        self.assertEqual(s.recv(1024), b"eco-domain")
        s.close()
        self.assertIn("allowed.test", resolve_calls)

    def test_unix_socket_and_serve_cli(self) -> None:
        sock_path = self.root / "egress.sock"
        srv = egress_proxy.make_proxy_server(
            str(sock_path), self.campaign, unix=True
        )
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertEqual(sock_path.stat().st_mode & 0o777, 0o600)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(str(sock_path))
        client.sendall(
            f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode()
        )
        data = b""
        while b"\r\n\r\n" not in data:
            data += client.recv(4096)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"))
        client.close()
        bad = subprocess.run(
            [
                sys.executable, str(SCRIPTS / "egress_proxy.py"), "serve",
                "--campaign", str(self.campaign), "--bind", "0.0.0.0", "--port", "0",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(bad.returncode, 2)
        proc = subprocess.Popen(
            [
                sys.executable, str(SCRIPTS / "egress_proxy.py"), "serve",
                "--campaign", str(self.campaign), "--port", "0",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            line = proc.stdout.readline()
            info = json.loads(line)
            self.assertEqual(info["listening"], "127.0.0.1")
            sock = socket.create_connection(
                ("127.0.0.1", int(info["port"])), timeout=5
            )
            sock.sendall(
                f"CONNECT 127.0.0.1:{self.echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode()
            )
            got = b""
            while b"\r\n\r\n" not in got:
                got += sock.recv(4096)
            self.assertTrue(got.startswith(b"HTTP/1.1 200"))
            sock.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    @unittest.skipUnless(BWRAP_OK, "bwrap con CAP_NET_ADMIN no disponible")
    def test_bwrap_netns_real(self) -> None:
        tmp_parent = Path(tempfile.mkdtemp(prefix="egtest-"))
        self.addCleanup(shutil.rmtree, tmp_parent, True)
        rc, out, err = egress_proxy.exec_in_netns(
            self.campaign,
            [sys.executable, "-c", "print('NETNS_OK')"],
            tmp_parent=tmp_parent,
            capture=True,
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("NETNS_OK", out)
        self.assertEqual(list(tmp_parent.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
