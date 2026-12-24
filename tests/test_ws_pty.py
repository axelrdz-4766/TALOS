#!/usr/bin/env python3
"""End-to-end test for tools/ws-pty.py against a local PTY-backed WebSocket."""
from __future__ import annotations

import base64
import hashlib
import os
import pty
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "ws-pty.py"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def recv_exact(conn: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def read_client_frame(conn: socket.socket):
    b1, b2 = recv_exact(conn, 2)
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", recv_exact(conn, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4) if masked else None
    payload = recv_exact(conn, length) if length else b""
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return fin, opcode, payload


def send_server_text(conn: socket.socket, text: str) -> None:
    payload = text.encode("utf-8")
    if len(payload) < 126:
        header = bytes([0x81, len(payload)])
    elif len(payload) < 65536:
        header = bytes([0x81, 126]) + struct.pack("!H", len(payload))
    else:
        header = bytes([0x81, 127]) + struct.pack("!Q", len(payload))
    conn.sendall(header + payload)


class WSPTYServer(threading.Thread):
    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.stop_event = threading.Event()
        self.proc = None

    def stop(self) -> None:
        self.stop_event.set()
        try:
            self.listener.close()
        except OSError:
            pass
        if self.proc is not None:
            try:
                self.proc.terminate()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                except OSError:
                    pass

    def run(self) -> None:
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        conn.settimeout(10)
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, _, rest = data.partition(b"\r\n\r\n")
            key = ""
            for line in head.decode("latin-1").split("\r\n")[1:]:
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode()
            )

            master, slave = pty.openpty()
            self.proc = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc"],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
                start_new_session=True,
            )
            os.close(slave)
            pty_buf = bytearray(rest)

            def send_frame_local(text: str) -> None:
                try:
                    send_server_text(conn, text)
                except OSError:
                    self.stop_event.set()

            def reader() -> None:
                while not self.stop_event.is_set():
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    send_frame_local(chunk.decode("utf-8", "replace"))

            thread = threading.Thread(target=reader, daemon=True)
            thread.start()

            fragments: list[bytes] = []
            while not self.stop_event.is_set():
                try:
                    fin, opcode, payload = read_client_frame(conn)
                except (EOFError, OSError, socket.timeout):
                    break
                if opcode == 0x8:
                    break
                if opcode in (0x1, 0x2):
                    fragments = [payload]
                elif opcode == 0x0:
                    fragments.append(payload)
                else:
                    continue
                if fin:
                    message = b"".join(fragments).decode("utf-8", "replace")
                    fragments = []
                    try:
                        os.write(master, message.encode("utf-8"))
                    except OSError:
                        break
        finally:
            try:
                conn.close()
            except OSError:
                pass
            try:
                os.close(master)
            except (OSError, UnboundLocalError):
                pass
            self.stop_event.set()


class WSPTYTests(unittest.TestCase):
    def test_commands_and_upload(self) -> None:
        server = WSPTYServer()
        server.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                local = Path(tmp) / "payload.bin"
                body = b"hello from ws-pty upload\n"
                local.write_bytes(body)
                remote = Path(tmp) / "remote-payload.bin"
                cmd = [
                    sys.executable,
                    str(TOOL),
                    "--host", "127.0.0.1",
                    "--port", str(server.port),
                    "--sni", "127.0.0.1",
                    "--path", "/terminal/ws",
                    "--plain",
                    "--cmd", "echo hello-pty",
                    "--upload", str(local), str(remote),
                    "--cmd", f"cat {remote}",
                    "--cmd", "id",
                ]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("hello-pty", proc.stdout)
                self.assertIn("hello from ws-pty upload", proc.stdout)
                self.assertIn("[upload]", proc.stdout)
                self.assertIn("uid=", proc.stdout)
                self.assertTrue(remote.exists(), proc.stdout + proc.stderr)
                self.assertEqual(remote.read_bytes(), body)
        finally:
            server.stop()
            server.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
