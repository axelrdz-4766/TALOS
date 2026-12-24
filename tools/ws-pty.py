#!/usr/bin/env python3
"""Reusable WebSocket PTY client for lab targets.

Connects to a WebSocket PTY endpoint, disables terminal echo, runs commands with
a unique end sentinel and optionally uploads files as base64 with MD5 check.
It does not need third-party libraries (stdlib socket/ssl/WS framing only).

Examples:
    python3 tools/ws-pty.py --host 10.0.0.5 --sni app.example --cmd 'id'
    python3 tools/ws-pty.py --host 10.0.0.5 --plain --port 80 --path /ws \
        --cmd 'uname -a' --upload ./payload /tmp/payload

The target shell is the PTY's shell (usually bash). Because echo is disabled at
the PTY, the command text (and the sentinel in it) is not mirrored into output.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import shlex
import socket
import ssl
import struct
import sys
import time
import uuid
from pathlib import Path

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07")


class WSError(RuntimeError):
    pass


def clean_text(text: str) -> str:
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def _xor(payload: bytes, mask: bytes) -> bytes:
    return bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))


class WebSocketPTY:
    def __init__(self, host: str, port: int = 443, sni: str | None = None,
                 host_header: str | None = None, path: str = "/terminal/ws",
                 plain: bool = False, verify: bool = False,
                 headers: list[str] | None = None, connect_timeout: float = 10.0):
        self.host = host
        self.port = port
        self.sni = sni or host
        self.host_header = host_header or self.sni
        self.path = path if path.startswith("/") else "/" + path
        self.plain = plain
        self.verify = verify
        self.extra_headers = list(headers or [])
        self.connect_timeout = connect_timeout
        self.sock = None
        self._buf = b""
        self._fragments: list[bytes] = []
        self._fragment_opcode = 0
        self.closed = False

    def _origin(self) -> str:
        scheme = "http" if self.plain else "https"
        return f"{scheme}://{self.host_header}"

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
        if self.plain:
            sock = raw
        else:
            context = ssl.create_default_context()
            if not self.verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(raw, server_hostname=self.sni)
        sock.settimeout(self.connect_timeout)
        self.sock = sock
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [
            f"GET {self.path} HTTP/1.1",
            f"Host: {self.host_header}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
            f"Origin: {self._origin()}",
            *self.extra_headers,
            "",
            "",
        ]
        sock.sendall("\r\n".join(lines).encode())
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                raise WSError("conexión cerrada durante el handshake")
            data += chunk
            if len(data) > 65536:
                raise WSError("respuesta de handshake demasiado grande")
        head, _, rest = data.partition(b"\r\n\r\n")
        status_line = head.decode("latin-1").split("\r\n")[0]
        if " 101 " not in status_line:
            raise WSError(f"handshake rechazado: {status_line}")
        response_headers: dict[str, str] = {}
        for line in head.decode("latin-1").split("\r\n")[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                response_headers[name.strip().lower()] = value.strip()
        expected = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        accept = response_headers.get("sec-websocket-accept")
        if accept and accept != expected:
            raise WSError("Sec-WebSocket-Accept inválido")
        self._buf = rest
        sock.settimeout(None)

    def _read_exact(self, count: int, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        out = bytearray()
        while len(out) < count:
            if self._buf:
                take = min(len(self._buf), count - len(out))
                out += self._buf[:take]
                self._buf = self._buf[take:]
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timeout leyendo WebSocket")
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout as exc:
                raise TimeoutError("timeout leyendo WebSocket") from exc
            if not chunk:
                self.closed = True
                raise WSError("WebSocket cerrado")
            take = min(len(chunk), count - len(out))
            out += chunk[:take]
            if take < len(chunk):
                self._buf = chunk[take:] + self._buf
        return bytes(out)

    def _send_frame(self, opcode: int, payload: bytes, fin: bool = True) -> None:
        if self.sock is None:
            raise WSError("no conectado")
        first = (0x80 if fin else 0) | (opcode & 0x0F)
        length = len(payload)
        header = bytearray([first])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", length)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", length)
        mask = os.urandom(4)
        self.sock.sendall(bytes(header) + mask + _xor(payload, mask))

    def send_text(self, text: str, fragment: int = 16384) -> None:
        data = text.encode("utf-8")
        if not data:
            self._send_frame(0x1, b"")
            return
        offset = 0
        first = True
        while offset < len(data):
            chunk = data[offset:offset + fragment]
            offset += len(chunk)
            fin = offset >= len(data)
            self._send_frame(0x1 if first else 0x0, chunk, fin=fin)
            first = False

    def _read_frame(self, timeout: float):
        b1, b2 = self._read_exact(2, timeout)
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2, timeout))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8, timeout))[0]
        if length > 64 * 1024 * 1024:
            raise WSError("frame WebSocket demasiado grande")
        mask = self._read_exact(4, timeout) if masked else None
        payload = self._read_exact(length, timeout) if length else b""
        if mask:
            payload = _xor(payload, mask)
        return fin, opcode, payload

    def recv_message(self, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timeout leyendo mensaje WebSocket")
            fin, opcode, payload = self._read_frame(remaining)
            if opcode == 0x8:
                self.closed = True
                raise WSError("WebSocket cerrado")
            if opcode == 0x9:
                self._send_frame(0xA, payload, fin=True)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x1, 0x2):
                self._fragment_opcode = opcode
                self._fragments = [payload]
            elif opcode == 0x0:
                self._fragments.append(payload)
            else:
                continue
            if fin:
                data = b"".join(self._fragments)
                self._fragments = []
                return data.decode("utf-8", "replace")
            self.closed = False

    def drain(self, seconds: float) -> str:
        chunks: list[str] = []
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                chunks.append(self.recv_message(max(0.05, deadline - time.monotonic())))
            except TimeoutError:
                break
            except WSError:
                break
        return clean_text("".join(chunks))

    def setup(self, disable_echo: bool = True) -> None:
        if disable_echo:
            self.send_text("stty -echo 2>/dev/null; export PAGER=cat SYSTEMD_PAGER=cat TERM=dumb\n")
            time.sleep(0.2)
        self.drain(0.5)

    def run_command(self, command: str, timeout: float) -> tuple[str, int]:
        marker = f"__WS_PTY_{uuid.uuid4().hex}__"
        script = (
            f"{command.rstrip()}\n"
            "__ws_pty_rc=$?\n"
            f"printf '\\n%s=%s\\n' '{marker}' \"$__ws_pty_rc\"\n"
        )
        self.send_text(script)
        deadline = time.monotonic() + timeout
        collected = ""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"timeout esperando el fin del comando ({command[:60]!r})")
            try:
                collected += self.recv_message(remaining)
            except TimeoutError as exc:
                raise TimeoutError(f"timeout esperando el fin del comando ({command[:60]!r})") from exc
            match = re.search(re.escape(marker) + r"=(-?\d+)", collected)
            if match:
                output = clean_text(collected[: match.start()])
                return output, int(match.group(1))

    def upload(self, local: str, remote: str, timeout: float) -> str:
        data = Path(local).read_bytes()
        digest = hashlib.md5(data).hexdigest()
        b64 = base64.b64encode(data).decode()
        qremote = shlex.quote(remote)
        qb64 = shlex.quote(remote + ".b64")
        parent = os.path.dirname(remote) or "."
        parts = [f"mkdir -p {shlex.quote(parent)}", f": > {qb64}"]
        for offset in range(0, len(b64), 512):
            parts.append(f"printf %s {shlex.quote(b64[offset:offset + 512])} >> {qb64}")
        parts += [
            f"base64 -d {qb64} > {qremote}",
            f"rm -f {qb64}",
            f"md5sum {qremote}",
        ]
        output, rc = self.run_command(" && ".join(parts), timeout)
        remote_digest = output.split()[0] if output.strip() else ""
        if rc != 0 or remote_digest != digest:
            raise WSError(
                f"upload falló: rc={rc} md5 local={digest} remoto={remote_digest or '?'}"
            )
        return digest

    def close(self) -> None:
        if self.sock is not None:
            try:
                self._send_frame(0x8, b"")
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


def main() -> int:
    ap = argparse.ArgumentParser(description="Cliente WebSocket PTY reutilizable")
    ap.add_argument("--host", required=True, help="IP/host a donde conectar")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--sni", help="SNI TLS (default: --host)")
    ap.add_argument("--host-header", help="cabecera Host (default: --sni)")
    ap.add_argument("--path", default="/terminal/ws")
    ap.add_argument("--plain", action="store_true", help="usar ws:// sin TLS")
    ap.add_argument("--verify", action="store_true", help="verificar certificado TLS")
    ap.add_argument("--header", action="append", default=[], help="cabecera HTTP extra (repetible)")
    ap.add_argument("--cmd", action="append", default=[], help="comando a ejecutar (repetible)")
    ap.add_argument("--upload", nargs=2, action="append", default=[], metavar=("LOCAL", "REMOTE"))
    ap.add_argument("--timeout", type=float, default=30.0, help="timeout por comando (s)")
    ap.add_argument("--connect-timeout", type=float, default=10.0)
    ap.add_argument("--no-stty", action="store_true", help="no enviar stty -echo")
    args = ap.parse_args()

    if not args.cmd and not args.upload:
        print("ERROR: usá al menos un --cmd o --upload", file=sys.stderr)
        return 2

    client = WebSocketPTY(
        host=args.host,
        port=args.port,
        sni=args.sni,
        host_header=args.host_header,
        path=args.path,
        plain=args.plain,
        verify=args.verify,
        headers=args.header,
        connect_timeout=args.connect_timeout,
    )
    try:
        client.connect()
        client.setup(disable_echo=not args.no_stty)
        for local, remote in args.upload:
            digest = client.upload(local, remote, max(args.timeout, 60.0))
            print(f"[upload] {local} -> {remote} md5={digest}")
        for command in args.cmd:
            print(f"$ {command}", flush=True)
            output, rc = client.run_command(command, args.timeout)
            if output:
                print(output.rstrip("\n"), flush=True)
            print(f"[rc={rc}]", flush=True)
    except (WSError, TimeoutError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
