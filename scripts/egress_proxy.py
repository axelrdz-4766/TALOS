#!/usr/bin/env python3
"""Local egress proxy and bwrap netns runner for hard IP scoping."""
from __future__ import annotations

import argparse
import errno
import fcntl
import ipaddress
import json
import os
import selectors
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import scope  # noqa: E402

MAX_HTTP_HEADERS = 16_384
MAX_HTTP_BODY = 16 * 1024 * 1024
DEFAULT_IDLE_S = 60.0
DEFAULT_MAX_TUNNEL_S = 3600.0
DEFAULT_FORWARD_PORT = 18080
SANDBOX_UNAVAILABLE_RC = 69
LOOPBACK_SETUP_FAILED_RC = 68


def check_connect_dest(
    host: str,
    port: int,
    campaign: Path,
    resolve_fn=None,
) -> tuple[bool, str, list[str]]:
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return False, "puerto inválido", []
    if not (1 <= port_num <= 65535):
        return False, "puerto inválido", []
    host_text = str(host or "").strip()
    if (
        not host_text
        or len(host_text) > 253
        or any(ord(ch) < 33 or ord(ch) == 127 for ch in host_text)
    ):
        return False, "host_invalido", []
    h_clean = host_text.strip("[]")
    try:
        info = scope.target_info(Path(campaign))
    except Exception:
        return False, "target_info_error", []
    try:
        literal = ipaddress.ip_address(h_clean)
    except ValueError:
        literal = None
    if literal is not None:
        ip_text = str(literal)
        if scope.in_scope_ip(ip_text, info):
            return True, "ok", [ip_text]
        return False, "scope_blocked_ip", []
    resolver = resolve_fn if resolve_fn is not None else scope.resolve_hosts
    try:
        raw_ips = list(resolver(h_clean) or [])
    except Exception:
        raw_ips = []
    validated: list[str] = []
    for item in raw_ips:
        try:
            parsed = str(ipaddress.ip_address(str(item).strip()))
        except ValueError:
            return False, "dns_invalid_ip", []
        if parsed not in validated:
            validated.append(parsed)
    if not validated:
        return False, "dns_sin_resultado", []
    if all(scope.in_scope_ip(ip, info) for ip in validated):
        return True, "ok", validated
    return False, "scope_blocked_dns", []


def relay_bidirectional(
    sock_a,
    sock_b,
    max_s: float = DEFAULT_MAX_TUNNEL_S,
    idle_s: float = DEFAULT_IDLE_S,
) -> dict:
    start = time.monotonic()
    deadline = start + float(max_s)
    last_activity = start
    try:
        sock_a.settimeout(idle_s)
        sock_b.settimeout(idle_s)
    except OSError:
        pass
    sel = selectors.DefaultSelector()
    sel.register(sock_a, selectors.EVENT_READ)
    sel.register(sock_b, selectors.EVENT_READ)
    bytes_a_to_b = 0
    bytes_b_to_a = 0
    ended_by = "eof"
    try:
        while sel.get_map() and time.monotonic() < deadline:
            timeout = min(1.0, max(0.05, deadline - time.monotonic()))
            events = sel.select(timeout=timeout)
            if not events and time.monotonic() - last_activity > idle_s:
                ended_by = "idle_timeout"
                break
            for key, _mask in events:
                src = key.fileobj
                if src is sock_a:
                    other, direction = sock_b, 0
                else:
                    other, direction = sock_a, 1
                try:
                    data = src.recv(65536)
                except (OSError, ValueError):
                    data = b""
                if not data:
                    try:
                        sel.unregister(src)
                    except Exception:
                        pass
                    try:
                        other.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                try:
                    other.sendall(data)
                except OSError:
                    ended_by = "error"
                    break
                if direction == 0:
                    bytes_a_to_b += len(data)
                else:
                    bytes_b_to_a += len(data)
                last_activity = time.monotonic()
        if time.monotonic() >= deadline:
            ended_by = "max_tunnel"
    finally:
        try:
            sel.close()
        except Exception:
            pass
        for sock in (sock_a, sock_b):
            try:
                sock.close()
            except OSError:
                pass
    return {
        "bytes_a_to_b": bytes_a_to_b,
        "bytes_b_to_a": bytes_b_to_a,
        "duration_s": round(time.monotonic() - start, 3),
        "ended_by": ended_by,
    }


def _read_exact(rfile, n: int, max_n: int) -> bytes:
    if n < 0 or n > max_n:
        raise ValueError("longitud inválida")
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = rfile.read(min(65536, remaining))
        if not chunk:
            raise OSError("EOF")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_line(rfile, max_n: int) -> bytes:
    out = bytearray()
    while len(out) < max_n:
        chunk = rfile.read(1)
        if not chunk:
            break
        out.extend(chunk)
        if out.endswith(b"\n"):
            break
    return bytes(out)


def split_host_port(target: str) -> tuple[str, int]:
    if target.startswith("["):
        end = target.index("]")
        host = target[1:end]
        rest = target[end + 1 :]
        if not rest.startswith(":"):
            raise ValueError("puerto inválido")
        port_s = rest[1:]
    else:
        host, sep, port_s = target.rpartition(":")
        if not sep:
            raise ValueError("puerto inválido")
    return host, int(port_s)


class ProxyHandler(socketserver.StreamRequestHandler):
    rbufsize = 0

    def _stats(self, allowed: bool, reason: str = "") -> None:
        server = self.server
        with server.stats_lock:
            if allowed:
                server.stats["allowed"] += 1
            else:
                server.stats["denied"] += 1
                server.stats["recent_denied"].append(
                    {"proto": "proxy", "reason": reason}
                )
                server.stats["recent_denied"] = server.stats["recent_denied"][-20:]

    def _send_http_error(self, code: int, phrase: str, body_text: str) -> None:
        safe = str(body_text).replace("\r", "").replace("\n", "")[:200]
        data = safe.encode("utf-8")
        head = (
            f"HTTP/1.1 {code} {phrase}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(data)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        try:
            self.connection.sendall(head + data)
        except OSError:
            pass

    def _connect_upstream(
        self, ips: list[str], port: int, timeout_s: float = 10.0
    ):
        last_exc: OSError | None = None
        for ip in ips:
            try:
                return socket.create_connection((ip, port), timeout=timeout_s)
            except OSError as exc:
                last_exc = exc
                continue
        if last_exc is not None:
            raise last_exc
        raise OSError("sin IPs validadas")

    def handle(self) -> None:
        try:
            idle_s = float(getattr(self.server, "idle_timeout_s", DEFAULT_IDLE_S))
            self.connection.settimeout(idle_s)
            try:
                peek = self.connection.recv(1, socket.MSG_PEEK)
            except OSError:
                return
            if not peek:
                return
            if peek.startswith(b"\x05"):
                self._serve_socks5(idle_s)
            else:
                self._serve_http(idle_s)
        except (OSError, ValueError, IndexError, struct.error):
            return

    def _serve_socks5(self, idle_s: float) -> None:
        max_s = float(getattr(self.server, "max_tunnel_s", DEFAULT_MAX_TUNNEL_S))
        campaign = Path(self.server.campaign)
        resolve_fn = getattr(self.server, "resolve_fn", None)
        hdr = _read_exact(self.rfile, 2, 2)
        if hdr[0] != 5:
            return
        methods = _read_exact(self.rfile, hdr[1], 255)
        if 0 not in methods:
            self.connection.sendall(b"\x05\xff")
            return
        self.connection.sendall(b"\x05\x00")
        req = _read_exact(self.rfile, 4, 4)
        ver, cmd, _rsv, atyp = req
        if atyp == 1:
            host = socket.inet_ntoa(_read_exact(self.rfile, 4, 4))
        elif atyp == 3:
            length = _read_exact(self.rfile, 1, 1)[0]
            if length == 0:
                return
            host = _read_exact(self.rfile, length, 255).decode(
                "utf-8", errors="replace"
            )
        elif atyp == 4:
            host = socket.inet_ntop(
                socket.AF_INET6, _read_exact(self.rfile, 16, 16)
            )
        else:
            self.connection.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = struct.unpack("!H", _read_exact(self.rfile, 2, 2))[0]
        if cmd != 1:
            self.connection.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        ok, reason, ips = check_connect_dest(host, port, campaign, resolve_fn)
        if not ok:
            self._stats(False, reason)
            self.connection.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        try:
            dst = self._connect_upstream(ips, port)
        except OSError:
            self._stats(False, "connect_failed")
            self.connection.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        self._stats(True)
        self.connection.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        relay_bidirectional(self.connection, dst, max_s=max_s, idle_s=idle_s)

    def _serve_http(self, idle_s: float) -> None:
        max_s = float(getattr(self.server, "max_tunnel_s", DEFAULT_MAX_TUNNEL_S))
        campaign = Path(self.server.campaign)
        resolve_fn = getattr(self.server, "resolve_fn", None)
        line1 = _read_line(self.rfile, 8192).decode("latin-1").strip()
        raw_headers: list[tuple[str, str]] = []
        total_headers = len(line1)
        while True:
            line = _read_line(self.rfile, 8192)
            if not line or line in {b"\r\n", b"\n"}:
                break
            total_headers += len(line)
            if total_headers > MAX_HTTP_HEADERS:
                self._send_http_error(431, "Request Header Fields Too Large", "cabeceras grandes")
                return
            text = line.decode("latin-1").rstrip("\r\n")
            if ":" in text:
                name, value = text.split(":", 1)
                raw_headers.append((name.strip(), value.strip()))
        parts = line1.split()
        if len(parts) != 3:
            self._send_http_error(400, "Bad Request", "request inválido")
            return
        method, target, _http_ver = parts
        method_u = method.upper()
        if method_u == "CONNECT":
            try:
                host, port = split_host_port(target)
            except (ValueError, IndexError):
                self._send_http_error(400, "Bad Request", "CONNECT inválido")
                return
            ok, reason, ips = check_connect_dest(host, port, campaign, resolve_fn)
            if not ok:
                self._stats(False, reason)
                self._send_http_error(403, "Forbidden", reason)
                return
            try:
                dst = self._connect_upstream(ips, port)
            except OSError:
                self._stats(False, "connect_failed")
                self._send_http_error(502, "Bad Gateway", "upstream falló")
                return
            self._stats(True)
            try:
                self.connection.sendall(
                    b"HTTP/1.1 200 Connection established\r\n\r\n"
                )
                relay_bidirectional(
                    self.connection, dst, max_s=max_s, idle_s=idle_s
                )
            finally:
                try:
                    dst.close()
                except OSError:
                    pass
            return
        if method_u in {
            "GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS", "DELETE"
        } and target.startswith("http://"):
            parsed = urlsplit(target)
            host = parsed.hostname or ""
            port = parsed.port or 80
            path_q = (parsed.path or "/") + (
                ("?" + parsed.query) if parsed.query else ""
            )
            ok, reason, ips = check_connect_dest(
                host, port, campaign, resolve_fn
            )
            if not ok:
                self._stats(False, reason)
                self._send_http_error(403, "Forbidden", reason)
                return
            content_length = 0
            has_length = False
            for name, value in raw_headers:
                if name.lower() == "content-length":
                    try:
                        content_length = int(value.strip())
                    except ValueError:
                        self._send_http_error(400, "Bad Request", "content-length inválido")
                        return
                    if content_length < 0 or content_length > MAX_HTTP_BODY:
                        self._send_http_error(413, "Payload Too Large", "body grande")
                        return
                    has_length = True
                    break
            body = b""
            if content_length > 0:
                body = _read_exact(self.rfile, content_length, MAX_HTTP_BODY)
            elif method_u in {"POST", "PUT", "PATCH"} and not has_length:
                self._send_http_error(411, "Length Required", "falta Content-Length")
                return
            try:
                dst = self._connect_upstream(ips, port)
            except OSError:
                self._stats(False, "connect_failed")
                self._send_http_error(502, "Bad Gateway", "upstream falló")
                return
            self._stats(True)
            try:
                head = f"{method_u} {path_q} HTTP/1.1\r\n".encode("latin-1")
                out_headers = []
                had_host = False
                skip = {
                    "connection", "proxy-connection", "proxy-authorization",
                    "keep-alive", "content-length",
                }
                for name, value in raw_headers:
                    lower = name.lower()
                    if lower in skip:
                        continue
                    if lower == "host":
                        had_host = True
                    out_headers.append(
                        f"{name}: {value}\r\n".encode("latin-1")
                    )
                if not had_host:
                    out_headers.append(f"Host: {host}\r\n".encode("latin-1"))
                if has_length or method_u in {"POST", "PUT", "PATCH"}:
                    out_headers.append(
                        f"Content-Length: {len(body)}\r\n".encode("latin-1")
                    )
                out_headers.append(b"Connection: close\r\n\r\n")
                dst.settimeout(idle_s)
                dst.sendall(head + b"".join(out_headers) + body)
                while True:
                    try:
                        chunk = dst.recv(65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    self.connection.sendall(chunk)
            finally:
                try:
                    dst.close()
                except OSError:
                    pass
            return
        self._send_http_error(
            400,
            "Bad Request",
            "usar proxy con URL absoluta http://... o CONNECT",
        )


class _ThreadingUnixProxy(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class _ThreadingTCPProxy(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_proxy_server(
    server_address,
    campaign: Path,
    unix: bool = False,
    resolve_fn=None,
    idle_timeout_s: float = DEFAULT_IDLE_S,
    max_tunnel_s: float = DEFAULT_MAX_TUNNEL_S,
):
    cls = _ThreadingUnixProxy if unix else _ThreadingTCPProxy
    address = str(server_address) if unix else server_address
    srv = cls(address, ProxyHandler)
    srv.campaign = str(campaign)
    srv.resolve_fn = resolve_fn
    srv.idle_timeout_s = idle_timeout_s
    srv.max_tunnel_s = max_tunnel_s
    srv.stats = {"allowed": 0, "denied": 0, "recent_denied": []}
    srv.stats_lock = threading.Lock()
    if unix:
        os.chmod(str(server_address), 0o600)
    return srv


def bring_loopback_up() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # SIOCGIFFLAGS=0x8913 SIOCSIFFLAGS=0x8914 IFF_UP=1
        current = fcntl.ioctl(
            sock.fileno(), 0x8913, struct.pack("16sH14x", b"lo", 0)
        )
        flags = struct.unpack("16sH14x", current)[1]
        fcntl.ioctl(
            sock.fileno(),
            0x8914,
            struct.pack("16sH14x", b"lo", flags | 1),
        )
    finally:
        sock.close()


def make_proxychains_config(forward_port: int) -> str:
    return (
        "strict_chain\n"
        "quiet_mode\n"
        "tcp_read_time_out 15000\n"
        "tcp_connect_time_out 8000\n"
        "[ProxyList]\n"
        f"socks5 127.0.0.1 {int(forward_port)}\n"
    )


def build_bwrap_command(
    workdir: Path,
    run_tmp: Path,
    sock_path: Path,
    forward_port: int,
    inner_argv: list[str],
) -> list[str]:
    return [
        "bwrap",
        "--unshare-user",
        "--uid",
        "0",
        "--gid",
        "0",
        "--cap-add",
        "CAP_NET_ADMIN",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--bind",
        str(workdir),
        str(workdir),
        "--bind",
        str(run_tmp),
        str(run_tmp),
        "--chdir",
        str(workdir),
        "--",
        sys.executable,
        str(Path(__file__).resolve()),
        "_netns_runner",
        str(sock_path),
        str(forward_port),
        str(run_tmp / "proxychains.conf"),
        str(workdir),
        "--",
    ] + list(inner_argv)


class _ForwardToUnixHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(self.server.unix_sock_path)
            relay_bidirectional(
                self.request,
                sock,
                max_s=self.server.max_tunnel_s,
                idle_s=self.server.idle_timeout_s,
            )
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass


class _ForwardServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def _run_netns_runner(argv: list[str]) -> int:
    if len(argv) < 5 or argv[4] != "--":
        return 2
    sock_path = argv[0]
    forward_port = int(argv[1])
    conf_path = argv[2]
    workdir = argv[3]
    inner_cmd = argv[5:]
    try:
        bring_loopback_up()
    except OSError:
        print(
            "ERROR: no se pudo levantar lo en netns (faltó CAP_NET_ADMIN?)",
            file=sys.stderr,
        )
        return LOOPBACK_SETUP_FAILED_RC
    Path(conf_path).write_text(
        make_proxychains_config(forward_port), encoding="utf-8"
    )
    forward = _ForwardServer(("127.0.0.1", forward_port), _ForwardToUnixHandler)
    forward.unix_sock_path = sock_path
    forward.idle_timeout_s = DEFAULT_IDLE_S
    forward.max_tunnel_s = DEFAULT_MAX_TUNNEL_S
    thread = threading.Thread(
        target=forward.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
    )
    thread.start()
    env2 = dict(os.environ)
    for key in (
        "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
    ):
        env2.pop(key, None)
    purl = f"http://127.0.0.1:{forward_port}"
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        env2[key] = purl
    env2["no_proxy"] = ""
    env2["NO_PROXY"] = ""
    env2["TALOS_PROXYCHAINS_CONF"] = conf_path
    rc = 1
    try:
        proc = subprocess.Popen(
            inner_cmd,
            cwd=workdir,
            env=env2,
            stdin=subprocess.DEVNULL,
        )
        rc = proc.wait()
        if rc < 0:
            rc = 128 + (-rc)
    finally:
        try:
            forward.shutdown()
        except Exception:
            pass
        try:
            forward.server_close()
        except Exception:
            pass
    sys.stdout.flush()
    sys.stderr.flush()
    return int(rc)


def exec_in_netns(
    campaign: Path,
    inner_argv: list[str],
    forward_port: int = DEFAULT_FORWARD_PORT,
    tmp_parent: Path | None = None,
    capture: bool = False,
):
    campaign = Path(campaign)
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    if not inner_argv:
        print("falta comando", file=sys.stderr)
        return 2
    bwrap_bin = shutil.which("bwrap")
    if bwrap_bin is None:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "bwrap no instalado (instalar bubblewrap; opcional pacman -S bubblewrap en CachyOS sin sudo solo si el usuario lo autoriza)",
                }
            )
        )
        return SANDBOX_UNAVAILABLE_RC
    run_tmp = Path(
        tempfile.mkdtemp(prefix="tls-eg-", dir=str(tmp_parent) if tmp_parent else None)
    )
    if len(str(run_tmp / "eg.sock").encode()) > 100:
        shutil.rmtree(run_tmp, ignore_errors=True)
        run_tmp = Path(tempfile.mkdtemp(prefix="tls-eg-"))
    try:
        os.chmod(run_tmp, 0o700)
    except OSError:
        pass
    sock_path = run_tmp / "eg.sock"
    srv = make_proxy_server(sock_path, campaign, unix=True)
    thread = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
    )
    thread.start()
    workdir = campaign
    bwrap_cmd = build_bwrap_command(
        workdir, run_tmp, sock_path, int(forward_port), list(inner_argv)
    )
    bwrap_cmd[0] = bwrap_bin
    rc = 1
    out_text = ""
    err_text = ""
    try:
        if capture:
            proc = subprocess.Popen(
                bwrap_cmd,
                cwd=str(campaign),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                out_text, err_text = proc.communicate(timeout=60)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                out_text, err_text = proc.communicate()
                rc = 124
        else:
            proc = subprocess.Popen(
                bwrap_cmd,
                cwd=str(campaign),
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                rc = proc.wait()
            except KeyboardInterrupt:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                proc.wait()
                rc = 130
        if rc is None:
            rc = 1
        if rc < 0:
            rc = 128 + (-rc)
    finally:
        try:
            srv.shutdown()
        except Exception:
            pass
        try:
            srv.server_close()
        except Exception:
            pass
        shutil.rmtree(run_tmp, ignore_errors=True)
    if capture:
        return int(rc), out_text, err_text
    return int(rc)


def _cmd_exec(args) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("falta comando tras --", file=sys.stderr)
        return 2
    rc = exec_in_netns(
        Path(args.campaign), cmd, forward_port=args.forward_port
    )
    return int(rc)


def _cmd_serve(args) -> int:
    if args.bind != "127.0.0.1":
        print("ERROR: --bind solo admite 127.0.0.1", file=sys.stderr)
        return 2
    campaign = Path(args.campaign)
    srv = None
    unix_created = False
    try:
        if args.unix_socket:
            path = Path(args.unix_socket)
            if len(str(path).encode()) >= 100:
                print("ERROR: --unix-socket demasiado largo", file=sys.stderr)
                return 2
            if path.exists() and path.is_socket():
                path.unlink()
            srv = make_proxy_server(str(path), campaign, unix=True)
            unix_created = True
            print(
                json.dumps({"listening": str(path), "port": None}, ensure_ascii=False),
                flush=True,
            )
        else:
            srv = make_proxy_server((args.bind, args.port), campaign)
            print(
                json.dumps(
                    {
                        "listening": args.bind,
                        "port": int(srv.server_address[1]),
                    }
                ),
                flush=True,
            )
        srv.serve_forever(poll_interval=0.1)
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        if unix_created:
            try:
                Path(args.unix_socket).unlink(missing_ok=True)
            except OSError:
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="egress_proxy.py")
    sub = parser.add_subparsers(dest="command", required=True)
    execute = sub.add_parser("exec")
    execute.add_argument("--campaign", required=True)
    execute.add_argument("--forward-port", type=int, default=DEFAULT_FORWARD_PORT)
    execute.add_argument("cmd", nargs=argparse.REMAINDER)
    serve = sub.add_parser("serve")
    serve.add_argument("--campaign", required=True)
    serve.add_argument("--bind", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=0)
    serve.add_argument("--unix-socket", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else list(argv)
    if raw and raw[0] == "_netns_runner":
        return _run_netns_runner(raw[1:])
    args = build_parser().parse_args(raw)
    if args.command == "exec":
        return _cmd_exec(args)
    if args.command == "serve":
        return _cmd_serve(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
