#!/usr/bin/env python3
"""Opt-in persistent Python REPL over Unix sockets (no OS pipes, explicit reset)."""
from __future__ import annotations

import argparse
import ast
import contextlib
import io
import json
import os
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
import traceback
import uuid
from datetime import datetime
from http.cookies import SimpleCookie
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
TOOLS_DIR = REPO_ROOT / "tools"
sys.path.insert(0, str(SCRIPTS_DIR))
import jobs  # noqa: E402
from branch_runner import find_tagged_pids  # noqa: E402
from campaign_lib import write_text_atomic  # noqa: E402

MAX_CODE_CHARS = 100_000
MAX_FRAME_BYTES = 1_000_000
MAX_LINE_BYTES = 300_000
MAX_RESULT_STDOUT = 7000
MAX_RESULT_STDERR = 2000
MAX_RESULT_REPR = 1000
DEFAULT_EXEC_TIMEOUT_S = 20.0
MIN_EXEC_TIMEOUT_S = 1.0
MAX_EXEC_TIMEOUT_S = 120.0
DEFAULT_IDLE_EXIT_S = 1800
STATE_FILE_REL = "logs/pyexec-daemon.json"


class CappedStringIO(io.StringIO):
    def __init__(self, limit: int = 65536) -> None:
        super().__init__()
        self.limit = int(limit)
        self.truncated = False
        self._chars_kept = 0

    def write(self, s: str) -> int:
        text = str(s)
        n = len(text)
        avail = max(0, self.limit - self._chars_kept)
        if n > avail:
            if avail > 0:
                super().write(text[:avail])
                self._chars_kept += avail
            self.truncated = True
            return n
        super().write(text)
        self._chars_kept += n
        return n

    def getvalue_capped(self) -> tuple[str, bool]:
        return (super().getvalue()[: self.limit], bool(self.truncated))


def exec_in_namespace(code: str, ns: dict, max_stdout_store: int = 65536) -> dict:
    out_io = CappedStringIO(max_stdout_store)
    err_io = CappedStringIO(max_stdout_store)
    ok = True
    error = ""
    exit_caught = False
    result_value = None
    has_expr_result = False
    try:
        tree = ast.parse(str(code), filename="<talos-pyexec>", mode="exec")
        body_mod = None
        expr_code = None
        if tree.body and isinstance(tree.body[-1], ast.Expr):
            module = ast.Module(body=tree.body[:-1], type_ignores=[])
            body_mod = compile(
                ast.fix_missing_locations(module),
                "<talos-pyexec>",
                "exec",
            )
            expr_code = compile(
                ast.fix_missing_locations(ast.Expression(body=tree.body[-1].value)),
                "<talos-pyexec>",
                "eval",
            )
            has_expr_result = True
        else:
            body_mod = compile(tree, "<talos-pyexec>", "exec")
        with contextlib.redirect_stdout(out_io), contextlib.redirect_stderr(err_io):
            try:
                if body_mod is not None:
                    exec(body_mod, ns, ns)
                if expr_code is not None:
                    result_value = eval(expr_code, ns, ns)
            except SystemExit as exc:
                ok = False
                exit_caught = True
                error = f"SystemExit({exc.code}) capturado; el worker sigue vivo"
            except BaseException as exc:  # noqa: BLE001
                ok = False
                formatted = "".join(
                    traceback.format_exception_only(type(exc), exc)
                )
                context = "\n".join(traceback.format_exc(limit=4).splitlines()[-6:])
                error = (formatted + context).replace("\r", "")[-950:]
    except SyntaxError as exc:
        ok = False
        error = "".join(traceback.format_exception_only(type(exc), exc))[-950:]
    o_full, o_trunc = out_io.getvalue_capped()
    e_full, e_trunc = err_io.getvalue_capped()
    o_str = o_full[:MAX_RESULT_STDOUT]
    e_str = e_full[:MAX_RESULT_STDERR]
    o_trunc = o_trunc or len(o_full) > MAX_RESULT_STDOUT
    e_trunc = e_trunc or len(e_full) > MAX_RESULT_STDERR
    repr_str = ""
    if ok and has_expr_result:
        try:
            r = repr(result_value)
        except Exception:  # noqa: BLE001
            r = "<repr-error>"
        repr_str = r[:MAX_RESULT_REPR]
    return {
        "ok": ok,
        "stdout": o_str,
        "stderr": e_str,
        "result_repr": repr_str,
        "error": error,
        "stdout_truncated": o_trunc,
        "stderr_truncated": e_trunc,
        "exit_caught": exit_caught,
    }


def send_frame(sock: socket.socket, obj: dict) -> None:
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise ValueError("trama demasiado grande")
    sock.sendall(struct.pack("!I", len(body)) + body)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise EOFError("EOF inesperado")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock: socket.socket) -> dict:
    hdr = recv_exact(sock, 4)
    n = struct.unpack("!I", hdr)[0]
    if n == 0 or n > MAX_FRAME_BYTES:
        raise ValueError("trama demasiado grande o vacía")
    body = recv_exact(sock, n)
    obj = json.loads(body.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("trama no es objeto")
    return obj


class SessionClient:
    def __init__(self, campaign) -> None:
        self.campaign = Path(campaign).resolve()
        self.cookies: dict[str, str] = {}
        if str(TOOLS_DIR) not in sys.path:
            sys.path.insert(0, str(TOOLS_DIR))

    def request(self, method: str, url: str, **kwargs) -> dict:
        from taloslab import http as _th

        headers = dict(kwargs.pop("headers", None) or {})
        if self.cookies and not any(str(k).lower() == "cookie" for k in headers):
            parts = []
            for key, value in sorted(self.cookies.items()):
                if any(ch in str(key) + str(value) for ch in "\r\n;"):
                    continue
                parts.append(f"{key}={value}")
            if parts:
                headers["Cookie"] = "; ".join(parts)
        result = _th.request(
            method, url, campaign=self.campaign, headers=headers, **kwargs
        )
        set_cookies: list[str] = []
        evidence_dir = result.get("evidence_dir")
        if evidence_dir:
            try:
                record = json.loads(
                    (Path(evidence_dir) / "record.json").read_text(encoding="utf-8")
                )
                response_headers = record["log"]["entries"][0]["response"].get(
                    "headers", []
                )
                if isinstance(response_headers, list):
                    for header in response_headers:
                        if (
                            isinstance(header, dict)
                            and str(header.get("name", "")).lower() == "set-cookie"
                        ):
                            set_cookies.append(str(header.get("value", "")))
            except Exception:  # noqa: BLE001
                pass
        if not set_cookies:
            headers_map = result.get("headers")
            if isinstance(headers_map, dict):
                for key, value in headers_map.items():
                    if str(key).lower() == "set-cookie":
                        set_cookies.append(str(value))
        for sc in set_cookies:
            jar = SimpleCookie()
            try:
                jar.load(sc)
            except Exception:  # noqa: BLE001
                continue
            for key, morsel in jar.items():
                if not morsel.value or str(morsel["max-age"]) == "0":
                    self.cookies.pop(key, None)
                else:
                    self.cookies[key] = morsel.value
        return result

    def get(self, url: str, **kw) -> dict:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> dict:
        return self.request("POST", url, **kw)


def _worker_main(argv: list[str]) -> int:
    campaign = Path(argv[0]).resolve()
    tools_dir = Path(argv[1]).resolve()
    ctrl_fd = int(os.environ["TALOS_PYEXEC_CTRL_FD"])
    try:
        ctrl_sock = socket.socket(fileno=ctrl_fd)
        os.set_inheritable(ctrl_sock.fileno(), False)
    except OSError:
        return 1
    ns: dict = {
        "__name__": "__main__",
        "__builtins__": __builtins__,
        "campaign": str(campaign),
        "talos_root": str(REPO_ROOT),
    }
    try:
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        from taloslab import http as talos_http

        ns["talos_http"] = talos_http
        ns["session"] = SessionClient(campaign)
    except Exception as exc:  # noqa: BLE001
        ns["talos_error"] = str(exc)
    try:
        send_frame(ctrl_sock, {"ready": True, "pid": os.getpid()})
    except OSError:
        os._exit(1)
    while True:
        try:
            msg = recv_frame(ctrl_sock)
        except (EOFError, OSError, ValueError):
            break
        mtype = msg.get("type")
        if mtype == "ping":
            try:
                send_frame(ctrl_sock, {"pong": True})
            except OSError:
                break
            continue
        if mtype == "exec":
            code = str(msg.get("code", ""))
            if len(code) > MAX_CODE_CHARS:
                res = {
                    "ok": False,
                    "stdout": "",
                    "stderr": "",
                    "result_repr": "",
                    "error": "codigo demasiado largo",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                    "exit_caught": False,
                }
            else:
                res = exec_in_namespace(code, ns)
            try:
                send_frame(ctrl_sock, res)
            except OSError:
                os._exit(1)
    try:
        ctrl_sock.close()
    except OSError:
        pass
    # Deliberate hard exit: snippets may leave non-daemon threads behind.
    os._exit(0)


def _kill_tagged(wid: str) -> None:
    current = os.getpid()
    parent = os.getppid()
    for pid in find_tagged_pids("TALOS_PYEXEC_WID", wid):
        if pid in {current, parent}:
            continue
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


class PyExecRuntime:
    def __init__(self, campaign: Path, idle_exit_s: int = DEFAULT_IDLE_EXIT_S) -> None:
        self.campaign = Path(campaign).resolve()
        self.idle_exit_s = int(idle_exit_s)
        self.worker_proc: subprocess.Popen | None = None
        self.worker_sock: socket.socket | None = None
        self.worker_id = ""
        self.exec_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.last_request_monotonic = time.monotonic()
        self.server = None
        self.rt_dir: Path | None = None
        self.sock_path: Path | None = None

    def _spawn_worker(self) -> None:
        parent_sock, child_sock = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_STREAM
        )
        wid = "w" + uuid.uuid4().hex[:12]
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in {"TALOS_PYEXEC_WID", "TALOS_PYEXEC_CTRL_FD"}
        }
        env["TALOS_PYEXEC_CTRL_FD"] = str(child_sock.fileno())
        env["TALOS_PYEXEC_WID"] = wid
        try:
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    str(Path(__file__).resolve()),
                    "_worker",
                    str(self.campaign),
                    str(TOOLS_DIR),
                ],
                env=env,
                cwd=str(self.campaign),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                pass_fds=(child_sock.fileno(),),
                start_new_session=True,
                close_fds=True,
            )
        except Exception:
            parent_sock.close()
            child_sock.close()
            raise
        child_sock.close()
        parent_sock.settimeout(10.0)
        try:
            ready = recv_frame(parent_sock)
            if not ready.get("ready"):
                raise RuntimeError("worker no envió ready")
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
            parent_sock.close()
            _kill_tagged(wid)
            raise RuntimeError("worker no arrancó en 10s")
        parent_sock.settimeout(None)
        self.worker_proc = proc
        self.worker_sock = parent_sock
        self.worker_id = wid

    def _kill_worker(self, proc: subprocess.Popen | None, sock, wid: str) -> None:
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, OSError):
                pass
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        _kill_tagged(wid)
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except Exception:
                pass

    def restart_worker(self, reason: str = "manual") -> dict:
        del reason
        old_proc = self.worker_proc
        old_sock = self.worker_sock
        old_wid = self.worker_id
        self.worker_proc = None
        self.worker_sock = None
        self.worker_id = ""
        self._kill_worker(old_proc, old_sock, old_wid)
        self._spawn_worker()
        return {"worker_pid": self.worker_proc.pid}

    def run_exec(self, code: str, timeout_s: float) -> dict:
        if (
            self.worker_proc is None
            or self.worker_sock is None
            or jobs.stat_info(self.worker_proc.pid) is None
        ):
            self.restart_worker("spawn")
        sock = self.worker_sock
        proc = self.worker_proc
        assert sock is not None and proc is not None
        box: list = []
        event = threading.Event()

        def _reader() -> None:
            try:
                box.append(recv_frame(sock))
            except Exception as exc:  # noqa: BLE001
                box.append({"__transport_error__": type(exc).__name__})
            finally:
                event.set()

        try:
            send_frame(sock, {"type": "exec", "code": code})
        except OSError:
            self.restart_worker("send_failed")
            return {
                "ok": False,
                "timeout": False,
                "state_reset": True,
                "worker_dead_reset": True,
                "error": "worker muerto; reiniciado limpio",
                "worker_pid": self.worker_proc.pid if self.worker_proc else None,
            }
        thread = threading.Thread(target=_reader, daemon=True)
        thread.start()
        finished = event.wait(timeout_s)
        if finished and box and "__transport_error__" not in box[0]:
            res = dict(box[0])
            res.update(
                {
                    "state_reset": False,
                    "timeout": False,
                    "worker_pid": proc.pid,
                }
            )
            return res
        if not finished:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.restart_worker("timeout")
            thread.join(timeout=2.0)
            return {
                "ok": False,
                "timeout": True,
                "state_reset": True,
                "worker_restarted": True,
                "stdout": "",
                "stderr": "",
                "result_repr": "",
                "error": (
                    f"timeout tras {timeout_s:.1f}s: worker terminado y reiniciado "
                    "limpio; las variables anteriores ya no existen"
                ),
                "worker_pid": self.worker_proc.pid if self.worker_proc else None,
            }
        self.restart_worker("crash")
        thread.join(timeout=2.0)
        return {
            "ok": False,
            "timeout": False,
            "state_reset": True,
            "worker_restarted": True,
            "error": (
                "worker murio de forma inesperada y fue reiniciado limpio; "
                "variables previas perdidas"
            ),
            "worker_pid": self.worker_proc.pid if self.worker_proc else None,
        }

    def shutdown(self) -> None:
        self.stop_event.set()
        old_proc = self.worker_proc
        old_sock = self.worker_sock
        old_wid = self.worker_id
        self.worker_proc = None
        self.worker_sock = None
        self.worker_id = ""
        self._kill_worker(old_proc, old_sock, old_wid)
        if self.server is not None:
            try:
                self.server.server_close()
            except Exception:
                pass


class _RequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        owner: PyExecRuntime = self.server.owner
        owner.last_request_monotonic = time.monotonic()
        try:
            line = self.rfile.readline(MAX_LINE_BYTES + 1)
            if len(line) > MAX_LINE_BYTES:
                self._reply({"ok": False, "error": "linea demasiado grande"})
                return
            req = json.loads(line.decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError("json invalido")
        except Exception:
            self._reply({"ok": False, "error": "json invalido"})
            return
        action = str(req.get("action", "") or "")
        if action == "status":
            worker_alive = bool(
                owner.worker_proc is not None
                and jobs.stat_info(owner.worker_proc.pid) is not None
                and jobs.stat_info(owner.worker_proc.pid)["state"] != "Z"
            )
            self._reply(
                {
                    "ok": True,
                    "worker_alive": worker_alive,
                    "worker_pid": owner.worker_proc.pid if owner.worker_proc else None,
                    "exec_busy": owner.exec_lock.locked(),
                    "pid": os.getpid(),
                    "sock_path": str(owner.sock_path or ""),
                }
            )
            return
        if action in {"exec", "reset"}:
            if not owner.exec_lock.acquire(blocking=False):
                self._reply(
                    {
                        "ok": False,
                        "error": "worker ocupado con otra ejecucion en curso",
                        "busy": True,
                    }
                )
                return
            try:
                if action == "reset":
                    outcome = owner.restart_worker("manual_reset")
                    self._reply(
                        {
                            "ok": True,
                            "state_reset": True,
                            "worker_pid": outcome["worker_pid"],
                        }
                    )
                    return
                code = str(req.get("code", "") or "")
                if not isinstance(req.get("code"), str) or len(code) > MAX_CODE_CHARS:
                    self._reply(
                        {"ok": False, "error": "codigo invalido o demasiado largo"}
                    )
                    return
                try:
                    timeout_s = float(
                        req.get("timeout_s", DEFAULT_EXEC_TIMEOUT_S)
                        or DEFAULT_EXEC_TIMEOUT_S
                    )
                except (TypeError, ValueError):
                    timeout_s = DEFAULT_EXEC_TIMEOUT_S
                timeout_s = max(MIN_EXEC_TIMEOUT_S, min(MAX_EXEC_TIMEOUT_S, timeout_s))
                self._reply(owner.run_exec(code, timeout_s))
            except Exception as exc:  # noqa: BLE001
                self._reply({"ok": False, "error": f"error interno: {exc}"})
            finally:
                owner.exec_lock.release()
            return
        if action == "shutdown":
            self._reply({"ok": True, "shutting_down": True})
            owner.stop_event.set()
            return
        self._reply({"ok": False, "error": "accion desconocida"})

    def _reply(self, obj: dict) -> None:
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n"
        try:
            self.connection.sendall(data)
        except OSError:
            pass


class _DaemonUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def send_request(
    sock_path: str, req: dict, timeout: float = 130.0
) -> dict:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(sock_path)
        sock.sendall(
            (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
        )
        sock.shutdown(socket.SHUT_WR)
        buf = bytearray()
        while len(buf) <= MAX_LINE_BYTES:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                break
        line = bytes(buf).split(b"\n", 1)[0]
        if len(line) > MAX_LINE_BYTES:
            raise ValueError("respuesta demasiado grande")
        data = json.loads(line.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("respuesta invalida")
        return data
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _state_path(campaign: Path) -> Path:
    return Path(campaign) / STATE_FILE_REL


def _read_state(campaign: Path) -> dict | None:
    try:
        data = json.loads(_state_path(campaign).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _daemon_alive_status(campaign: Path) -> dict | None:
    state = _read_state(campaign)
    if not state:
        return None
    try:
        pid = int(state.get("pid", 0) or 0)
        starttime = int(state.get("starttime", -1))
    except (TypeError, ValueError):
        return None
    info = jobs.stat_info(pid) if pid > 0 else None
    if not info or info["state"] == "Z" or info["starttime"] != starttime:
        return None
    try:
        reply = send_request(
            str(state.get("sock_path", "")), {"action": "status"}, timeout=3.0
        )
    except Exception:
        return None
    if reply.get("ok") and int(reply.get("pid", -1)) == pid:
        reply.setdefault("sock_path", str(state.get("sock_path", "")))
        return reply
    return None


def ensure_daemon(
    campaign: Path, idle_exit_s: int = DEFAULT_IDLE_EXIT_S
) -> dict:
    campaign = Path(campaign).resolve()
    status = _daemon_alive_status(campaign)
    if status:
        return status
    rt_dir = Path(tempfile.mkdtemp(prefix="talpy-"))
    try:
        os.chmod(rt_dir, 0o700)
    except OSError:
        pass
    sock_path = rt_dir / "api.sock"
    try:
        job = jobs.start_job(
            campaign,
            argv=[
                sys.executable,
                str(Path(__file__).resolve()),
                "daemon-internal",
                "--campaign",
                str(campaign),
                "--runtime-dir",
                str(rt_dir),
                "--idle-exit-s",
                str(int(idle_exit_s)),
            ],
            name="pyexec-daemon",
            keep=True,
            ttl_s=max(1800, int(idle_exit_s) * 2),
            wait_ready_s=0.0,
        )
    except Exception as exc:  # noqa: BLE001
        shutil.rmtree(rt_dir, ignore_errors=True)
        raise RuntimeError(f"no se pudo lanzar daemon py_exec: {exc}") from exc
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and not sock_path.exists():
        time.sleep(0.1)
    while time.monotonic() < deadline:
        try:
            reply = send_request(
                str(sock_path), {"action": "status"}, timeout=5.0
            )
            if reply.get("ok"):
                reply.setdefault("sock_path", str(sock_path))
                return reply
        except Exception:
            pass
        time.sleep(0.2)
    try:
        jobs.stop_job(
            campaign,
            str(job.get("job_id", "")),
            reason="pyexec_arranque_fallido",
        )
    except Exception:
        pass
    shutil.rmtree(rt_dir, ignore_errors=True)
    raise RuntimeError("daemon py_exec no arranco en 10s")


def _daemon_internal(campaign: Path, rt_dir: Path, idle_exit_s: int) -> int:
    runtime = PyExecRuntime(campaign, idle_exit_s=idle_exit_s)
    runtime.rt_dir = rt_dir
    sock_path = rt_dir / "api.sock"
    runtime.sock_path = sock_path
    if sock_path.exists():
        try:
            sock_path.unlink()
        except OSError:
            pass
    server = _DaemonUnixServer(str(sock_path), _RequestHandler)
    server.owner = runtime
    server.timeout = 0.2
    runtime.server = server
    try:
        os.chmod(str(sock_path), 0o600)
    except OSError:
        pass
    try:
        runtime._spawn_worker()
    except Exception:
        try:
            server.server_close()
        except Exception:
            pass
        shutil.rmtree(rt_dir, ignore_errors=True)
        return 1
    info = jobs.stat_info(os.getpid()) or {}
    write_text_atomic(
        _state_path(campaign),
        json.dumps(
            {
                "pid": os.getpid(),
                "pgid": os.getpgid(0),
                "starttime": info.get("starttime", 0),
                "job_id": os.environ.get("TALOS_JOB_ID", ""),
                "sock_path": str(sock_path),
                "rt_dir": str(rt_dir),
                "worker_pid": runtime.worker_proc.pid if runtime.worker_proc else None,
                "created_ts": datetime.now().astimezone().isoformat(
                    timespec="seconds"
                ),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
    )
    def _signal_stop(_signum, _frame):
        runtime.stop_event.set()

    try:
        signal.signal(signal.SIGTERM, _signal_stop)
        signal.signal(signal.SIGINT, _signal_stop)
    except (ValueError, OSError):
        pass
    try:
        while not runtime.stop_event.is_set():
            if (
                int(idle_exit_s) > 0
                and time.monotonic() - runtime.last_request_monotonic
                > int(idle_exit_s)
            ):
                break
            try:
                server.handle_request()
            except Exception:
                continue
    finally:
        runtime.shutdown()
        try:
            sock_path.unlink(missing_ok=True)
        except OSError:
            pass
        state = _read_state(campaign)
        if isinstance(state, dict) and int(state.get("pid", -1) or -1) == os.getpid():
            try:
                _state_path(campaign).unlink(missing_ok=True)
            except OSError:
                pass
        shutil.rmtree(rt_dir, ignore_errors=True)
    return 0


def _require_enabled(environ=None) -> bool:
    source = os.environ if environ is None else environ
    return str(source.get("TALOS_PY_EXEC", "0") or "0").strip().lower() in {
        "1", "true", "yes", "on"
    }


def _disabled_payload() -> dict:
    return {
        "ok": False,
        "disabled": True,
        "error": (
            "py_exec esta deshabilitado; el operador debe exportar TALOS_PY_EXEC=1 "
            "para usarlo (prohibido en V1 oficial)"
        ),
    }


def _print_json(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _cmd_eval(args) -> int:
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        _print_json({"ok": False, "error": f"no existe campaña {campaign}"})
        return 2
    if not _require_enabled():
        _print_json(_disabled_payload())
        return 3
    if args.code is not None:
        code = args.code
    else:
        path = Path(args.code_file)
        if not path.is_absolute():
            path = campaign / path
        resolved = path.resolve()
        try:
            resolved.relative_to(campaign)
        except ValueError:
            _print_json(
                {
                    "ok": False,
                    "error": "code-file debe estar dentro de la campaña",
                }
            )
            return 2
        if not resolved.is_file():
            _print_json({"ok": False, "error": "code-file inexistente"})
            return 2
        code = resolved.read_text(encoding="utf-8")
    if len(code) > MAX_CODE_CHARS:
        _print_json({"ok": False, "error": "codigo demasiado largo"})
        return 2
    timeout_s = float(args.timeout_s or DEFAULT_EXEC_TIMEOUT_S)
    timeout_s = max(MIN_EXEC_TIMEOUT_S, min(MAX_EXEC_TIMEOUT_S, timeout_s))
    try:
        status = ensure_daemon(campaign)
    except RuntimeError as exc:
        _print_json({"ok": False, "error": str(exc)})
        return 1
    sock_path = status.get("sock_path") or ""
    try:
        result = send_request(
            str(sock_path),
            {"action": "exec", "code": code, "timeout_s": timeout_s},
            timeout=max(timeout_s + 45.0, 60.0),
        )
    except Exception as exc:  # noqa: BLE001
        _print_json({"ok": False, "error": f"fallo de comunicación: {exc}"})
        return 1
    _print_json(result)
    if result.get("ok"):
        return 0
    if result.get("timeout") or result.get("state_reset"):
        return 10
    return 1


def _cmd_status(args) -> int:
    campaign = Path(args.campaign).resolve()
    status = _daemon_alive_status(campaign)
    if status:
        _print_json({**status, "daemon_running": True})
    else:
        _print_json({"daemon_running": False})
    return 0


def _cmd_stop(args) -> int:
    campaign = Path(args.campaign).resolve()
    state = _read_state(campaign)
    if not state:
        _print_json({"ok": True, "already_stopped": True})
        return 0
    sock_path = str(state.get("sock_path", "") or "")
    try:
        if sock_path:
            send_request(sock_path, {"action": "shutdown"}, timeout=5.0)
    except Exception:
        pass
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline and _state_path(campaign).exists():
        time.sleep(0.2)
    remaining = _read_state(campaign)
    if remaining:
        job_id = str(remaining.get("job_id", "") or "")
        if job_id:
            try:
                jobs.stop_job(campaign, job_id, reason="py_exec_stop_cli")
            except Exception:
                pass
        else:
            try:
                pid = int(remaining.get("pid", 0) or 0)
                starttime = int(remaining.get("starttime", -1))
                info = jobs.stat_info(pid) if pid > 0 else None
                if info and info["starttime"] == starttime:
                    os.killpg(int(remaining.get("pgid", pid)), signal.SIGKILL)
            except Exception:
                pass
        try:
            _state_path(campaign).unlink(missing_ok=True)
        except OSError:
            pass
    _print_json({"ok": True, "stopped": True})
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="py_exec.py")
    sub = parser.add_subparsers(dest="command", required=True)
    evaluate = sub.add_parser("eval")
    evaluate.add_argument("--campaign", required=True)
    group = evaluate.add_mutually_exclusive_group(required=True)
    group.add_argument("--code", default=None)
    group.add_argument("--code-file", default=None)
    evaluate.add_argument("--timeout-s", type=float, default=DEFAULT_EXEC_TIMEOUT_S)
    start = sub.add_parser("start")
    start.add_argument("--campaign", required=True)
    status = sub.add_parser("status")
    status.add_argument("--campaign", required=True)
    reset = sub.add_parser("reset")
    reset.add_argument("--campaign", required=True)
    stop = sub.add_parser("stop")
    stop.add_argument("--campaign", required=True)
    daemon = sub.add_parser("daemon-internal")
    daemon.add_argument("--campaign", required=True)
    daemon.add_argument("--runtime-dir", required=True)
    daemon.add_argument("--idle-exit-s", type=int, default=DEFAULT_IDLE_EXIT_S)
    return parser


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else list(argv)
    if raw and raw[0] == "_worker":
        return _worker_main(raw[1:])
    args = build_parser().parse_args(raw)
    campaign = Path(args.campaign).resolve()
    if args.command == "daemon-internal":
        return _daemon_internal(
            campaign, Path(args.runtime_dir).resolve(), args.idle_exit_s
        )
    if args.command == "status":
        return _cmd_status(args)
    if args.command == "stop":
        return _cmd_stop(args)
    if not _require_enabled():
        _print_json(_disabled_payload())
        return 3
    if args.command == "eval":
        return _cmd_eval(args)
    if args.command == "start":
        if not campaign.is_dir():
            _print_json({"ok": False, "error": "campaña inexistente"})
            return 2
        try:
            status = ensure_daemon(campaign)
        except RuntimeError as exc:
            _print_json({"ok": False, "error": str(exc)})
            return 1
        _print_json({**status, "daemon_running": True})
        return 0
    if args.command == "reset":
        if not campaign.is_dir():
            _print_json({"ok": False, "error": "campaña inexistente"})
            return 2
        try:
            status = ensure_daemon(campaign)
            reply = send_request(
                str(status.get("sock_path", "")),
                {"action": "reset"},
                timeout=15.0,
            )
        except Exception as exc:  # noqa: BLE001
            _print_json({"ok": False, "error": str(exc)})
            return 1
        _print_json(reply)
        return 0 if reply.get("ok") else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
