#!/usr/bin/env python3
"""Background job/tunnel supervisor with safe process identity."""
from __future__ import annotations

import argparse
import errno
import fcntl
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
from branch_runner import find_tagged_pids  # noqa: E402
from campaign_lib import read_table, write_text_atomic  # noqa: E402
from scope import in_scope_ip, target_info  # noqa: E402

JOBS_DIR_REL = "logs/jobs"
REGISTRY_LOCK_NAME = ".registry.lock"
MAX_ACTIVE_JOBS = 4
DEFAULT_TTL_S = 1800
DEFAULT_GRACE_S = 2.0
TAG_ENV = "TALOS_JOB_ID"
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class JobsError(RuntimeError):
    def __init__(self, message: str, code: str = "invalid") -> None:
        super().__init__(message)
        self.code = code


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def jobs_dir(campaign: Path) -> Path:
    path = Path(campaign) / JOBS_DIR_REL
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _job_path(campaign: Path, job_id: str) -> Path:
    return jobs_dir(campaign) / f"{job_id}.json"


@contextmanager
def registry_lock(campaign: Path):
    directory = jobs_dir(campaign)
    lock_path = directory / REGISTRY_LOCK_NAME
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def stat_info(pid: int) -> dict | None:
    try:
        text = Path(f"/proc/{int(pid)}/stat").read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    right = text.rfind(")")
    if right < 0:
        return None
    parts = text[right + 1 :].strip().split()
    if len(parts) < 20:
        return None
    try:
        return {
            "state": parts[0],
            "ppid": int(parts[1]),
            "pgrp": int(parts[2]),
            "starttime": int(parts[19]),
        }
    except (ValueError, IndexError):
        return None


def proc_info(pid: int) -> tuple[str, int] | None:
    info = stat_info(pid)
    if info is None:
        return None
    return str(info["state"]), int(info["starttime"])


def process_group_pids(pgid: int) -> list[int]:
    proc = Path("/proc")
    if not proc.is_dir():
        return []
    pids: list[int] = []
    try:
        entries = list(proc.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        info = stat_info(int(entry.name))
        if info is not None and info["pgrp"] == int(pgid):
            pids.append(int(entry.name))
    return sorted(pids)


def _alive(pid: int) -> bool:
    info = stat_info(pid)
    return info is not None and info["state"] != "Z"


def job_live_pids(job: dict) -> list[int]:
    job_id = str(job.get("job_id", "") or "")
    tag_pids = {
        int(pid)
        for pid in find_tagged_pids(TAG_ENV, job_id)
        if _alive(int(pid))
    }
    try:
        leader_pid = int(job.get("pid", 0) or 0)
        leader_start = int(job.get("starttime", -1))
        job_pgid = int(job.get("pgid", 0) or 0)
    except (TypeError, ValueError):
        leader_pid = leader_start = job_pgid = 0
    leader_ok = False
    if leader_pid > 0:
        leader_info = stat_info(leader_pid)
        leader_ok = bool(
            leader_info is not None
            and leader_info["state"] != "Z"
            and leader_info["starttime"] == leader_start
        )
    group_pids = set()
    if leader_ok and job_pgid > 0:
        group_pids = {
            int(pid) for pid in process_group_pids(job_pgid) if _alive(int(pid))
        }
    return sorted(pid for pid in (tag_pids | group_pids) if _alive(pid))


def port_available(port: int, host: str = "127.0.0.1") -> bool:
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def tcp_reachable(port: int, host: str = "127.0.0.1", timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _sanitized_name(name: str) -> str:
    return re.sub(r"[^a-z0-9._-]", "-", str(name or "").lower())[:40] or "job"


def _validate_argv(campaign: Path, argv: list[str]) -> None:
    if not isinstance(argv, list) or not argv:
        raise JobsError("argv vacío", code="invalid")
    if any(not isinstance(item, str) or "\x00" in item for item in argv) or any(
        not item for item in argv
    ):
        raise JobsError("argv contiene elementos inválidos", code="invalid")
    executable = argv[0]
    if "/" in executable:
        path = Path(executable)
        if not path.is_file() or not os.access(path, os.X_OK):
            raise JobsError(
                f"comando no encontrado en PATH: {executable}", code="invalid"
            )
    elif shutil.which(executable) is None:
        raise JobsError(
            f"comando no encontrado en PATH: {executable}", code="invalid"
        )
    info = target_info(campaign)
    for token in IPV4_RE.findall(" ".join(argv)):
        try:
            ip = ipaddress.ip_address(token)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            continue
        if not in_scope_ip(str(ip), info):
            raise JobsError(
                f"scope_blocked: IP fuera de alcance en argv: {ip}",
                code="scope_blocked",
            )


def _new_job_id(campaign: Path) -> str:
    while True:
        candidate = "j" + time.strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)
        if not _job_path(campaign, candidate).exists():
            return candidate


def start_job(
    campaign: Path,
    argv: list[str],
    name: str,
    ports: list[int] | None = None,
    intent_id: str = "",
    keep: bool = False,
    ttl_s: int = DEFAULT_TTL_S,
    wait_ready_s: float = 0.0,
) -> dict:
    campaign = Path(campaign)
    _validate_argv(campaign, argv)
    clean_name = _sanitized_name(name)
    clean_ports: list[int] = []
    for port in ports or []:
        try:
            value = int(port)
        except (TypeError, ValueError) as exc:
            raise JobsError("puerto inválido", code="invalid") from exc
        if not (1 <= value <= 65535):
            raise JobsError("puerto inválido", code="invalid")
        if value not in clean_ports:
            clean_ports.append(value)
    job_id = ""
    proc: subprocess.Popen | None = None
    with registry_lock(campaign):
        active = 0
        for path in sorted(jobs_dir(campaign).glob("*.json")):
            try:
                item = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(item, dict) and job_live_pids(item):
                active += 1
        if active >= MAX_ACTIVE_JOBS:
            raise JobsError("máximo 4 jobs activos; detener uno antes", code="limit")
        for port in clean_ports:
            if not port_available(port):
                raise JobsError(
                    f"puerto {port} ya está ocupado en 127.0.0.1; no se lanza para evitar doble listener",
                    code="port_busy",
                )
        job_id = _new_job_id(campaign)
        benv = {
            key: value
            for key, value in os.environ.items()
            if key != TAG_ENV
            and not key.upper().endswith("_API_KEY")
            and not key.upper().endswith("_SECRET_KEY")
        }
        benv[TAG_ENV] = job_id
        benv["TALOS_ROOT"] = str(REPO_ROOT)
        log_path = jobs_dir(campaign) / f"{job_id}.log"
        try:
            with open(log_path, "ab", buffering=0) as handle:
                proc = subprocess.Popen(
                    argv,
                    cwd=str(campaign),
                    env=benv,
                    stdin=subprocess.DEVNULL,
                    stdout=handle,
                    stderr=handle,
                    start_new_session=True,
                )
        except OSError as exc:
            try:
                log_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise JobsError(f"no se pudo lanzar el job: {exc}", code="invalid") from exc
        info = stat_info(proc.pid)
        if info is None:
            try:
                proc.kill()
            except OSError:
                pass
            raise JobsError("no se pudo leer identidad /proc del job", code="invalid")
        ttl = max(30, min(86400, int(ttl_s)))
        payload = {
            "version": 1,
            "job_id": job_id,
            "name": clean_name,
            "argv": list(argv),
            "pid": int(proc.pid),
            "pgid": int(os.getpgid(proc.pid)),
            "starttime": int(info["starttime"]),
            "intent_id": str(intent_id or ""),
            "keep": bool(keep),
            "ports": clean_ports,
            "created_ts": _now_iso(),
            "deadline_ts": time.time() + ttl,
            "stopped_ts": "",
            "stop_reason": "",
            "status": "starting",
            "healthy": False,
        }
        write_text_atomic(
            _job_path(campaign, job_id),
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        )
    healthy = False
    if clean_ports and float(wait_ready_s) > 0:
        deadline = time.monotonic() + min(float(wait_ready_s), 30.0)
        while time.monotonic() < deadline:
            if all(tcp_reachable(port) for port in clean_ports):
                healthy = True
                break
            if not job_live_pids(payload):
                break
            time.sleep(0.2)
    with registry_lock(campaign):
        path = _job_path(campaign, job_id)
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            current = payload
        current["status"] = "running"
        current["healthy"] = healthy
        write_text_atomic(path, json.dumps(current, ensure_ascii=False, indent=2) + "\n")
        payload = current
    result = dict(payload)
    result["alive"] = bool(job_live_pids(payload))
    return result


def _load_job_locked(campaign: Path, job_id: str) -> tuple[Path, dict]:
    path = _job_path(campaign, job_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise JobsError("job inexistente", code="not_found") from exc
    if not isinstance(data, dict):
        raise JobsError("job inexistente", code="not_found")
    return path, data


def _stop_job_locked(
    campaign: Path,
    job_id: str,
    grace_s: float = DEFAULT_GRACE_S,
    reason: str = "stop manual",
) -> dict:
    path, job = _load_job_locked(campaign, job_id)
    pids = job_live_pids(job)
    if not pids:
        previous_reason = str(job.get("stop_reason", "") or "")
        job["status"] = "stopped" if previous_reason else "exited"
        if not job.get("stopped_ts"):
            job["stopped_ts"] = _now_iso()
        write_text_atomic(path, json.dumps(job, ensure_ascii=False, indent=2) + "\n")
        return {
            "job_id": job_id,
            "stopped": True,
            "already_exited": True,
            "killed_pids": [],
            "remaining_pids": [],
        }
    current_pid = os.getpid()
    parent_pid = os.getppid()
    pids_to_signal = [p for p in pids if p not in {current_pid, parent_pid}]
    for pid in pids_to_signal:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    deadline = time.monotonic() + max(0.0, float(grace_s))
    while time.monotonic() < deadline and job_live_pids(job):
        time.sleep(0.1)
    for pid in job_live_pids(job):
        if pid in {current_pid, parent_pid}:
            continue
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    kill_deadline = time.monotonic() + 1.5
    while time.monotonic() < kill_deadline and job_live_pids(job):
        time.sleep(0.1)
    job["status"] = "stopped"
    job["stop_reason"] = str(reason)
    job["stopped_ts"] = _now_iso()
    write_text_atomic(path, json.dumps(job, ensure_ascii=False, indent=2) + "\n")
    return {
        "job_id": job_id,
        "stopped": True,
        "already_exited": False,
        "killed_pids": pids,
        "remaining_pids": job_live_pids(job),
    }


def stop_job(
    campaign: Path,
    job_id: str,
    grace_s: float = DEFAULT_GRACE_S,
    reason: str = "stop manual",
) -> dict:
    with registry_lock(Path(campaign)):
        return _stop_job_locked(Path(campaign), job_id, grace_s, reason)


def list_jobs(
    campaign: Path, active_only: bool = False, healthcheck: bool = False
) -> list[dict]:
    campaign = Path(campaign)
    directory = campaign / JOBS_DIR_REL
    if not directory.is_dir():
        return []
    jobs: list[dict] = []
    for path in sorted(directory.glob("*.json"), key=lambda p: p.name):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        item = dict(data)
        item["alive"] = bool(job_live_pids(item))
        if active_only and not item["alive"]:
            continue
        if healthcheck:
            item["ports_up"] = [
                port for port in item.get("ports", []) if tcp_reachable(int(port))
            ]
        jobs.append(item)
    jobs.sort(key=lambda item: str(item.get("job_id", "")))
    return jobs


def _closed_intents(campaign: Path) -> set[str]:
    try:
        header, rows = read_table(campaign / "INTENTS.md")
    except Exception:
        return set()
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    id_i = index.get("id")
    state_i = index.get("estado")
    if id_i is None or state_i is None:
        return set()
    closed = set()
    for row in rows:
        if max(id_i, state_i) >= len(row):
            continue
        if str(row[state_i]).strip().upper() in {"DONE", "DROPPED"}:
            closed.add(str(row[id_i]).strip())
    return closed


def reconcile_jobs(campaign: Path) -> dict:
    campaign = Path(campaign)
    closed = _closed_intents(campaign)
    now = time.time()
    stopped_now: list[str] = []
    with registry_lock(campaign):
        directory = campaign / JOBS_DIR_REL
        paths = sorted(directory.glob("*.json"), key=lambda p: p.name) if directory.is_dir() else []
        for path in paths:
            try:
                job = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(job, dict):
                continue
            job_id = str(job.get("job_id", "") or path.stem)
            alive = job_live_pids(job)
            if not alive:
                if job.get("status") == "running":
                    job["status"] = "exited"
                    if not job.get("stopped_ts"):
                        job["stopped_ts"] = _now_iso()
                    write_text_atomic(
                        path, json.dumps(job, ensure_ascii=False, indent=2) + "\n"
                    )
                continue
            keep = bool(job.get("keep"))
            reason = ""
            if not keep:
                try:
                    deadline = float(job.get("deadline_ts", 0) or 0)
                except (TypeError, ValueError):
                    deadline = 0.0
                if deadline and now >= deadline:
                    reason = "ttl_expirado"
                elif str(job.get("intent_id", "") or "") in closed:
                    reason = "intencion_cerrada"
            if reason:
                _stop_job_locked(campaign, job_id, grace_s=1.0, reason=reason)
                stopped_now.append(job_id)
    active_jobs = list_jobs(campaign, active_only=True, healthcheck=True)
    summary = [
        {
            "job_id": item.get("job_id"),
            "name": item.get("name"),
            "ports": item.get("ports", []),
            "ports_up": item.get("ports_up", []),
            "intent_id": item.get("intent_id", ""),
            "keep": bool(item.get("keep")),
        }
        for item in active_jobs
    ]
    return {
        "active_count": len(active_jobs),
        "stopped_now": stopped_now,
        "jobs": summary,
    }


def stop_all_jobs(campaign: Path, grace_s: float = 1.0) -> dict:
    campaign = Path(campaign)
    stopped: list[str] = []
    with registry_lock(campaign):
        directory = campaign / JOBS_DIR_REL
        paths = sorted(directory.glob("*.json"), key=lambda p: p.name) if directory.is_dir() else []
        for path in paths:
            try:
                job = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(job, dict):
                continue
            job_id = str(job.get("job_id", "") or path.stem)
            if job_live_pids(job):
                _stop_job_locked(campaign, job_id, grace_s=grace_s, reason="fin de corrida")
                stopped.append(job_id)
    return {"ok": True, "stopped": stopped, "count": len(stopped)}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="jobs.py")
    top = parser.add_subparsers(dest="command", required=True)
    start = top.add_parser("start")
    start.add_argument("--campaign", required=True)
    start.add_argument("--name", default="job")
    start.add_argument("--port", action="append", type=int, default=[])
    start.add_argument("--intent", default="")
    start.add_argument("--keep", action="store_true")
    start.add_argument("--ttl-s", type=int, default=DEFAULT_TTL_S)
    start.add_argument("--wait-ready-s", type=float, default=0.0)
    start.add_argument("cmd", nargs=argparse.REMAINDER)
    listing = top.add_parser("list")
    listing.add_argument("--campaign", required=True)
    listing.add_argument("--all", action="store_true")
    stop = top.add_parser("stop")
    stop.add_argument("--campaign", required=True)
    group = stop.add_mutually_exclusive_group(required=True)
    group.add_argument("--job")
    group.add_argument("--all", action="store_true")
    stop.add_argument("--grace-s", type=float, default=DEFAULT_GRACE_S)
    reconcile = top.add_parser("reconcile")
    reconcile.add_argument("--campaign", required=True)
    return parser


def _exit_code_for(code: str) -> int:
    if code == "scope_blocked":
        return 4
    if code in {"limit", "port_busy"}:
        return 3
    return 2


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    campaign = Path(args.campaign).resolve()
    try:
        if args.command == "start":
            cmd = list(args.cmd)
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            if not cmd:
                print("ERROR: falta comando tras --", file=sys.stderr)
                return 2
            job = start_job(
                campaign,
                cmd,
                args.name,
                ports=args.port,
                intent_id=args.intent,
                keep=args.keep,
                ttl_s=args.ttl_s,
                wait_ready_s=args.wait_ready_s,
            )
            print(json.dumps({"ok": True, "job": job}, ensure_ascii=False))
            return 0
        if args.command == "list":
            active = list_jobs(campaign, active_only=True, healthcheck=True)
            jobs = list_jobs(campaign, active_only=not args.all, healthcheck=True)
            print(
                json.dumps(
                    {"active_count": len(active), "jobs": jobs}, ensure_ascii=False
                )
            )
            return 0
        if args.command == "stop":
            if args.all:
                result = stop_all_jobs(campaign, grace_s=args.grace_s)
            else:
                result = stop_job(campaign, args.job, grace_s=args.grace_s)
            print(json.dumps(result, ensure_ascii=False))
            return 0
        if args.command == "reconcile":
            print(json.dumps(reconcile_jobs(campaign), ensure_ascii=False))
            return 0
    except JobsError as exc:
        print(
            json.dumps(
                {"ok": False, "code": exc.code, "error": str(exc)},
                ensure_ascii=False,
            )
        )
        return _exit_code_for(exc.code)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
