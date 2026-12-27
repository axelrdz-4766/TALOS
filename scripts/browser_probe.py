#!/usr/bin/env python3
"""Headless browser probe (stdlib parent): map SPA pages and prove real XSS.

This parent never imports Playwright; it validates scope, prepares the network
policy, launches ``_browser_pw_impl.py`` with the venv interpreter and reads
the worker result file. Subresources to hosts outside TARGET.md (CDNs, fonts)
are blocked by the worker. A local agent with the same UID could tamper with
local evidence files; strict competition checks belong to an isolated benchmark.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(REPO_ROOT / "tools"))
import scope as root_scope  # noqa: E402


def find_browser_python(env: dict | None = None) -> str | None:
    env = os.environ if env is None else env
    override = env.get("TALOS_BROWSER_PYTHON")
    if override and os.path.isfile(str(override)):
        return str(override)
    home = env.get("HOME") or str(Path.home())
    tools_home = env.get("TALOS_TOOLS_HOME") or str(
        Path(home) / ".local" / "share" / "talos"
    )
    venv = Path(tools_home) / "venvs" / "browser"
    python_path = venv / "bin" / "python"
    if not python_path.is_file():
        return None
    matches = glob.glob(
        str(venv / "lib" / "python*" / "site-packages" / "playwright")
    )
    if not any(os.path.isdir(item) for item in matches):
        return None
    return str(python_path)


def scope_check_for_browser(campaign: Path, url: str) -> tuple[bool, str]:
    parts = urlsplit(str(url or ""))
    if parts.scheme.lower() not in {"http", "https"}:
        return False, "scheme no soportado (solo http/https)"
    if parts.username or parts.password:
        return False, "URL con credenciales no permitida"
    from taloslab import scope as tscope

    return tscope.check_url(url, campaign=campaign, resolve_dns=True)


def network_policy(campaign: Path, url: str) -> dict:
    info = root_scope.target_info(campaign)
    url_host = (urlsplit(url).hostname or "").lower()
    hosts = {url_host}
    for item in info.get("exact", set()) or set():
        text = str(item).strip().lower()
        if text:
            hosts.add(text)
    hosts.discard("")
    allowed_ips: list[str] = []
    for host in sorted(hosts):
        if root_scope.in_scope_ip(host, info):
            allowed_ips.append(host)
    return {
        "allowed_hosts": sorted(hosts),
        "allowed_ips": sorted(set(allowed_ips)),
        "allowed_cidrs": [str(net) for net in info.get("networks", [])],
    }


def kill_by_job_tag(tag: str) -> list[int]:
    needle = ("TALOS_BROWSER_JOB_ID=" + str(tag)).encode()
    killed: list[int] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return killed
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == os.getpid():
            continue
        try:
            env_bytes = (entry / "environ").read_bytes()
        except OSError:
            continue
        if needle in env_bytes.split(b"\0"):
            try:
                os.kill(pid, signal.SIGKILL)
                killed.append(pid)
            except OSError:
                pass
    return killed


def _slug(url: str) -> str:
    parts = urlsplit(url)
    raw = f"{parts.netloc}{parts.path}"
    slug = re.sub(r"[^A-Za-z0-9]+", "-", raw).strip("-")[:40]
    return slug or "page"


def _rel(campaign: Path, path: Path) -> str:
    try:
        return str(path.relative_to(campaign))
    except ValueError:
        return str(path)


def run_probe(args) -> dict:
    campaign = Path(getattr(args, "campaign", ".")).resolve()
    url = str(getattr(args, "url", ""))
    allowed, reason = scope_check_for_browser(campaign, url)
    if not allowed:
        return {"ok": False, "error": "scope_blocked: " + reason, "executed": False}
    py_bin = find_browser_python()
    if py_bin is None:
        return {
            "ok": False,
            "error": "missing_tool",
            "install_hint": "python3 scripts/install-tools.sh --pack browser",
        }
    command = getattr(args, "command", None)
    mode = "xss" if command == "xss-probe" or getattr(args, "mode", "") == "xss" else "map"
    timeout_ms = int(getattr(args, "timeout_ms", 15000) or 15000)
    out_arg = getattr(args, "out_dir", None)
    if out_arg:
        base = Path(out_arg).expanduser()
        if not base.is_absolute():
            base = campaign / base
    else:
        stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
        base = campaign / "notes" / "browser" / f"{stamp}-{_slug(url)}"
    out_dir = base
    if out_dir.exists():
        out_dir = base.with_name(base.name + "-" + uuid.uuid4().hex[:6])
    out_dir.mkdir(parents=True, exist_ok=True)
    policy = network_policy(campaign, url)
    chromium_path = os.environ.get("TALOS_CHROMIUM_BIN", "")
    spec = {
        "mode": mode,
        "url": url,
        "param": str(getattr(args, "param", "") or ""),
        "method": str(getattr(args, "method", "GET") or "GET").upper(),
        "out_dir": str(out_dir),
        "timeout_ms": timeout_ms,
        "allowed_hosts": policy["allowed_hosts"],
        "allowed_ips": policy["allowed_ips"],
        "allowed_cidrs": policy["allowed_cidrs"],
        "chromium_path": chromium_path if chromium_path and os.path.isfile(chromium_path) else "",
    }
    spec_path = out_dir / "req_spec.json"
    spec_path.write_text(
        json.dumps(spec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    job_id = uuid.uuid4().hex[:16]
    env = os.environ.copy()
    env["TALOS_BROWSER_JOB_ID"] = job_id
    worker = SCRIPTS_DIR / "_browser_pw_impl.py"
    stdout_path = out_dir / "worker.stdout.log"
    stderr_path = out_dir / "worker.stderr.log"
    hard_timeout = getattr(args, "hard_timeout_s", None)
    if hard_timeout is None:
        hard_timeout = max(10, int(timeout_ms / 1000) + 30)
    with open(stdout_path, "wb") as out_handle, open(stderr_path, "wb") as err_handle:
        try:
            proc = subprocess.Popen(
                [py_bin, str(worker), str(spec_path)],
                cwd=str(out_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out_handle,
                stderr=err_handle,
                start_new_session=True,
            )
        except OSError as exc:
            return {
                "ok": False,
                "error": "browser_worker_failed: " + str(exc)[:200],
                "executed": False,
                "out_dir": _rel(campaign, out_dir),
            }
        timed_out = False
        try:
            proc.wait(timeout=float(hard_timeout))
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            kill_by_job_tag(job_id)
    if timed_out:
        return {
            "ok": False,
            "error": "browser_timeout",
            "executed": False,
            "out_dir": _rel(campaign, out_dir),
        }
    if proc.returncode != 0:
        kill_by_job_tag(job_id)
    result_path = out_dir / "worker-result.json"
    try:
        result = json.loads(result_path.read_text(encoding="utf-8"))
        if not isinstance(result, dict):
            raise ValueError("worker-result no es un objeto")
    except (OSError, ValueError):
        tail = ""
        try:
            tail = stderr_path.read_text(
                encoding="utf-8", errors="replace"
            )[-400:]
        except OSError:
            pass
        return {
            "ok": False,
            "error": "browser_worker_failed",
            "detail": tail,
            "executed": False,
            "out_dir": _rel(campaign, out_dir),
        }
    result["out_dir"] = _rel(campaign, out_dir)
    for key, filename in (
        ("screenshot_sha256", "screenshot.png"),
        ("dom_sha256", "dom.html"),
    ):
        path = out_dir / filename
        if path.is_file():
            result[key] = hashlib.sha256(path.read_bytes()).hexdigest()
    if mode == "xss":
        result.setdefault("evidence_json", str(out_dir / "xss-evidence.json"))
    (out_dir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return result


def _truncate(value, limit: int = 120):
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, list):
        return [_truncate(item, limit) for item in value]
    if isinstance(value, dict):
        return {str(k): _truncate(v, limit) for k, v in value.items()}
    return value


def _concise(result: dict, mode: str) -> dict:
    if mode == "xss":
        out = {
            key: _truncate(result.get(key), 120)
            for key in (
                "ok",
                "mode",
                "executed",
                "channel",
                "status",
                "variant_index",
                "error",
                "evidence_json",
                "out_dir",
            )
            if key in result
        }
        return out
    out = _truncate(dict(result), 120)
    if isinstance(out.get("internal_links"), list):
        out["internal_links"] = out["internal_links"][:40]
    if isinstance(out.get("forms"), list):
        forms = []
        for form in out["forms"][:20]:
            if isinstance(form, dict):
                item = dict(form)
                if isinstance(item.get("fields"), list):
                    item["fields"] = item["fields"][:15]
                forms.append(item)
            else:
                forms.append(form)
        out["forms"] = forms
    if isinstance(out.get("scripts"), list):
        out["scripts"] = out["scripts"][:40]
    if isinstance(out.get("xhr_endpoints"), list):
        out["xhr_endpoints"] = out["xhr_endpoints"][:40]
    while len(json.dumps(out, ensure_ascii=False)) > 11500:
        shrunk = False
        for key in ("forms", "xhr_endpoints", "scripts", "internal_links"):
            value = out.get(key)
            if isinstance(value, list) and value:
                out[key] = value[:-1]
                shrunk = True
                break
        if not shrunk:
            break
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="browser_probe.py")
    sub = parser.add_subparsers(dest="command", required=True)
    map_parser = sub.add_parser("map")
    map_parser.add_argument("--campaign", default=".")
    map_parser.add_argument("--url", required=True)
    map_parser.add_argument("--out-dir", default=None)
    map_parser.add_argument("--timeout-ms", type=int, default=15000)
    map_parser.add_argument("--format", choices=("concise", "detailed"), default="concise")
    map_parser.add_argument("--hard-timeout-s", type=float, default=None)
    xss_parser = sub.add_parser("xss-probe")
    xss_parser.add_argument("--campaign", default=".")
    xss_parser.add_argument("--url", required=True)
    xss_parser.add_argument("--param", required=True)
    xss_parser.add_argument("--method", default="GET")
    xss_parser.add_argument("--out-dir", default=None)
    xss_parser.add_argument("--timeout-ms", type=int, default=15000)
    xss_parser.add_argument("--format", choices=("concise", "detailed"), default="concise")
    xss_parser.add_argument("--hard-timeout-s", type=float, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result = run_probe(args)
    mode = "xss" if args.command == "xss-probe" else "map"
    output = result if args.format == "detailed" else _concise(result, mode)
    print(json.dumps(output, ensure_ascii=False))
    if result.get("ok"):
        return 0
    error = str(result.get("error", ""))
    if error.startswith("scope_blocked:"):
        return 3
    if error == "missing_tool":
        return 4
    if error in {"browser_timeout", "browser_worker_failed"} or error.startswith(
        "browser_launch_failed"
    ):
        return 5
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
