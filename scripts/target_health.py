#!/usr/bin/env python3
"""Deterministic target health probes (TCP handshake and optional HTTP)."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scope as root_scope  # noqa: E402
from campaign_lib import read_state, read_table, write_text_atomic  # noqa: E402


def probe_tcp(host: str, port: int, timeout: float = 3.0) -> tuple[bool, float]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            pass
        return True, (time.monotonic() - started) * 1000
    except OSError:
        return False, (time.monotonic() - started) * 1000


def _http_in_scope(campaign: Path, url: str) -> bool:
    parts = urlsplit(str(url or ""))
    if parts.scheme.lower() not in {"http", "https"}:
        return False
    host = (parts.hostname or "").lower()
    if not host:
        return False
    info = root_scope.target_info(campaign)
    try:
        ipaddress.ip_address(host)
        return root_scope.in_scope_ip(host, info)
    except ValueError:
        return root_scope.guard_allows(host, info) or root_scope.anchored(host, info)


def probe_http_status(
    url: str, timeout: float = 4.0, campaign: Path | None = None
) -> tuple[int, str]:
    camp = Path(campaign) if campaign is not None else Path.cwd()
    if not _http_in_scope(camp, url):
        return 0, "out-of-scope"
    request = urllib.request.Request(
        url, method="GET", headers={"User-Agent": "TALOS-Health/1.0"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 200) or 200)
        if status == 429:
            return status, "rate-limit"
        if status in (502, 503):
            return status, "waf-or-unavailable"
        return status, ""
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        if code == 429:
            return code, "rate-limit"
        if code in (502, 503):
            return code, "waf-or-unavailable"
        return code, ""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, "connect-error"


def parse_port_from_asset(valor: str) -> int | None:
    text = str(valor or "")
    for pattern in (
        r":(\d{1,5})\b",
        r"\b(\d{1,5})/(?:tcp|udp)\b",
        r"^\s*(\d{1,5})\s*$",
        r"\((\d{1,5})\)",
    ):
        match = re.search(pattern, text, re.I)
        if not match:
            continue
        port = int(match.group(1))
        if 1 <= port <= 65535:
            return port
    return None


def _target_host(campaign: Path) -> str:
    state = read_state(campaign / "STATE.md")
    target = str(state.get("TARGET", "") or "").strip().split()
    if target:
        return target[0]
    info = root_scope.target_info(campaign)
    raw = str((info.get("kv") or {}).get("ip", "") or "").strip().split()
    return raw[0] if raw else ""


def evaluate(
    campaign: Path,
    http_url: str | None = None,
    timeout: float = 3.0,
    max_ports: int = 2,
    http_gate: bool = False,
) -> dict:
    campaign = Path(campaign)
    host = _target_host(campaign)
    ports: list[int] = []
    try:
        header, rows = read_table(campaign / "ASSETS.md")
        index = {str(name).strip().lower(): i for i, name in enumerate(header)}
        tipo_i = index.get("tipo")
        cov_i = index.get("cobertura")
        val_i = index.get("valor")
        if tipo_i is not None and cov_i is not None and val_i is not None:
            for row in rows:
                if max(tipo_i, cov_i, val_i) >= len(row):
                    continue
                if str(row[tipo_i]).strip().lower() != "port":
                    continue
                if str(row[cov_i]).strip().upper() not in {"CUBIERTO", "EN_CURSO"}:
                    continue
                port = parse_port_from_asset(str(row[val_i]))
                if port is not None and port not in ports:
                    ports.append(port)
    except Exception:
        ports = []
    ts = datetime.now().astimezone().isoformat(timespec="seconds")
    if not host or not ports:
        return {
            "ok": True,
            "state": "UNKNOWN",
            "reasons": ["sin puertos conocidos aún"],
            "checked": [],
            "ts": ts,
        }
    checked: list[dict] = []
    reasons: list[str] = []
    for port in ports[: max(0, int(max_ports))]:
        ok, elapsed = probe_tcp(host, port, timeout=timeout)
        checked.append(
            {
                "kind": "tcp",
                "host": host,
                "port": port,
                "ok": ok,
                "ms": round(elapsed, 1),
            }
        )
        if not ok:
            reasons.append(f"tcp {host}:{port} sin respuesta")
    tcp_checks = [item for item in checked if item["kind"] == "tcp"]
    state = (
        "DEGRADED"
        if tcp_checks and all(not item["ok"] for item in tcp_checks)
        else "HEALTHY"
    )
    if http_url:
        status, kind = probe_http_status(http_url, timeout=timeout, campaign=campaign)
        checked.append({"kind": "http", "url": http_url, "status": status})
        if kind:
            reasons.append(f"{kind} status={status}")
        http_bad = status == 0 or status in (429, 502, 503)
        if http_gate and http_bad and (
            not tcp_checks or all(not item["ok"] for item in tcp_checks)
        ):
            state = "DEGRADED"
    return {
        "ok": state != "DEGRADED",
        "state": state,
        "reasons": reasons,
        "checked": checked,
        "ts": ts,
    }


def write_health(campaign: Path, payload: dict) -> Path:
    path = Path(campaign) / "logs" / "TARGET_HEALTH.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="target_health.py")
    sub = parser.add_subparsers(dest="command", required=True)
    check_parser = sub.add_parser("check")
    check_parser.add_argument("campaign")
    check_parser.add_argument("--http-url", default=None)
    check_parser.add_argument("--http-gate", action="store_true")
    check_parser.add_argument("--timeout", type=float, default=3.0)
    check_parser.add_argument("--max-ports", type=int, default=2)
    args = parser.parse_args(argv)
    campaign = Path(args.campaign).resolve()
    result = evaluate(
        campaign,
        http_url=args.http_url,
        timeout=args.timeout,
        max_ports=args.max_ports,
        http_gate=args.http_gate,
    )
    try:
        write_health(campaign, result)
    except OSError:
        pass
    print(json.dumps(result, ensure_ascii=False))
    return 3 if result.get("state") == "DEGRADED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
