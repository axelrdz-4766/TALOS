#!/usr/bin/env python3
"""Propose and apply vhost scope promotions under an auditable policy.

Only vhosts are promoted here. IPs, CIDRs, wildcards and external domains are
never auto-added. In ``--yolo`` mode (TALOS_YOLO=1) with
TALOS_SCOPE_AUTOPROMOTE=safe, a host may be promoted automatically when it is
anchored to the target namespace or resolves only to target IPs and the
evidence contains it. Outside YOLO the proposal stays PENDING for a human.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    TableError,
    read_kv,
    read_table,
    render_table,
    replace_first_table,
    write_text_atomic,
)
from campaign_state import backup, next_id  # noqa: E402

SCOPE_COLUMNS = ["ID", "host", "estado", "fuente", "evidencia", "motivo", "fecha"]
TEMPLATE = Path(__file__).resolve().parent.parent / "framework" / "templates" / "SCOPE.md"
HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)
CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9._-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}(?![A-Za-z0-9._-])"
)
FILE_SUFFIXES = {
    "js", "css", "html", "htm", "json", "xml", "txt", "php", "asp", "aspx",
    "jsp", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf",
    "pdf", "zip", "gz", "tar", "map", "py", "sh", "md", "csv", "yml", "yaml",
    "conf", "log",
}
AUTO_SOURCES = {
    "edge-probe",
    "cert-san",
    "cert-cn",
    "edge-status",
    "upstream-map",
    "http-header",
    "http-body",
    "html",
    "js",
    "robots",
    "sitemap",
    "dns",
}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def normalize_host(value: str) -> str:
    return str(value or "").strip().lower().rstrip(".")


def valid_hostname(value: str) -> bool:
    host = normalize_host(value)
    if not HOST_RE.match(host):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def target_path(campaign: Path) -> Path:
    return campaign / "TARGET.md"


def target_info(campaign: Path) -> dict:
    data = read_kv(target_path(campaign))
    exact: set[str] = set()
    wildcards: list[str] = []

    def add_tokens(raw: str) -> None:
        cleaned = re.sub(r"\([^)]*\)", "", raw or "")
        for token in re.split(r"[\s,]+", cleaned):
            token = normalize_host(token)
            if not token:
                continue
            if token.startswith("*."):
                suffix = token[1:]
                if valid_hostname(suffix.lstrip(".")):
                    wildcards.append(suffix)
            elif "*" not in token and valid_hostname(token):
                exact.add(token)

    add_tokens(data.get("hostname", ""))
    add_tokens(data.get("vhosts", ""))
    add_tokens(data.get("allowed_hosts", ""))

    networks: list[ipaddress._BaseNetwork] = []
    for key in ("ip", "allowed_ips"):
        for token in re.split(r"[\s,]+", re.sub(r"\([^)]*\)", "", data.get(key, "") or "")):
            token = token.strip()
            if not token:
                continue
            try:
                networks.append(ipaddress.ip_network(token, strict=False))
            except ValueError:
                continue
    return {
        "exact": exact,
        "wildcards": sorted(set(wildcards)),
        "networks": networks,
        "kv": data,
    }


def guard_allows(host: str, info: dict) -> bool:
    if host in info["exact"]:
        return True
    return any(host.endswith(suffix) and len(host) > len(suffix) for suffix in info["wildcards"])


def anchored(host: str, info: dict) -> bool:
    if guard_allows(host, info):
        return True
    for anchor in info["exact"]:
        if host.endswith("." + anchor):
            return True
    return False


def in_scope_ip(address: str, info: dict) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in info["networks"])


def resolve_hosts(host: str) -> list[str]:
    if os.environ.get("TALOS_SCOPE_RESOLVE", "1").strip() == "0":
        return []
    addresses: set[str] = set()
    getent = shutil.which("getent")
    if getent:
        try:
            proc = subprocess.run(
                [getent, "ahosts", host],
                capture_output=True,
                text=True,
                timeout=3,
            )
            for line in proc.stdout.splitlines():
                token = line.split()[0] if line.split() else ""
                try:
                    addresses.add(str(ipaddress.ip_address(token)))
                except ValueError:
                    continue
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
                addresses.add(str(ipaddress.ip_address(item[4][0])))
        except (OSError, socket.gaierror):
            pass
    return sorted(addresses)


def evaluate_safety(host: str, info: dict) -> tuple[bool, str]:
    addresses = resolve_hosts(host)
    if addresses:
        outside = [ip for ip in addresses if not in_scope_ip(ip, info)]
        if outside:
            return False, "resuelve fuera de alcance: " + ", ".join(outside[:3])
        return True, "resuelve a IP de alcance"
    if anchored(host, info):
        return True, "ancla de dominio"
    return False, "sin ancla de dominio y sin resolución a IP de alcance"


def evidence_path(campaign: Path, raw: str) -> tuple[Path | None, str]:
    if not raw:
        return None, "falta evidencia"
    path = Path(raw)
    if not path.is_absolute():
        path = campaign / path
    resolved = path.resolve()
    try:
        resolved.relative_to(campaign.resolve())
    except ValueError:
        return None, "la evidencia sale de la campaña"
    if not resolved.is_file():
        return None, "la evidencia no existe"
    return resolved, ""


def evidence_contains(path: Path, host: str) -> bool:
    try:
        data = path.read_bytes()[:2 * 1024 * 1024].lower()
    except OSError:
        return False
    return host.encode("utf-8") in data


def evidence_relative(campaign: Path, path: Path) -> str:
    try:
        return path.relative_to(campaign.resolve()).as_posix()
    except ValueError:
        return path.name


def auto_enabled() -> bool:
    yolo = os.environ.get("TALOS_YOLO", "0").strip().lower() in {"1", "true", "yes", "on"}
    mode = os.environ.get("TALOS_SCOPE_AUTOPROMOTE", "off").strip().lower()
    return yolo and mode == "safe"


def auto_max() -> int:
    try:
        value = int(os.environ.get("TALOS_SCOPE_AUTO_MAX", "20"))
    except ValueError:
        return 20
    return max(0, value)


def sanitize_reason(value: str) -> str:
    cleaned = re.sub(r"[,()\r\n]+", "_", value)
    return cleaned[:240]


def log_rejection(campaign: Path, host: str, source: str, evidence: str, reason: str) -> None:
    path = campaign / "logs" / "scope-rejections.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": now_iso(),
        "host": host,
        "source": source,
        "evidence": evidence,
        "reason": reason,
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")


def add_allowed_host(campaign: Path, host: str, reason: str) -> None:
    path = target_path(campaign)
    if not path.is_file():
        raise ValueError("TARGET.md no existe")
    lines = path.read_text(encoding="utf-8").splitlines()
    found = False
    pattern = re.compile(r"^(\s*[-*]\s*ALLOWED_HOSTS\s*:\s*)(.*)$", re.I)
    for index, line in enumerate(lines):
        match = pattern.match(line)
        if not match:
            continue
        existing = match.group(2).strip()
        value = f"{existing}, {host} ({reason})" if existing else f"{host} ({reason})"
        prefix = match.group(1)
        if not prefix.endswith(" "):
            prefix += " "
        lines[index] = prefix + value
        found = True
        break
    if not found:
        lines.append(f"- ALLOWED_HOSTS: {host} ({reason})")
    backup(campaign, path)
    write_text_atomic(path, "\n".join(lines) + "\n")


def ensure_scope_file(campaign: Path) -> Path:
    path = campaign / "SCOPE.md"
    if not path.exists():
        if not TEMPLATE.is_file():
            raise ValueError(f"falta la plantilla {TEMPLATE}")
        shutil.copy2(TEMPLATE, path)
    return path


def read_scope(campaign: Path) -> tuple[str, list[list[str]]]:
    path = ensure_scope_file(campaign)
    try:
        header, rows = read_table(path)
    except TableError as exc:
        raise ValueError(str(exc)) from exc
    if header != SCOPE_COLUMNS:
        raise ValueError(f"SCOPE.md: encabezado inesperado {header}")
    return header, rows


def write_scope(campaign: Path, header: list[str], rows: list[list[str]]) -> None:
    path = ensure_scope_file(campaign)
    backup(campaign, path)
    replace_first_table(path, header, rows)


def scope_row(rows: list[list[str]], host: str) -> list[str] | None:
    return next((row for row in rows if len(row) > 1 and row[1] == host), None)


def propose_one(
    campaign: Path,
    *,
    host: str,
    source: str,
    evidence: str,
    parent: str = "",
) -> tuple[int, str]:
    host = normalize_host(host)
    source = (source or "manual").strip()
    if not valid_hostname(host):
        return 2, f"host inválido: {host!r}"
    info = target_info(campaign)
    if guard_allows(host, info):
        return 0, f"{host}: ya está en alcance"
    path, error = evidence_path(campaign, evidence)
    if path is None:
        return 2, f"{host}: evidencia inválida ({error})"
    if not evidence_contains(path, host):
        return 2, f"{host}: la evidencia no contiene el host"
    safe, safety_reason = evaluate_safety(host, info)
    if not safe:
        log_rejection(campaign, host, source, evidence, safety_reason)
        return 3, f"{host}: RECHAZADO ({safety_reason})"

    header, rows = read_scope(campaign)
    existing = scope_row(rows, host)
    if existing:
        return 0, f"{host}: ya existe como {existing[2]} ({existing[0]})"

    auto_count = sum(1 for row in rows if len(row) > 2 and row[2] == "AUTO_APROBADO")
    reason = safety_reason
    state = "PENDIENTE"
    if auto_enabled() and auto_count < auto_max():
        if source in AUTO_SOURCES:
            state = "AUTO_APROBADO"
        else:
            reason += f"; fuente {source} no auto-aprobable"
    elif auto_enabled() and auto_count >= auto_max():
        reason += "; cupo auto agotado"
    else:
        reason += "; requiere aprobación humana"
    if parent:
        reason += f"; parent={parent}"
    evidence_rel = evidence_relative(campaign, path)
    new_id = next_id(rows, "S", [])
    if state == "AUTO_APROBADO":
        target_reason = sanitize_reason(
            f"scope auto; source={source}; ev={evidence_rel}; yolo"
        )
        add_allowed_host(campaign, host, target_reason)
    rows.append([new_id, host, state, source, evidence_rel, reason, now_iso()])
    write_scope(campaign, header, rows)
    return 0, f"{host}: {state} ({new_id})"


def approve(campaign: Path, scope_id: str) -> tuple[int, str]:
    header, rows = read_scope(campaign)
    row = next((item for item in rows if item and item[0] == scope_id), None)
    if row is None:
        return 1, f"no existe {scope_id}"
    if row[2] in {"APROBADO", "AUTO_APROBADO"}:
        return 0, f"{scope_id} ya está {row[2]}"
    if row[2] == "RECHAZADO":
        return 1, f"{scope_id} está RECHAZADO"
    safe, reason = evaluate_safety(row[1], target_info(campaign))
    if not safe:
        return 3, f"{row[1]}: ya no cumple la política ({reason})"
    target_reason = sanitize_reason(
        f"scope approved; source={row[3]}; ev={row[4]}"
    )
    add_allowed_host(campaign, row[1], target_reason)
    row[2] = "APROBADO"
    row[5] = "aprobado por humano"
    write_scope(campaign, header, rows)
    return 0, f"{scope_id}: APROBADO ({row[1]})"


def reject(campaign: Path, scope_id: str, reason: str) -> tuple[int, str]:
    header, rows = read_scope(campaign)
    row = next((item for item in rows if item and item[0] == scope_id), None)
    if row is None:
        return 1, f"no existe {scope_id}"
    if row[2] in {"APROBADO", "AUTO_APROBADO"}:
        return 1, f"{scope_id} ya está {row[2]}; no se quita de TARGET automáticamente"
    row[2] = "RECHAZADO"
    row[5] = reason.strip() or "rechazado por humano"
    write_scope(campaign, header, rows)
    return 0, f"{scope_id}: RECHAZADO ({row[1]})"


def extract_candidates(path: Path) -> list[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    if isinstance(data, dict) and isinstance(data.get("vhost_candidates"), list):
        raw = [str(item) for item in data["vhost_candidates"]]
    else:
        try:
            raw = CANDIDATE_RE.findall(
                path.read_text(encoding="utf-8", errors="replace")[:2 * 1024 * 1024]
            )
        except OSError:
            raw = []
    candidates: list[str] = []
    seen: set[str] = set()
    for item in raw:
        host = normalize_host(item)
        if host in seen:
            continue
        seen.add(host)
        if not valid_hostname(host):
            continue
        if host.rsplit(".", 1)[-1] in FILE_SUFFIXES:
            continue
        candidates.append(host)
    return candidates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Propuestas de scope para vhosts")
    parser.add_argument("--campaign", default=".", help="carpeta de la campaña (default cwd)")
    sub = parser.add_subparsers(dest="command", required=True)
    propose = sub.add_parser("propose", help="proponer un host")
    propose.add_argument("--host", required=True)
    propose.add_argument("--source", default="manual")
    propose.add_argument("--evidence", required=True)
    propose.add_argument("--parent", default="")
    extract = sub.add_parser("extract", help="extraer hosts de un artefacto y proponerlos")
    extract.add_argument("--evidence", required=True)
    extract.add_argument("--source", default="edge-probe")
    extract.add_argument("--limit", type=int, default=50)
    sub.add_parser("list", help="listar SCOPE.md")
    approve_parser = sub.add_parser("approve", help="aprobar una propuesta PENDIENTE")
    approve_parser.add_argument("id")
    reject_parser = sub.add_parser("reject", help="rechazar una propuesta")
    reject_parser.add_argument("id")
    reject_parser.add_argument("--reason", default="")
    args = parser.parse_args(argv)

    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"ERROR: no existe la campaña {campaign}", file=sys.stderr)
        return 2
    try:
        if args.command == "propose":
            code, message = propose_one(
                campaign,
                host=args.host,
                source=args.source,
                evidence=args.evidence,
                parent=args.parent,
            )
            print(message, file=sys.stderr if code else sys.stdout)
            return code
        if args.command == "extract":
            path, error = evidence_path(campaign, args.evidence)
            if path is None:
                print(f"ERROR: {error}", file=sys.stderr)
                return 2
            candidates = extract_candidates(path)[: max(0, args.limit)]
            for host in candidates:
                code, message = propose_one(
                    campaign,
                    host=host,
                    source=args.source,
                    evidence=args.evidence,
                )
                print(message, file=sys.stderr if code else sys.stdout)
            return 0
        if args.command == "list":
            _, rows = read_scope(campaign)
            print(render_table(SCOPE_COLUMNS, rows))
            return 0
        if args.command == "approve":
            code, message = approve(campaign, args.id)
            print(message, file=sys.stderr if code else sys.stdout)
            return code
        if args.command == "reject":
            code, message = reject(campaign, args.id, args.reason)
            print(message, file=sys.stderr if code else sys.stdout)
            return code
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
