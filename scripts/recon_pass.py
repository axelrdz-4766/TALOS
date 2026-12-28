#!/usr/bin/env python3
"""Bounded automatic recon preflight for F1–F4.

The pass reads the campaign ledgers, discovers in-scope HTTP bases and
registered SSRF templates, runs the safe ``edge-probe`` catalog and writes a
review artifact. It never creates FACTS/INTENTS; the agent must interpret the
outliers. Vhost candidates are handed to ``scope.py extract`` so YOLO can
promote only safe hosts.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import (  # noqa: E402
    TableError,
    read_kv,
    read_state,
    read_table,
    write_text_atomic,
)
from edge_catalog import parse_catalog  # noqa: E402
from recon_gate import (  # noqa: E402
    derive_http_base,
    first_http_url,
    is_http_asset,
    origin_key,
)
from validate import load  # noqa: E402
import scope as scope_module  # noqa: E402

EDGE_PROBE = REPO_ROOT / "tools" / "edge-probe"
SCOPE = REPO_ROOT / "scripts" / "scope.py"
RECON_DIR = Path("logs") / "recon"
SEEN_FILE = RECON_DIR / "seen.json"
LATEST_FILE = RECON_DIR / "latest.json"
REVIEW_FILE = Path("logs") / "RECON_AUTO.md"
SSRF_FILE = RECON_DIR / "ssrf.jsonl"
REVIEW_TITLE = "# RECON AUTO"
ALLOWED_PHASES = {"F1", "F2", "F3", "F4"}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def env_int(name: str, fallback: int) -> int:
    try:
        value = int(os.environ.get(name, str(fallback)))
    except ValueError:
        return fallback
    return max(0, value)


def env_float(name: str, fallback: float) -> float:
    try:
        value = float(os.environ.get(name, str(fallback)))
    except ValueError:
        return fallback
    if value < 0 or value != value:
        return fallback
    return value


def request_delay(rps: float) -> float:
    """Convierte una tasa en requests/segundo a la pausa que espera edge-probe.

    ``TALOS_RECON_AUTO_RPS`` se llamó siempre RPS pero se pasaba tal cual a
    ``edge-probe --rate``, que en realidad es la pausa en segundos entre
    requests. Con el catálogo de 33 rutas y el perfil agresivo (2.0) eso
    dormía 66 s por base, por encima del timeout de 60 s: la pasada fallaba
    en cada iteración y repetía las mismas bases. ``rps<=0`` significa sin
    límite (pausa 0).
    """

    if rps <= 0:
        return 0.0
    return 1.0 / rps


def seen_error_recent(entry: object, now: float, cooldown: float) -> bool:
    """True si un error reciente debe impedir reintentar la misma base."""

    if not isinstance(entry, dict) or entry.get("status") != "error":
        return False
    try:
        stamp = float(entry.get("ts", 0))
    except (TypeError, ValueError):
        return False
    return cooldown > 0 and now - stamp < cooldown


def edge_timeout(entries: int, delay: float, remaining: float) -> float:
    """Timeout por base con margen para el catálogo completo.

    Se acota a ``remaining`` para respetar el presupuesto global de la pasada.
    """

    nominal = max(30.0, entries * delay + 20.0)
    return max(1.0, min(remaining, nominal))


def record_has_http_success(record: dict) -> bool:
    """True si al menos un probe del catálogo obtuvo un status HTTP."""

    probes = record.get("probes")
    if not isinstance(probes, list):
        return True
    for probe in probes:
        if not isinstance(probe, dict):
            continue
        try:
            if int(probe.get("status") or 0) > 0:
                return True
        except (TypeError, ValueError):
            continue
    return False


def read_target(campaign: Path) -> dict:
    data = read_kv(campaign / "TARGET.md")
    target_ip = ""
    for token in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", data.get("ip", "")):
        target_ip = token
        break
    return {"kv": data, "ip": target_ip}


def url_origin(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return ""
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        return ""
    if port and not (
        (parts.scheme.lower() == "http" and port == 80)
        or (parts.scheme.lower() == "https" and port == 443)
    ):
        host = f"{host}:{port}"
    return f"{parts.scheme.lower()}://{host}"


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_for_base(base: str, target_ip: str) -> list[str]:
    try:
        parts = urlsplit(base)
        host = (parts.hostname or "").strip().lower()
        port = parts.port
    except ValueError:
        return []
    if not host or not target_ip or is_ip(host):
        return []
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return [f"{host}:{port}:{target_ip}"]


def open_http_ports(assets: dict) -> set[int]:
    ports: set[int] = set()
    for asset in assets.values():
        if asset.get("tipo") != "port":
            continue
        match = re.search(r"(\d{1,5})/(?:tcp|udp)", str(asset.get("valor", "")), re.I)
        if match:
            number = int(match.group(1))
            if number in {80, 443}:
                ports.add(number)
    return ports


def target_vhosts(campaign: Path) -> list[str]:
    data = read_kv(campaign / "TARGET.md")
    result: list[str] = []
    for key in ("hostname", "vhosts"):
        cleaned = re.sub(r"\([^)]*\)", "", data.get(key, "") or "")
        for token in re.split(r"[\s,]+", cleaned):
            host = token.strip().lower().rstrip(".")
            if not host or "*" in host or is_ip(host):
                continue
            if scope_module.valid_hostname(host) and host not in result:
                result.append(host)
    return result


def discover_bases(campaign: Path, result: dict) -> list[dict]:
    assets = result.get("assets", {})
    target = result.get("target", {})
    target_ip = read_target(campaign)["ip"]
    found: dict[str, dict] = {}

    def add(base: str, source: str, resolve: list[str] | None = None) -> None:
        key = origin_key(base)
        if not key or key in found:
            return
        specs = list(resolve or [])
        if not specs:
            specs = resolve_for_base(key, target_ip)
        found[key] = {
            "base": key,
            "resolve": specs,
            "source": source,
        }

    for asset in assets.values():
        if asset.get("tipo") == "service" and asset.get("cobertura") != "DESCARTADO":
            if is_http_asset(asset, result):
                base = derive_http_base(asset, assets, target)
                if base:
                    add(base, f"service:{asset.get('ID', '?')}")
        elif asset.get("tipo") in {"url", "endpoint"}:
            origin = url_origin(first_http_url(str(asset.get("valor", ""))))
            if origin:
                add(origin, f"{asset.get('tipo')}:{asset.get('ID', '?')}")

    ports = open_http_ports(assets)
    for host in target_vhosts(campaign):
        for port in sorted(ports):
            scheme = "https" if port == 443 else "http"
            netloc = host if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f"{host}:{port}"
            add(f"{scheme}://{netloc}", f"target:{host}")
    return sorted(found.values(), key=lambda item: (item["base"], item["resolve"]))


def load_seen(campaign: Path) -> dict:
    path = campaign / SEEN_FILE
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def load_ssrf_templates(campaign: Path) -> list[dict]:
    path = campaign / SSRF_FILE
    if not path.is_file():
        return []
    templates: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict) or item.get("kind") != "talos-ssrf-template":
            continue
        via = item.get("via")
        base = str(item.get("base", "") or "")
        if not base or not isinstance(via, dict):
            continue
        endpoint = str(via.get("endpoint", "") or "")
        method = str(via.get("method", "POST") or "POST").upper()
        body = str(via.get("body_template", "") or "")
        if not endpoint or method not in {"GET", "POST"}:
            continue
        if method == "POST" and not body:
            continue
        templates.append(
            {
                "base": base,
                "via": {
                    "endpoint": endpoint,
                    "method": method,
                    "headers": [str(h) for h in (via.get("headers") or [])],
                    "body_template": body,
                    "encoding": str(via.get("encoding", "json") or "json"),
                },
                "resolve": [str(r) for r in (item.get("resolve") or [])],
            }
        )
    return templates


def task_key(task: dict, catalog_hash: str) -> str:
    payload = {
        "mode": task["mode"],
        "base": task["base"],
        "resolve": task.get("resolve", []),
        "via": task.get("via"),
        "catalog_hash": catalog_hash,
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def tasks_for(campaign: Path, result: dict) -> tuple[list[dict], int, int]:
    tasks: list[dict] = []
    bases = discover_bases(campaign, result)
    for item in bases:
        tasks.append({"mode": "direct", **item})
    templates = load_ssrf_templates(campaign)
    for item in templates:
        tasks.append(
            {
                "mode": "via",
                "base": item["base"],
                "resolve": item.get("resolve", []),
                "via": item["via"],
                "source": "ssrf",
            }
        )
    return tasks, len(bases), len(templates)


def auto_count(campaign: Path) -> int:
    path = campaign / "SCOPE.md"
    if not path.is_file():
        return 0
    try:
        _, rows = read_table(path)
    except (OSError, TableError):
        return 0
    return sum(1 for row in rows if len(row) > 2 and row[2] == "AUTO_APROBADO")


def run_edge(campaign: Path, task: dict, artifact_name: str, rate: float, timeout: float) -> tuple[int, dict | None, str]:
    command = [
        sys.executable,
        str(EDGE_PROBE),
        task["base"],
        "--artifact-dir",
        str(campaign / RECON_DIR / "auto" / artifact_name),
        "--rate",
        str(rate),
    ]
    for spec in task.get("resolve", []):
        command += ["--resolve", spec]
    via = task.get("via")
    if isinstance(via, dict):
        command += [
            "--via",
            via["endpoint"],
            "--via-method",
            via.get("method", "POST"),
            "--via-encoding",
            via.get("encoding", "json"),
        ]
        for header in via.get("headers", []):
            command += ["--via-header", header]
        if via.get("method", "POST") == "POST":
            command += ["--via-body", via.get("body_template", "")]
    try:
        completed = subprocess.run(
            command,
            cwd=campaign,
            capture_output=True,
            text=True,
            timeout=max(1.0, timeout),
        )
    except subprocess.TimeoutExpired:
        return 124, None, "timeout"
    except OSError as exc:
        return 1, None, str(exc)
    record_path = campaign / RECON_DIR / "auto" / artifact_name / "record.json"
    if completed.returncode != 0 or not record_path.is_file():
        return completed.returncode or 1, None, completed.stderr.strip()[-500:]
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return 1, None, str(exc)
    return 0, record, ""


def extract_scope(campaign: Path, record_path: Path) -> None:
    try:
        subprocess.run(
            [
                sys.executable,
                str(SCOPE),
                "--campaign",
                str(campaign),
                "extract",
                "--evidence",
                str(record_path),
                "--source",
                "edge-probe",
            ],
            cwd=campaign,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


def outlier_list(record: dict) -> list[dict]:
    result = []
    for probe in record.get("probes", []):
        if probe.get("verdict") == "OUTLIER":
            path = str(probe.get("path", "") or "")
            if not path:
                try:
                    path = urlsplit(str(probe.get("internal_url", ""))).path
                except ValueError:
                    path = ""
            result.append(
                {
                    "path": path,
                    "status": probe.get("status", 0),
                    "bytes": probe.get("bytes", 0),
                    "content_type": probe.get("content_type", ""),
                }
            )
    return result


def review_text(data: dict) -> str:
    lines = [
        REVIEW_TITLE,
        "",
        "Pasada determinista de control-plane; no crea FACTS ni INTENTS.",
        "Convertí los outliers en hechos CTRL/VER y activos; los vhosts ya fueron",
        "propuestos en SCOPE.md. No repitas este barrido.",
        "",
        f"- catálogo: {data.get('catalog_hash', '—')}",
        f"- bases directas probadas: {data.get('bases_probed', 0)}/{data.get('bases_total', 0)}",
        f"- SSRF probados: {data.get('ssrf_probed', 0)}/{data.get('ssrf_total', 0)}",
        f"- outliers: {data.get('outliers', 0)} · vhosts auto-aprobados: {data.get('scope_auto_added', 0)}",
    ]
    if data.get("errors"):
        lines += ["", "## Errores", ""] + [f"- {item}" for item in data["errors"][:10]]
    for record in data.get("records", []):
        lines += ["", f"## {record['mode']} {record['base']}"]
        if record.get("via"):
            lines.append(f"- vía: {record['via'].get('method', '')} {record['via'].get('endpoint', '')}")
        lines.append(f"- record: `{record['record']}`")
        if record.get("outliers"):
            for item in record["outliers"][:12]:
                lines.append(
                    f"- OUTLIER {item.get('path')} -> {item.get('status')} "
                    f"{item.get('bytes')} {item.get('content_type')}"
                )
        else:
            lines.append("- sin outliers")
        if record.get("vhost_candidates"):
            lines.append("- vhosts candidatos: " + ", ".join(record["vhost_candidates"][:12]))
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    campaign = Path(args[0]).resolve() if args else Path.cwd()
    if not campaign.is_dir():
        print(f"ERROR: no existe la campaña {campaign}", file=sys.stderr)
        return 2
    if os.environ.get("TALOS_RECON_AUTO", "off").strip().lower() != "safe":
        print("recon_auto off")
        return 0
    state = read_state(campaign / "STATE.md")
    phase = str(state.get("PHASE", "") or "")
    status = str(state.get("STATUS", "") or "").upper()
    if phase not in ALLOWED_PHASES or status.startswith(("DONE", "BLOCKED")):
        print(f"recon_auto skipped phase={phase or '—'} status={status or '—'}")
        return 0
    if not (campaign / "ASSETS.md").is_file():
        print("recon_auto skipped: sin ASSETS.md")
        return 0

    try:
        catalog = parse_catalog()
    except ValueError as exc:
        print(f"recon_auto error: {exc}", file=sys.stderr)
        return 1
    result = load(campaign)
    tasks, bases_total, ssrf_total = tasks_for(campaign, result)
    seen = load_seen(campaign)
    max_tasks = env_int("TALOS_RECON_AUTO_MAX_BASES", 5)
    rps = env_float("TALOS_RECON_AUTO_RPS", 1.0)
    delay = request_delay(rps)
    error_cooldown = env_int("TALOS_RECON_AUTO_ERROR_COOLDOWN", 1800)
    now = time.time()
    total_timeout = env_int("TALOS_RECON_AUTO_TIMEOUT", 180)
    deadline = time.monotonic() + total_timeout

    selected: list[dict] = []
    for task in tasks:
        key = task_key(task, catalog["hash"])
        entry = seen.get(key)
        if entry is not None:
            if not isinstance(entry, dict) or seen_error_recent(
                entry, now, error_cooldown
            ):
                continue
        selected.append({**task, "_key": key})
        if len(selected) >= max_tasks:
            break

    auto_before = auto_count(campaign)
    records: list[dict] = []
    errors: list[str] = []
    bases_probed = 0
    ssrf_probed = 0
    for index, task in enumerate(selected, start=1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            errors.append("timeout global del pass")
            break
        prefix = "via" if task["mode"] == "via" else "direct"
        slug = re.sub(r"[^a-z0-9._-]+", "-", task["base"].lower())[:40].strip("-")
        artifact = f"{prefix}-{index:02d}-{slug}"
        timeout = edge_timeout(len(catalog["entries"]), delay, remaining)
        rc, record, error = run_edge(campaign, task, artifact, delay, timeout)
        if rc == 0 and record is not None and not record_has_http_success(record):
            rc, record, error = 1, None, "sin respuestas HTTP (todos los probes fallaron)"
        if rc != 0 or record is None:
            errors.append(f"{task['mode']} {task['base']}: {error or 'rc=' + str(rc)}")
            # Un fallo no se reintenta en cada iteración: la corrida real
            # gastaba 2 min por iteración en dos bases caídas. Se guarda un
            # cooldown y se reintenta más tarde o cuando cambie el catálogo.
            seen[task["_key"]] = {
                "status": "error",
                "ts": time.time(),
                "error": (error or ("rc=" + str(rc)))[:200],
            }
            continue
        record_path = campaign / RECON_DIR / "auto" / artifact / "record.json"
        extract_scope(campaign, record_path)
        seen[task["_key"]] = now_iso()
        if task["mode"] == "via":
            ssrf_probed += 1
        else:
            bases_probed += 1
        records.append(
            {
                "mode": task["mode"],
                "base": record.get("base", task["base"]),
                "record": (RECON_DIR / "auto" / artifact / "record.json").as_posix(),
                "via": record.get("via"),
                "outliers": outlier_list(record),
                "vhost_candidates": record.get("vhost_candidates", []),
            }
        )

    auto_after = auto_count(campaign)
    data = {
        "version": 1,
        "generated_at": now_iso(),
        "phase": phase,
        "catalog_hash": catalog["hash"],
        "bases_total": bases_total,
        "ssrf_total": ssrf_total,
        "bases_probed": bases_probed,
        "ssrf_probed": ssrf_probed,
        "outliers": sum(len(record["outliers"]) for record in records),
        "scope_auto_added": max(0, auto_after - auto_before),
        "records": records,
        "errors": errors,
    }
    latest = campaign / LATEST_FILE
    latest.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(latest, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    if records or errors:
        write_text_atomic(campaign / REVIEW_FILE, review_text(data))
    seen_path = campaign / SEEN_FILE
    seen_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(seen_path, json.dumps(seen, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    print(
        f"recon_auto bases={bases_probed}/{bases_total} "
        f"ssrf={ssrf_probed}/{ssrf_total} outliers={data['outliers']} "
        f"scope_auto={data['scope_auto_added']} errors={len(errors)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
