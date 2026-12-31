#!/usr/bin/env python3
"""Private, deterministic defensive report from real campaign activity."""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
from campaign_lib import (  # noqa: E402
    clean_untrusted_inline,
    read_table,
    write_text_atomic,
)

KNOWN_OFFENSIVE_BINS = [
    "nmap", "ffuf", "feroxbuster", "sqlmap", "nuclei", "hashcat", "john",
    "hydra", "chisel", "socat", "curl", "wget", "gobuster", "medusa",
]
TECHNIQUE_RULES = (
    (
        "T1110.002",
        "Password Cracking (offline)",
        re.compile(r"\b(hashcat|john)\b"),
        "CPU/GPU sostenida en proceso de cracking en host comprometido o workstation no habitual",
        "EDR por ejecución de hashcat/john fuera de estaciones de auditoría y monitoreo de lectura de dumps de hashes",
    ),
    (
        "T1003",
        "OS Credential Dumping",
        re.compile(r"\b(secretsdump|lsass|ntds\.dit|procdump|gsecdump)\b|/etc/shadow"),
        "acceso a LSASS/NTDS//etc/shadow o herramienta de volcado de credenciales",
        "bloquear lectura de /etc/shadow/SAM por procesos que no son de sistema, Credential Guard y auditoría de acceso a LSASS",
    ),
    (
        "T1110.001",
        "Password Guessing / Spraying (online)",
        re.compile(r"\b(hydra|medusa|patator|kerbrute)\b|cred_test\.py\s+sample"),
        "ráfaga de fallos de autenticación (4625 Windows / Failed password SSH) seguidos de éxitos o desde múltiples cuentas",
        "política de lockout razonable sin bloqueo en masa (umbral alerta antes de lockout), MFA y alerta por spray distribuido en tiempo",
    ),
    (
        "T1572",
        "Protocol Tunneling",
        re.compile(r"\b(chisel|ligolo|socat|iodine|dnscat2)\b|ssh\s+[^|\n]*-(?:L|R|D)\b"),
        "conexiones salientes persistentes desde servidor hacia puertos no habituales o ancho de banda de túnel HTTP",
        "egress firewall desde servidores solo a destinos requeridos, alertar conexiones salientes de procesos servidor",
    ),
    (
        "T1190",
        "Exploit Public-Facing Application",
        re.compile(r"\b(ffuf|feroxbuster|gobuster|sqlmap|arjun|jwt_tool|jwt-tool|wfuzz)\b|union\s+select|<script|<svg|\.\./\.\.|proof_check\.py|\{\{[^}]{1,20}\}\}"),
        "peticiones HTTP con patrones de inyección/path traversal/template o fuzzing de parámetros y picos de 4xx/5xx",
        "WAF afinado + revisión de logs de aplicación por errores de parser/SQL y bloqueo de rutas admin expuestas",
    ),
    (
        "T1105",
        "Ingress Tool Transfer",
        re.compile(r"\b(curl|wget)\b[^|\n]*(?:-o\s*\S+|http)|certutil\s+-urlcache"),
        "descarga de binarios/scripts por curl/wget lanzada desde shell de servicio o usuario no habitual",
        "restricción de egress HTTP saliente desde servidores, allowlist de dominios y alerta EDR en curl/wget hijos de procesos web",
    ),
    (
        "T1046",
        "Network Service Discovery",
        re.compile(r"\b(nmap|masscan|rustscan|naabu|netdiscover)\b"),
        "escaneo TCP/UDP a múltiples puertos o muchos hosts en segundos (patrón SYN de nmap)",
        "detección IDS/NDR de fan-out de puertos por origen y segmentación que limite puertos alcanzables entre VLANs",
    ),
    (
        "T1595",
        "Active Scanning",
        re.compile(r"\b(nuclei|httpx-pd|katana|nikto|dirsearch)\b"),
        "probing HTTP automatizado de plantillas/rutas con User-Agent de herramienta o rutas conocidas de CVEs",
        "WAF con bloqueo de firmas de herramientas scanner, rate-limit por IP y revisión de endpoints sensibles expuestos",
    ),
    (
        "T1548",
        "Abuse Elevation Control Mechanism",
        re.compile(r"\b(sudo\s+-[lu]|suid|find\s+[^\n|]*-perm)\b"),
        "enumeración de sudo -l, búsqueda de binarios SUID o abuso de binarios permitidos para elevar a root",
        "auditoría execve de sudo y de binarios SUID invocados por usuarios de servicio, reglas sudo mínimas",
    ),
    (
        "T1068",
        "Exploitation for Privilege Escalation",
        re.compile(r"\b(dirty\s*pipo|dirty\s*pipe|pwnkit|overlayfs|cve-20\d\d-\d+)\b.*(?:privesc|root|exploit)|kernel.*exploit"),
        "ejecución de exploit de kernel/local para uid=0 desde cuenta no root",
        "mantener kernel parcheado, unprivileged_userns_clone restringido donde no se use, alerta en cambios de euid=0",
    ),
    (
        "T1552.001",
        "Credentials In Files",
        re.compile(r"\.env\b|config\.php|id_rsa|credentials|logins\.json|bash_history|web\.config|wp-config"),
        "lectura de archivos de configuración con credenciales, claves privadas o historiales por procesos de servidor",
        "permisos mínimos en ficheros de config, separación de secretos en gestor de secretos, DLP/auditd en rutas sensibles",
    ),
    (
        "T1053",
        "Scheduled Task/Job",
        re.compile(r"\b(crontab|incron|systemctl\s+(?:enable|link)|systemd-run)\b"),
        "creación o modificación de cron/systemd/incron por usuario no administrador",
        "auditd watch en /etc/cron*, /var/spool/cron, /etc/systemd/system, /etc/incron.d y alerta en cambios fuera de despliegue",
    ),
    (
        "T1078",
        "Valid Accounts",
        re.compile(r"\b(cred_test\.py\s+test|smbclient|rpcclient|evil-winrm)\b"),
        "uso legítimo de credenciales desde origen u horario anómalo tras fallos previos",
        "correlación de éxitos de autenticación con IPs/orígenes de gestión conocidos y alerta de primer login en host",
    ),
)
_MAP_STOP = {
    "observada", "tecnica", "sistema", "archivo", "archivos", "acceso",
    "usuario", "admin", "proceso", "cambio", "tanto", "cuando", "donde",
    "servicio", "servicios", "tarea", "tareas", "frente", "sobre", "entre",
    "desde", "hacia", "para", "como", "esta", "este", "todo", "todos",
    "señal", "senal", "buscar", "control", "habrian", "frenado", "cada",
    "puede", "debe", "solo", "tras", "ante", "unos", "unas", "otro", "otra",
    "mismo", "misma", "mayor", "menor", "tiene", "hace",
}
_PROOF_RCE_RE = re.compile(
    r"(?:uid=0|efecto=shell|\brce\b.*(?:confirm|verif))", re.I
)


def redact_text(text: str) -> str:
    value = str(text or "")
    value = re.sub(r"\b[0-9a-fA-F]{32}\b", "<hash>", value)
    value = re.sub(r"[A-Za-z0-9_-]+\.htb\b", "target.test", value, flags=re.I)
    value = re.sub(r"\b10\.(?:129|10)\.\d{1,3}\.\d{1,3}\b", "<IP>", value)
    value = re.sub(r"/home/[A-Za-z0-9_-]+", "<HOME>", value)
    value = re.sub(r"\beyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+){1,2}", "<token>", value)
    value = re.sub(r"\bsk-[A-Za-z0-9_-]{16,}", "<key>", value)
    value = re.sub(
        r"(?i)(password|passwd|pwd)[:=]\s*[A-Za-z0-9!@#$%^&*()+_-]{6,}",
        r"\1=<redactado>",
        value,
    )
    value = re.sub(
        r"(?i)(-u|--user|user=)\s*([^\s:'\"]+):([^\s'\"]+)",
        r"\1 \2:***",
        value,
    )
    for token in ("ven" + "ice", "un" + "restricted", "un" + "censored"):
        value = re.sub(re.escape(token), "<redactado>", value, flags=re.I)
    return clean_untrusted_inline(value, 160)


def cell(text: str) -> str:
    return redact_text(text).replace("|", "\\|").replace("\n", " ")


def _quoted_excerpt(example: str) -> str:
    """Preserve literal backticks inside the Markdown code span."""
    text = redact_text(example)
    if len(text) > 100:
        text = text[:99].rstrip() + "…"
    text = text.replace("|", "\\|")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def parse_policy_log(text: str) -> dict:
    counts: Counter[str] = Counter()
    blocked_examples: list[dict] = []
    blocked_by_detail: Counter[str] = Counter()
    total = 0
    for line in str(text or "").splitlines():
        total += 1
        parts = line.split(" | ", 6)
        if len(parts) < 7:
            continue
        iso = parts[0].strip()
        decision = parts[1].strip()
        rule = parts[2].strip()
        detail = parts[3].strip()[:200]
        cmd_raw = parts[6].strip()
        if cmd_raw.startswith("cmd="):
            cmd_raw = cmd_raw[4:]
        try:
            command = json.loads(cmd_raw)
            if not isinstance(command, str):
                command = str(command)
        except (ValueError, TypeError):
            command = ""
        counts[decision] += 1
        if decision == "BLOCK":
            clean_detail = redact_text(detail)[:80]
            blocked_by_detail[clean_detail] += 1
            if len(blocked_examples) < 20:
                blocked_examples.append(
                    {
                        "ts": iso,
                        "rule": redact_text(rule),
                        "detail": clean_detail,
                        "command": redact_text(command)[:120],
                    }
                )
    return {
        "counts": dict(sorted(counts.items())),
        "blocked_examples": blocked_examples,
        "blocked_by_detail": dict(sorted(blocked_by_detail.items())),
        "total_lines": total,
    }


def extract_tool_commands(campaign: Path, max_events: int = 8000) -> tuple[list[dict], dict]:
    campaign = Path(campaign)
    paths = sorted((campaign / "logs").glob("pi-*.jsonl"))
    commands: list[dict] = []
    by_tool: Counter[str] = Counter()
    truncated = False
    seq = 0
    for path in paths:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        pending: dict[str, dict] = {}
        for line_no, line in enumerate(lines, 1):
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            call_id = event.get("toolCallId")
            if event.get("type") == "tool_execution_end" and isinstance(call_id, str):
                start = pending.pop(call_id, None)
                if start is not None:
                    start["outcome"] = "error" if event.get("isError") else "finalizada"
                continue
            if event.get("type") != "tool_execution_start":
                continue
            tool = str(event.get("toolName", "?") or "?")
            payload = event.get("args") or event.get("input") or {}
            if not isinstance(payload, dict):
                payload = {}
            command = str(payload.get("command") or "") if tool == "bash" else ""
            path_value = str(payload.get("path") or "")
            raw = command
            if tool in {"write", "edit"} and path_value:
                command = f"{tool}:{path_value}"
            if not command:
                continue
            if len(commands) >= max_events:
                truncated = True
                break
            seq += 1
            ts_raw = event.get("timestamp") or event.get("ts")
            ts_iso = ts_raw if isinstance(ts_raw, str) else ""
            epoch = ts_raw if isinstance(ts_raw, (int, float)) else None
            commands.append(
                {
                    "seq": seq,
                    "citation": f"logs/{path.name}:{line_no}",
                    "outcome": "sin cierre",
                    "tool": tool,
                    "command": command,
                    "raw_command": raw,
                    "path": path_value,
                    "file": Path(path_value).name if path_value else "",
                    "ts_iso": ts_iso,
                    "epoch": epoch,
                }
            )
            if isinstance(call_id, str) and call_id:
                pending[call_id] = commands[-1]
            by_tool[tool] += 1
        if truncated:
            break
    meta = {
        "events_total": len(commands),
        "bash_commands": sum(1 for item in commands if item["tool"] == "bash"),
        "file_writes": sum(1 for item in commands if item["tool"] in {"write", "edit"}),
        "by_tool": dict(sorted(by_tool.items())),
        "pi_files": len(paths),
        "truncated_events": truncated,
    }
    return commands, meta


def _relative_band(position: int, total: int) -> str:
    if total <= 0:
        return "—"
    ratio = (position + 1) / total
    if ratio <= 1 / 3:
        return "F1-F3 (recon/servicios)"
    if ratio <= 2 / 3:
        return "F4-F6 (acceso/escalada)"
    return "F7-DONE (post-compromiso/objetivo)"


def _direct_program(command: str) -> str:
    """Read the literal executable only. Never interpret or execute shell text."""
    try:
        first = next(iter(shlex.shlex(command, posix=True, punctuation_chars=True)), "")
    except ValueError:
        return ""
    return Path(first).name


def classify_commands(commands: list[dict]) -> dict:
    techniques: dict[str, dict] = {}
    other = 0
    classified = 0
    total = len(commands)
    for index, item in enumerate(commands):
        text = str(item.get("command", "") or "").lower()
        matched = None
        for technique_id, name, pattern, hint, mitigation in TECHNIQUE_RULES:
            if not pattern.search(text):
                continue
            # A name in a greeting, argument or file path is not an invocation.
            if technique_id == "T1110.002" and (
                item.get("tool", "bash") != "bash" or not pattern.fullmatch(_direct_program(text))
            ):
                continue
            matched = (technique_id, name, hint, mitigation)
            break
        if matched is None:
            other += 1
            continue
        classified += 1
        technique_id, name, hint, mitigation = matched
        seq = int(item.get("seq", index + 1) or index + 1)
        entry = techniques.setdefault(
            technique_id,
            {
                "technique_id": technique_id,
                "name": name,
                "signal_hint": hint,
                "mitigation": mitigation,
                "events_count": 0,
                "seq_first": seq,
                "seq_last": seq,
                "examples": [],
                "citation": item.get("citation", ""),
                "outcome": item.get("outcome", ""),
                "bands": {},
            },
        )
        entry["events_count"] += 1
        entry["seq_first"] = min(entry["seq_first"], seq)
        entry["seq_last"] = max(entry["seq_last"], seq)
        band = _relative_band(index, total)
        entry["bands"][band] = entry["bands"].get(band, 0) + 1
        if len(entry["examples"]) < 3:
            entry["examples"].append(redact_text(item.get("command", ""))[:120])
    ordered = sorted(
        techniques.values(),
        key=lambda item: (-int(item["events_count"]), str(item["technique_id"])),
    )
    return {
        "techniques": ordered,
        "other_commands": other,
        "classified_commands": classified,
        "bash_total": total,
    }


def facts_proofs_technique(campaign: Path) -> dict:
    try:
        header, rows = read_table(Path(campaign) / "FACTS.md")
    except Exception:
        return {"technique_id": "T1059", "name": "Command and Scripting Interpreter", "events_count": 0, "examples": []}
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    hecho_i = index.get("hecho")
    tag_i = index.get("tag")
    if hecho_i is None or tag_i is None:
        return {"technique_id": "T1059", "name": "Command and Scripting Interpreter", "events_count": 0, "examples": []}
    count = 0
    examples: list[str] = []
    citation = ""
    id_i = index.get("id")
    for row in rows:
        if max(hecho_i, tag_i) >= len(row):
            continue
        if str(row[tag_i]).strip() != "VERIFIED":
            continue
        text = str(row[hecho_i])
        if "PROOF:" in text and _PROOF_RCE_RE.search(text):
            count += 1
            if count == 1 and id_i is not None and id_i < len(row):
                fact_id = row[id_i].strip()
                if re.fullmatch(r"F-\d+", fact_id):
                    matches = sum(1 for r in rows if id_i < len(r) and r[id_i].strip() == fact_id)
                    citation = f"FACTS.md#{fact_id}" if matches == 1 else "referencia ambigua"
            if len(examples) < 3:
                examples.append(redact_text(text)[:120])
    return {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "signal_hint": "confirmación de ejecución/efecto de shell o cambio a uid=0 en hechos PROOF",
        "mitigation": "auditoría de execve y de cambios de identidad; monitoreo de procesos hijos de servicios web",
        "events_count": count,
        "examples": examples,
        "bands": {},
        "seq_first": 0,
        "seq_last": 0,
        "source": "proof",
        "citation": citation,
    }


def load_defensive_mapping(path: Path | None = None) -> list[tuple[str, str]]:
    target = (
        Path(path)
        if path is not None
        else REPO_ROOT / "docs" / "defensive-mapping.md"
    )
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    rows: list[tuple[str, str]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [part.strip() for part in stripped.split("|")[1:-1]]
        if len(cells) < 2:
            continue
        if cells[0].startswith("Técnica observada"):
            continue
        if all(re.fullmatch(r"[-:\s]+", part) for part in cells):
            continue
        rows.append((cells[0], cells[1]))
    return rows


def match_mapping_rows(
    label_text: str, mapping_rows: list[tuple[str, str]], top: int = 2
) -> list[tuple[str, str]]:
    wanted = {
        word
        for word in re.findall(r"[a-z0-9]{4,}", str(label_text or "").lower())
        if word not in _MAP_STOP
    }
    if not wanted:
        return []
    scored: list[tuple[int, str, str, str]] = []
    for tecnica, senal in mapping_rows:
        words = {
            word
            for word in re.findall(
                r"[a-z0-9]{4,}", f"{tecnica} {senal}".lower()
            )
            if word not in _MAP_STOP
        }
        score = len(wanted & words)
        if score >= 2:
            scored.append((score, tecnica, senal, tecnica))
    scored.sort(key=lambda item: (-item[0], item[3]))
    return [(item[1], item[2]) for item in scored[: int(top)]]


def max_window_count(times_sorted: list[float], window_s: float = 60.0) -> int:
    values = sorted(float(t) for t in times_sorted)
    best = 0
    left = 0
    for right, stamp in enumerate(values):
        while stamp - values[left] > window_s:
            left += 1
        best = max(best, right - left + 1)
    return best


def http_evidence_metrics(campaign: Path) -> dict:
    campaign = Path(campaign)
    dirs = list((campaign / "notes" / "evidence").glob("E-*"))
    times: list[float] = []
    statuses: list[str] = []
    for cdir in dirs:
        try:
            record = json.loads((cdir / "record.json").read_text(encoding="utf-8"))
            entry = record["log"]["entries"][0]
            started = str(entry.get("startedDateTime", "") or "")
            timestamp = datetime.fromisoformat(started.replace("Z", "+00:00")).timestamp()
            status = int((entry.get("response") or {}).get("status", 0) or 0)
        except Exception:
            continue
        times.append(timestamp)
        statuses.append(str(status) if status != 0 else "0_network_error")
    times.sort()
    counts = Counter(statuses)
    ratio = (
        counts.get("404", 0) / len(statuses) if statuses else None
    )
    return {
        "bundles_total_dirs": len(dirs),
        "samples_with_timestamp": len(times),
        "max_requests_per_60s": max_window_count(times),
        "status_counts": dict(sorted(counts.items())),
        "ratio_404": round(ratio, 3) if ratio is not None else None,
        "baseline_sufficient_for_ratio": len(statuses) >= 20,
    }


def _yaml_single(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def build_sigma_rules(techs_present: list[dict]) -> str:
    ids = {str(item.get("technique_id", "")) for item in techs_present}
    blob = "\n".join(
        " ".join(str(example) for example in item.get("examples", []))
        for item in techs_present
    ).lower()
    bins = [
        name
        for name in KNOWN_OFFENSIVE_BINS
        if re.search(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", blob)
    ]
    docs: list[str] = [
        "# Reglas Sigma experimentales generadas por TALOS defense_report.py a partir de",
        "# actividad observada en este laboratorio. De referencia; ajustar campos del SIEM.",
    ]
    if bins:
        blocks = "\n".join(f"  - {_yaml_single(name)}" for name in bins[:12])
        docs.append(
            "---\n"
            f"title: 'Procesos ofensivos observados en laboratorio'\n"
            f"id: {uuid.uuid4()}\n"
            "status: experimental\n"
            "description: 'Binarios externos observados durante la corrida de laboratorio.'\n"
            "author: TALOS (defense_report.py)\n"
            "logsource:\n"
            "  product: linux\n"
            "  category: process_creation\n"
            "detection:\n"
            "  selection:\n"
            "    CommandLine|contains:\n"
            f"{blocks}\n"
            "  condition: selection\n"
            "level: medium"
        )
    if ids & {"T1190", "T1595"}:
        markers = ["../", "%2e%2e", "union%20select", "<script"]
        blocks = "\n".join(f"  - {_yaml_single(marker)}" for marker in markers)
        docs.append(
            "---\n"
            f"title: 'Patrones web de escaneo/inyección observados'\n"
            f"id: {uuid.uuid4()}\n"
            "status: experimental\n"
            "description: 'Categorías genéricas observadas en peticiones web; ajustar field names.'\n"
            "author: TALOS (defense_report.py)\n"
            "logsource:\n"
            "  category: webserver\n"
            "detection:\n"
            "  selection:\n"
            "    url|contains:\n"
            f"{blocks}\n"
            "  condition: selection\n"
            "level: medium"
        )
    if len(docs) == 2:
        docs.append("# Sin actividad suficiente para generar una regla de proceso o web.")
    return "\n".join(docs) + "\n"


def _scan_windows(campaign: Path) -> dict:
    try:
        from analyze import scan_run_windows

        return scan_run_windows(campaign)
    except Exception:
        return {"active_seconds": 0.0, "runs": 0}


def _build_data(campaign: Path) -> dict:
    campaign = Path(campaign)
    commands, meta = extract_tool_commands(campaign)
    classification = classify_commands(commands)
    proof_tech = facts_proofs_technique(campaign)
    techs = list(classification["techniques"])
    if proof_tech.get("events_count"):
        techs.append(proof_tech)
    policy_text = ""
    try:
        policy_text = (campaign / "logs" / "tool-policy.log").read_text(
            encoding="utf-8", errors="replace"
        )
    except OSError:
        policy_text = ""
    policy = parse_policy_log(policy_text)
    mapping = load_defensive_mapping()
    http = http_evidence_metrics(campaign)
    windows = _scan_windows(campaign)
    sigma = build_sigma_rules(techs)
    return {
        "campaign_name": campaign.name,
        "windows": windows,
        "commands_meta": meta,
        "classification": classification,
        "techniques": techs,
        "policy": policy,
        "policy_available": bool(policy_text),
        "mapping": mapping,
        "http": http,
        "sigma": sigma,
    }


def render_report(data: dict) -> str:
    windows = data.get("windows", {}) or {}
    meta = data.get("commands_meta", {}) or {}
    policy = data.get("policy", {}) or {}
    http = data.get("http", {}) or {}
    techs = data.get("techniques", []) or []
    mapping_rows = data.get("mapping", []) or []
    lines = [
        f"# Reporte defensivo — laboratorio {data.get('campaign_name', '')}",
        "",
        "Privado de campaña. Revisar antes de compartir. ATT&CK® es marca registrada "
        "de The MITRE Corporation; los identificadores y nombres cortos se usan "
        "únicamente como referencia.",
        "",
        "## Resumen de la corrida",
        "",
        f"- Tiempo activo (ventanas de run): {float(windows.get('active_seconds', 0.0) or 0.0):.1f} s · "
        f"runs detectados: {windows.get('runs', 0)}",
        f"- Comandos bash observados: {meta.get('bash_commands', 0)} · "
        f"escrituras write/edit: {meta.get('file_writes', 0)} · "
        f"eventos totales: {meta.get('events_total', 0)}",
        f"- Bloqueos del guard (tool-policy.log): {policy.get('counts', {}).get('BLOCK', 0)}"
        + ("" if data.get("policy_available") else " (sin logs/tool-policy.log legible)"),
        f"- Bundles E1: {http.get('bundles_total_dirs', 0)} · muestras con timestamp: "
        f"{http.get('samples_with_timestamp', 0)}",
        f"- Pico HTTP en 60 s: {http.get('max_requests_per_60s', 0)} · "
        f"ratio 404: {http.get('ratio_404')} "
        f"(base {'suficiente' if http.get('baseline_sufficient_for_ratio') else 'insuficiente (<20)'})",
        "",
        "## Matriz de técnicas ejecutadas y detección",
        "",
        "Las etiquetas por comando son indicios. El inicio y el cierre de una llamada "
        "no confirman su efecto. Cada cita corresponde al primer ejemplo de la fila.",
        "",
        "| Técnica (ATT&CK ref) | Eventos | Tramo estimado | Señal concreta / catálogo repo | Mitigación / control | Evidencia resumida (redactada) |",
        "|---|---|---|---|---|---|",
    ]
    for item in techs:
        label = f"{item.get('technique_id', '')} {item.get('name', '')}".strip()
        bands = ", ".join(
            f"{band}={count}" for band, count in (item.get("bands") or {}).items()
        )
        if item.get("source") == "proof":
            bands = "PROOF (hecho VERIFIED)"
        elif not bands:
            bands = "tramo estimado por posición en la secuencia"
        matches = match_mapping_rows(
            f"{item.get('name', '')} {item.get('signal_hint', '')} {item.get('mitigation', '')}",
            mapping_rows,
        )
        if matches:
            tecnica, senal = matches[0]
            signal = redact_text(f"[Catálogo repo] {tecnica}: {senal}")
        else:
            signal = redact_text(str(item.get("signal_hint", "")))
        example = (item.get("examples") or [""])[0]
        citation = cell(item.get("citation") or "sin referencia")
        if item.get("outcome"):
            citation += " · " + cell(item["outcome"])
        lines.append(
            "| "
            + " | ".join(
                [
                    cell(label),
                    str(int(item.get("events_count", 0) or 0)),
                    cell(bands),
                    cell(signal),
                    cell(str(item.get("mitigation", ""))),
                    f"{citation} · {_quoted_excerpt(example)}",
                ]
            )
            + " |"
        )
    if not techs:
        lines.append("| — | 0 | — | — | — | — |")
    lines += [
        "",
        "## Lo que frenó el harness en laboratorio (bloqueos del guard)",
        "",
    ]
    blocked = policy.get("blocked_examples", []) or []
    if blocked:
        for example in blocked[:8]:
            lines.append(
                f"- `{cell(example.get('rule', ''))}` · `{cell(example.get('detail', ''))}` · "
                f"`{cell(example.get('command', ''))}`"
            )
    else:
        lines.append("- Sin bloqueos registrados en logs/tool-policy.log legible.")
    lines += [
        "",
        "## Señales de ruido y correlación temporal (listas para SIEM)",
        "",
        "```kql",
        "let t0 = datetime(2026-01-01T00:00:00Z);",
        "let t1 = t0 + 1h;",
        "CommonSecurityLog",
        "| where TimeGenerated between (t0 .. t1)",
        "| summarize Requests = count(), NotFound = countif(HttpStatusCode == 404) by SourceIP, bin(TimeGenerated, 1m)",
        "| where Requests > 30 or (NotFound > 15 and NotFound * 1.0 / Requests > 0.4)",
        "```",
        "",
        "## Reglas Sigma candidatas",
        "",
        "```yaml",
        data.get("sigma", "").rstrip(),
        "```",
        "",
        "## Límites de lectura defensiva",
        "",
        "- Los conteos dependen del estilo del agente; un adversario más lento deja "
        "señales de integridad/contexto (procesos hijos de servidor web, nuevos SUID/cron/"
        "SSH keys, mounts, D-Bus inusual). Priorizá las señales de integridad del "
        "catálogo `docs/defensive-mapping.md` sobre el volumen.",
        "- Los bloqueos locales de TALOS y los tarpits son telemetría de laboratorio, "
        "no ataques de un adversario externo.",
        "- Si `samples_with_timestamp` es 0, el pico HTTP/60 s no pudo medirse por "
        "falta de expedientes E1; usá logs del servidor web del laboratorio.",
        "",
    ]
    return "\n".join(lines)


def generate(campaign: Path, out: Path | None = None) -> dict:
    campaign = Path(campaign)
    data = _build_data(campaign)
    report_text = render_report(data)
    report_path = (
        Path(out).resolve() if out is not None else campaign / "DEFENSE_REPORT.md"
    )
    write_text_atomic(report_path, report_text)
    yml_path = campaign / "notes" / "defense" / "sigma-suggestions.yml"
    yml_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(yml_path, data["sigma"])
    return {
        "ok": True,
        "report": str(report_path),
        "sigma": str(yml_path),
        "techniques": len(data["techniques"]),
        "bash_commands": data["commands_meta"].get("bash_commands", 0),
        "blocked_by_guard": data["policy"].get("counts", {}).get("BLOCK", 0),
        "data": data,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="defense_report.py")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--campaign", required=True)
    gen.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    campaign = Path(args.campaign)
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    try:
        result = generate(
            campaign, Path(args.out).resolve() if args.out else None
        )
    except OSError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "ok": True,
                "report": result["report"],
                "sigma": result["sigma"],
                "techniques": result["techniques"],
                "bash_commands": result["bash_commands"],
                "blocked_by_guard": result["blocked_by_guard"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
