#!/usr/bin/env python3
"""Coverage gate for F1/F2 reconnaissance (RECON v2).

The validator checks form: tables, IDs, references and gates. This script
checks *coverage*: whether the records show a top-1000/top-100 scan, an asset
for every open port, a fingerprint plus CVE mapping for every service, an HTTP
baseline, the control-plane checklist, and a reason for every pending asset.

Usage:
    recon_gate.py <campaign> [--mode enforce|warn|off] [--write-review]
                            [--summary] [--json]

Exit codes:
    0  no findings, or gate not applicable
    10 warnings only (the review exists, but no hard block)
    11 blockers (in enforce mode run.sh may revert PHASE/STATUS)
    2  usage/campaign error

The gate is intentionally conservative: a campaign without ASSETS.md (legacy)
is not applicable. New campaigns always have the ledger from the template.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import read_state  # noqa: E402
from edge_catalog import parse_catalog  # noqa: E402
from state_set import set_field  # noqa: E402
from validate import load  # noqa: E402

VER_RE = re.compile(r"\bVER\s*:", re.I)
VERSION_RE = re.compile(r"\d+\.\d+")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
NO_CVE_RE = re.compile(
    r"(?:sin|no)\s+cve|(?:sin|no)\s+exploit|no\s+vulnerable|sin\s+vulnerabilidad|"
    r"cve\s*:\s*(?:n/?a|none|ninguno)",
    re.I,
)
BASE_RE = re.compile(r"\bBASE\s*:|l[ií]nea\s+base|baseline", re.I)
CTRL_RE = re.compile(r"\bCTRL\s*:|control\s*[- ]?plane", re.I)
TOP_RE = re.compile(r"(?:--top-ports|top[-_ ]?(?:100|1000)|nmap-top|recon-fast\.sh)", re.I)
FULL_RE = re.compile(r"(?:-p-|--full|nmap-full)", re.I)
PHASE_RE = re.compile(r"F\d+(?:\.\d+)?")
OPEN_PORT_RE = re.compile(r"^\s*(\d+)/(tcp|udp)\s+open\b", re.I)
HARNESS_BLOCK_PREFIXES = (
    "BUDGET:",
    "API_",
    "PI_ERROR",
    "TIMEOUT",
    "SIN_PROGRESO",
    "FAMILIA_AGOTADA",
)


def phase_key(value: str) -> str:
    match = PHASE_RE.search(value or "")
    return match.group(0) if match else (value or "").strip()


def fact_text(fact: dict, fields: tuple[str, ...] = ("hecho", "comando", "artefacto")) -> str:
    return " ".join(str(fact.get(field, "") or "") for field in fields)


def cited_text(result: dict, facts: list[str]) -> str:
    facts_map = result.get("facts", {})
    return " ".join(fact_text(facts_map[fid]) for fid in facts if fid in facts_map)


def artifact_paths(campaign: Path, raw: str) -> list[Path]:
    text = str(raw or "").strip()
    if not text or text in {"—", "-"}:
        return []
    paths: list[Path] = []
    for chunk in text.split(","):
        part = chunk.strip()
        if not part:
            continue
        path = Path(part)
        if not path.is_absolute():
            path = campaign / path
        paths.append(path)
    return paths


def read_edge_record(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("kind") != "talos-edge-probe":
        return None
    return data


def origin_key(raw: str) -> str:
    """Normalize a base/endpoint URL for coverage comparison."""
    text = str(raw or "").strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if scheme not in {"http", "https"} or not host:
            return ""
        port = parsed.port
    except ValueError:
        return ""
    if port is None:
        port = 443 if scheme == "https" else 80
    netloc = f"[{host}]" if ":" in host else host
    if not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"
    path = parsed.path.rstrip("/")
    return f"{scheme}://{netloc}{path}"


def first_http_url(text: str) -> str:
    match = re.search(r"https?://[^\s,|)\"']+", str(text or ""), re.I)
    return match.group(0).rstrip("/") if match else ""


def ancestor(assets: dict, asset: dict, tipo: str) -> dict | None:
    parent_id = str(asset.get("padre", "") or "")
    seen: set[str] = set()
    while parent_id and parent_id not in seen:
        seen.add(parent_id)
        parent = assets.get(parent_id)
        if not isinstance(parent, dict):
            return None
        if parent.get("tipo") == tipo:
            return parent
        parent_id = str(parent.get("padre", "") or "")
    return None


def host_from_value(value: str) -> str:
    text = str(value or "")
    ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    if ip:
        return ip.group(0)
    token = re.match(r"\s*([A-Za-z0-9._-]+)", text)
    return token.group(1) if token else ""


def derive_http_base(asset: dict, assets: dict, target: dict) -> str:
    value = str(asset.get("valor", "") or "")
    url = first_http_url(value)
    if url:
        key = origin_key(url)
        return key if key else ""
    text = f"{value} {asset.get('origen', '')}".lower()
    port_asset = ancestor(assets, asset, "port")
    if port_asset is None and asset.get("padre") in assets:
        parent = assets.get(asset["padre"])
        if isinstance(parent, dict) and parent.get("tipo") == "port":
            port_asset = parent
    port_match = re.search(r"(\d{1,5})", str((port_asset or {}).get("valor", "")))
    if not port_match:
        return ""
    port = int(port_match.group(1))
    host_asset = ancestor(assets, asset, "host")
    host = host_from_value(str((host_asset or {}).get("valor", "")))
    if not host:
        host = host_from_value(str(target.get("ip", "")))
    if not host:
        return ""
    scheme = "https" if port == 443 or any(word in text for word in ("https", "ssl", "tls")) else "http"
    netloc = f"[{host}]" if ":" in host else host
    if not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"
    return origin_key(f"{scheme}://{netloc}")


def is_http_asset(asset: dict, result: dict) -> bool:
    text = f"{asset.get('valor', '')} {asset.get('origen', '')}".lower()
    if "http" in text:
        return True
    blob = cited_text(result, asset.get("hechos", [])).lower()
    return "http" in blob or "https" in blob or "curl" in blob


def has_version(text: str) -> bool:
    return bool(VERSION_RE.search(text))


def has_cve_mapping(text: str) -> bool:
    return bool(CVE_RE.search(text) or NO_CVE_RE.search(text))


def has_top_scan(campaign: Path, result: dict) -> bool:
    if any((campaign / "notes").glob("nmap-top*")):
        return True
    for fact in result.get("facts", {}).values():
        if TOP_RE.search(fact_text(fact)):
            return True
    for intent in result.get("intents", {}).values():
        if TOP_RE.search(
            " ".join(str(intent.get(k, "") or "") for k in ("cmd", "accion", "effect"))
        ):
            return True
    return False


def has_full_scan(campaign: Path, result: dict) -> bool:
    if any((campaign / "notes").glob("nmap-full*")):
        return True
    for fact in result.get("facts", {}).values():
        if FULL_RE.search(fact_text(fact)):
            return True
    for intent in result.get("intents", {}).values():
        if FULL_RE.search(
            " ".join(str(intent.get(k, "") or "") for k in ("cmd", "accion", "effect"))
        ):
            return True
    return False


def scan_artifacts(campaign: Path, result: dict) -> list[Path]:
    candidates: set[Path] = set()
    for fact in result.get("facts", {}).values():
        raw = str(fact.get("artefacto", "") or "").strip()
        if not raw or raw in {"—", "-"}:
            continue
        path = Path(raw)
        if not path.is_absolute():
            path = campaign / path
        if path.is_file() and (
            "nmap-top" in path.name.lower() or "nmap-full" in path.name.lower()
        ):
            candidates.add(path)
    notes = campaign / "notes"
    if notes.is_dir():
        candidates.update(notes.glob("nmap-top*.txt"))
        candidates.update(notes.glob("nmap-full*.txt"))
    return sorted(candidates)


def open_ports(campaign: Path, result: dict) -> set[str]:
    ports: set[str] = set()
    for path in scan_artifacts(campaign, result):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            match = OPEN_PORT_RE.match(line)
            if match:
                ports.add(f"{match.group(1)}/{match.group(2).lower()}")
    return ports


def port_key(value: str) -> tuple[str, str] | None:
    match = re.search(r"(\d+)", value or "")
    if not match:
        return None
    proto = "udp" if "udp" in (value or "").lower() else "tcp"
    return match.group(1), proto


def pending_reason(asset: dict) -> bool:
    motivo = str(asset.get("motivo", "") or "").strip()
    return bool(motivo and motivo not in {"—", "-"})


def harness_blocked(state: dict) -> bool:
    """True for blocks imposed by the harness (budget, API, guards), not by recon."""
    blockers = str(state.get("BLOCKERS", "") or "").upper().strip()
    return blockers.startswith(HARNESS_BLOCK_PREFIXES)


def evaluate(campaign: Path, mode: str | None = None) -> dict:
    mode = (mode or os.environ.get("TALOS_RECON_GATE", "enforce")).strip().lower()
    result = load(campaign)
    state = result.get("state", {})
    phase = phase_key(state.get("PHASE", ""))
    status = str(state.get("STATUS", "") or "").upper()
    data: dict = {
        "applicable": False,
        "phase": phase,
        "status": status,
        "mode": mode,
        "blockers": [],
        "warnings": [],
        "metrics": {},
        "phase_adjusted_to": "",
        "status_reopened": False,
        "reopen_blocked": False,
    }

    if result.get("errors"):
        data["reason"] = "campaña inválida; validate.py debe corregirse primero"
        return data
    if phase not in {"F1", "F2", "F3"}:
        data["reason"] = "la fase actual no es F1/F2/F3"
        return data
    if not (campaign / "ASSETS.md").exists():
        data["reason"] = "sin ASSETS.md (campaña legacy); gate no aplicable"
        return data

    data["applicable"] = True
    blockers: list[str] = data["blockers"]
    warnings: list[str] = data["warnings"]
    assets = result.get("assets", {})
    hypotheses = result.get("hypotheses", {})
    facts = result.get("facts", {})
    required_bases: dict[str, str] = {}
    required_ssrf: dict[str, str] = {}
    valid_ctrl_records: list[dict] = []
    catalog_hash = ""

    f1_checks = phase in {"F1", "F2", "F3"}
    f2_checks = phase in {"F2", "F3"}
    pending_checks = f2_checks or status.startswith(("DONE", "BLOCKED"))
    blocked = status.startswith("BLOCKED")
    data["reopen_blocked"] = blocked and harness_blocked(state)

    if f1_checks and not has_top_scan(campaign, result):
        blockers.append(
            "F1: falta evidencia de top-100/top-1000 (recon-fast.sh, --top-ports o notes/nmap-top*)"
        )

    ports = open_ports(campaign, result)
    port_assets = [asset for asset in assets.values() if asset["tipo"] == "port"]
    if ports:
        have = {key for asset in port_assets if (key := port_key(asset["valor"]))}
        missing = sorted(ports - {f"{num}/{proto}" for num, proto in have})
        if missing:
            blockers.append("F1: puertos abiertos sin activo `port`: " + ", ".join(missing))

    if f1_checks and not has_full_scan(campaign, result):
        next_text = " ".join(
            str(state.get(key, "") or "") for key in ("NEXT", "BLOCKERS")
        ).lower()
        if "full" in next_text or "-p-" in next_text or "pendiente" in next_text:
            warnings.append("F1: -p- pendiente (documentado en NEXT/BLOCKERS)")
        else:
            warnings.append("F1: -p- no ejecutado ni documentado como pendiente")

    services_all = [asset for asset in assets.values() if asset["tipo"] == "service"]
    services = [asset for asset in services_all if asset["cobertura"] != "DESCARTADO"]
    missing_fingerprint: list[str] = []
    missing_cve: list[str] = []
    missing_baseline: list[str] = []
    http_services: list[dict] = []

    if f2_checks:
        for asset in services:
            blob = cited_text(result, asset.get("hechos", []))
            label = f"{asset['id']} [{asset['valor']}]"
            if not (VER_RE.search(blob) and has_version(blob)):
                missing_fingerprint.append(label)
                blockers.append(
                    f"F2: {label}: falta fingerprint con producto/versión "
                    "(hecho con `VER:` y número de versión)"
                )
            if not has_cve_mapping(blob):
                missing_cve.append(label)
                blockers.append(
                    f"F2: {label}: falta mapeo CVE/ausencia "
                    "(hecho con `CVE-####-####` o `sin CVE conocido`)"
                )
            if is_http_asset(asset, result):
                http_services.append(asset)
                if not BASE_RE.search(blob):
                    missing_baseline.append(label)
                    blockers.append(
                        f"F2: {label}: falta línea base HTTP "
                        "(hecho con `BASE:` código, tamaño y Content-Type)"
                    )

        ssrf_assets = [
            asset
            for asset in assets.values()
            if asset["tipo"] == "ssrf" and asset["cobertura"] != "DESCARTADO"
        ]
        control_plane_needed = (
            bool(http_services)
            or bool(ssrf_assets)
            or any(
                asset["tipo"] in {"api", "vhost"} and asset["cobertura"] != "DESCARTADO"
                for asset in assets.values()
            )
        )
        for asset in http_services:
            base = derive_http_base(asset, assets, result.get("target", {}))
            label = f"{asset['id']} [{asset['valor']}]"
            if not base:
                blockers.append(
                    f"F2: {label}: no se pudo derivar una base HTTP; "
                    "registrá un valor URL o un padre `port` con host"
                )
                continue
            required_bases.setdefault(base, label)
        for asset in ssrf_assets:
            endpoint = first_http_url(asset["valor"])
            label = f"{asset['id']} [{asset['valor']}]"
            key = origin_key(endpoint) if endpoint else ""
            if not key:
                blockers.append(f"F2: {label}: activo `ssrf` sin URL de endpoint")
                continue
            required_ssrf.setdefault(key, label)

        if control_plane_needed:
            try:
                catalog_hash = parse_catalog()["hash"]
            except ValueError as exc:
                catalog_error = f"catálogo de control-plane inválido: {exc}"
                blockers.append(f"F2: {catalog_error}")

            ctrl_facts = [
                fact
                for fact in facts.values()
                if fact.get("tag") == "VERIFIED"
                and CTRL_RE.search(fact_text(fact, ("hecho",)))
            ]
            seen_artifacts: set[Path] = set()
            for fact in ctrl_facts:
                for path in artifact_paths(campaign, str(fact.get("artefacto", "") or "")):
                    if path in seen_artifacts:
                        continue
                    seen_artifacts.add(path)
                    record = read_edge_record(path)
                    if record is None:
                        continue
                    if not catalog_hash:
                        continue
                    record_hash = (
                        str((record.get("catalog") or {}).get("hash", ""))
                        if isinstance(record.get("catalog"), dict)
                        else ""
                    )
                    probes = record.get("probes")
                    if (
                        record_hash == catalog_hash
                        and isinstance(probes, list)
                        and len(probes) > 0
                    ):
                        valid_ctrl_records.append(record)

            covered_bases: set[str] = set()
            covered_ssrf: set[str] = set()
            for record in valid_ctrl_records:
                base_key = origin_key(str(record.get("base", "") or ""))
                if base_key:
                    covered_bases.add(base_key)
                via = record.get("via")
                if record.get("mode") == "via" and isinstance(via, dict):
                    endpoint_key = origin_key(str(via.get("endpoint", "") or ""))
                    if endpoint_key:
                        covered_ssrf.add(endpoint_key)

            if not ctrl_facts:
                blockers.append(
                    "F2: falta checklist de control-plane "
                    "(hecho VERIFIED con `CTRL:` y artefacto `edge-probe` vigente)"
                )
            elif not valid_ctrl_records:
                blockers.append(
                    "F2: el hecho `CTRL:` no cita un artefacto `edge-probe` vigente "
                    f"(catalog_hash={catalog_hash[:12] or '—'})"
                )
            for base_key, label in sorted(required_bases.items()):
                if base_key not in covered_bases:
                    blockers.append(
                        f"F2: {label}: base HTTP {base_key} sin artefacto `edge-probe` "
                        "del catálogo vigente"
                    )
            for endpoint_key, label in sorted(required_ssrf.items()):
                if endpoint_key not in covered_ssrf:
                    blockers.append(
                        f"F2: {label}: SSRF {endpoint_key} sin artefacto `edge-probe --via` "
                        "del catálogo vigente"
                    )

    pending = [
        asset
        for asset in assets.values()
        if asset["cobertura"] in {"SIN_PROBAR", "EN_CURSO"}
    ]
    lacking_reason = [asset for asset in pending if not pending_reason(asset)]
    if pending_checks and lacking_reason:
        blockers.append(
            "F2/BLOCKED: activos pendientes sin motivo: "
            + ", ".join(f"{asset['id']} [{asset['tipo']} {asset['valor']}]" for asset in lacking_reason)
            + " (usar recon_state.py asset set --motivo TEXT)"
        )

    if f2_checks and not any(
        str(hypothesis.get("estado", "")).upper() in {"NUEVA", "EN_PRUEBA"}
        or str(hypothesis.get("estado", "")).upper().startswith("PROMOVIDA:")
        for hypothesis in hypotheses.values()
    ):
        warnings.append(
            "F2: cola de hipótesis sin candidata abierta (HYPOTHESES.md con estado NUEVA/EN_PRUEBA)"
        )

    if blocked:
        tested = [
            asset
            for asset in assets.values()
            if asset["cobertura"] in {"CUBIERTO", "DESCARTADO"}
        ]
        if pending and not tested:
            blockers.append(
                "BLOCKED: no hay lista de activos probados (CUBIERTO/DESCARTADO) "
                "mientras quedan activos pendientes"
            )

    data["metrics"] = {
        "assets_total": len(assets),
        "assets_sin_probar": sum(1 for a in assets.values() if a["cobertura"] == "SIN_PROBAR"),
        "assets_en_curso": sum(1 for a in assets.values() if a["cobertura"] == "EN_CURSO"),
        "assets_cubierto": sum(1 for a in assets.values() if a["cobertura"] == "CUBIERTO"),
        "assets_descartado": sum(1 for a in assets.values() if a["cobertura"] == "DESCARTADO"),
        "services": len(services),
        "http_services": len(http_services),
        "missing_fingerprint": len(missing_fingerprint),
        "missing_cve": len(missing_cve),
        "missing_baseline": len(missing_baseline),
        "http_bases": len(required_bases),
        "http_bases_covered": sum(
            1
            for base_key in required_bases
            if any(
                origin_key(str(record.get("base", "") or "")) == base_key
                for record in valid_ctrl_records
            )
        ),
        "ssrf_assets": len(required_ssrf),
        "ssrf_covered": sum(
            1
            for endpoint_key in required_ssrf
            if any(
                record.get("mode") == "via"
                and isinstance(record.get("via"), dict)
                and origin_key(str(record["via"].get("endpoint", "") or "")) == endpoint_key
                for record in valid_ctrl_records
            )
        ),
        "edge_catalog_hash": catalog_hash,
        "pending": len(pending),
        "pending_without_reason": len(lacking_reason),
        "hypotheses_open": sum(
            1
            for hypothesis in hypotheses.values()
            if str(hypothesis.get("estado", "")).upper() in {"NUEVA", "EN_PRUEBA"}
            or str(hypothesis.get("estado", "")).upper().startswith("PROMOVIDA:")
        ),
    }
    return data


def review_text(data: dict) -> str:
    phase = data.get("phase") or "—"
    status = data.get("status") or "—"
    mode = data.get("mode") or "enforce"
    lines = [
        "# RECON INCOMPLETO",
        "",
        f"TALOS detectó cobertura de reconocimiento incompleta (fase {phase}, estado {status}, modo {mode}).",
    ]
    if mode == "enforce" and data.get("phase_adjusted_to"):
        lines.append(f"La fase fue revertida a {data['phase_adjusted_to']} para no cerrar F1/F2 con deuda.")
    if mode == "enforce" and data.get("status_reopened"):
        lines.append("El cierre se reabrió a RUNNING para corregir la cobertura antes de cerrar.")
    if data.get("reopen_blocked"):
        lines.append(
            "El BLOCKED actual es del harness (presupuesto/API/guard); no se reabre solo. "
            "Resolvé la causa y reanudá para corregir el recon."
        )
    lines.append("No cierres F2, no pases a F3 y no marques BLOCKED con activos alcanzables sin motivo.")
    lines.append("")
    if data["blockers"]:
        lines += ["## Bloqueos", ""]
        lines += [f"- {item}" for item in data["blockers"]]
        lines.append("")
    if data["warnings"]:
        lines += ["## Avisos", ""]
        lines += [f"- {item}" for item in data["warnings"]]
        lines.append("")
    lines += [
        "## Cómo cerrar",
        "",
        "- Regenerá el artefacto y registrá el hecho con `campaign_state.py fact add`.",
        "- Fingerprint: hecho VERIFIED con `VER: producto versión` y `CVE-####-####` o `sin CVE conocido`.",
        "- HTTP: hecho VERIFIED con `BASE: código tamaño Content-Type` y hecho VERIFIED con `CTRL:` y artefacto `edge-probe` del catálogo vigente.",
        "- SSRF: activo `ssrf` y hecho VERIFIED con `CTRL:` y artefacto de `edge-probe --via` para ese endpoint.",
        "- Activo pendiente: `recon_state.py asset set A-### --motivo \"...\"` o marcá `CUBIERTO`/`DESCARTADO` con evidencia.",
        "- Gate: `python3 \"$TALOS_ROOT/scripts/recon_gate.py\" . --summary`.",
        "",
    ]
    return "\n".join(lines)


def summary_text(data: dict) -> str:
    if not data.get("applicable"):
        return f"Gate de recon: no aplicable ({data.get('reason', 'sin datos')})."
    metrics = data.get("metrics", {})
    blockers = len(data.get("blockers", []))
    warnings = len(data.get("warnings", []))
    if blockers:
        verdict = f"INCOMPLETO ({blockers} bloqueo(s), {warnings} aviso(s))"
    elif warnings:
        verdict = f"AVISOS ({warnings})"
    else:
        verdict = "COMPLETO"
    return "\n".join(
        [
            f"- Fase: {data.get('phase', '—')} · Estado: {data.get('status', '—')} · Gate: {verdict}",
            f"- Activos: {metrics.get('assets_total', 0)} · "
            f"SIN_PROBAR={metrics.get('assets_sin_probar', 0)} · "
            f"EN_CURSO={metrics.get('assets_en_curso', 0)} · "
            f"CUBIERTO={metrics.get('assets_cubierto', 0)} · "
            f"DESCARTADO={metrics.get('assets_descartado', 0)}",
            f"- Servicios: {metrics.get('services', 0)} · HTTP: {metrics.get('http_services', 0)} · "
            f"sin fingerprint: {metrics.get('missing_fingerprint', 0)} · "
            f"sin CVE: {metrics.get('missing_cve', 0)} · sin baseline: {metrics.get('missing_baseline', 0)}",
            f"- Control-plane: bases HTTP {metrics.get('http_bases_covered', 0)}/"
            f"{metrics.get('http_bases', 0)} · SSRF {metrics.get('ssrf_covered', 0)}/"
            f"{metrics.get('ssrf_assets', 0)} · catálogo "
            f"{str(metrics.get('edge_catalog_hash') or '—')[:12]}",
            f"- Pendientes: {metrics.get('pending', 0)} · sin motivo: "
            f"{metrics.get('pending_without_reason', 0)} · Hipótesis abiertas: "
            f"{metrics.get('hypotheses_open', 0)}",
        ]
    )


def apply_state(data: dict, campaign: Path) -> None:
    if data.get("mode") != "enforce" or not data.get("blockers"):
        return
    if data.get("reopen_blocked"):
        return
    phase = data.get("phase", "")
    if data.get("blockers") and phase in {"F2", "F3"}:
        if any(item.startswith("F1:") for item in data["blockers"]):
            target = "F1"
        elif phase == "F3":
            target = "F2"
        else:
            target = ""
        if target and target != phase:
            set_field(campaign / "STATE.md", "PHASE", target)
            data["phase_adjusted_to"] = target
    status = data.get("status", "")
    if status.startswith(("DONE", "BLOCKED")) and not data.get("reopen_blocked"):
        set_field(campaign / "STATE.md", "STATUS", "RUNNING")
        data["status_reopened"] = True


def write_review(campaign: Path, data: dict) -> Path:
    path = campaign / "logs" / "RECON_REVIEW.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(review_text(data) + "\n", encoding="utf-8")
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description="TALOS F1/F2 recon coverage gate")
    ap.add_argument("campaign", nargs="?", default=".")
    ap.add_argument("--mode", choices=["enforce", "warn", "off"], default=None)
    ap.add_argument("--write-review", action="store_true", help="escribe logs/RECON_REVIEW.md si hay hallazgos")
    ap.add_argument("--summary", action="store_true", help="resumen compacto y salida 0")
    ap.add_argument("--json", action="store_true", help="salida JSON")
    args = ap.parse_args()

    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    mode = args.mode or os.environ.get("TALOS_RECON_GATE", "enforce")
    if mode == "off":
        data = {
            "applicable": False,
            "reason": "gate desactivado (TALOS_RECON_GATE=off)",
            "mode": mode,
            "blockers": [],
            "warnings": [],
            "metrics": {},
        }
    else:
        data = evaluate(campaign, mode)
    if data.get("applicable"):
        apply_state(data, campaign)
        if args.write_review and (data.get("blockers") or data.get("warnings")):
            write_review(campaign, data)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    elif args.summary:
        print(summary_text(data))
    elif data.get("applicable"):
        print(summary_text(data))
        if data.get("blockers"):
            print("\nBloqueos:")
            for item in data["blockers"]:
                print(f"- {item}")
        if data.get("warnings"):
            print("\nAvisos:")
            for item in data["warnings"]:
                print(f"- {item}")
    else:
        print(summary_text(data))
    if args.summary:
        return 0
    if data.get("blockers"):
        return 11
    if data.get("warnings"):
        return 10
    return 0


if __name__ == "__main__":
    sys.exit(main())
