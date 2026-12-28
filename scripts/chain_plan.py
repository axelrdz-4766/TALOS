#!/usr/bin/env python3
"""Suggest durable attack chains from campaign evidence (read-only).

The planner reads FACTS.md, ASSETS.md and CREDENTIALS.md, matches declarative
rules and writes ``notes/CHAINS.md``. It never creates INTENTS, never edits
STATE and never copies secret values into its output.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import credentials as cred_mod  # noqa: E402
from campaign_lib import render_table, write_text_atomic  # noqa: E402
from validate import load  # noqa: E402

TOOL_VERSION = 1
CHAIN_COLUMNS = ["chain", "precondición", "siguiente paso", "evidencia", "estado"]
MAX_TABLE_CHAINS = 200
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s,;]+", re.I)
SECRET_RE = re.compile(
    r"(?i)(password|passwd|pwd|token|secret|api[_-]?key)\s*[:=]\s*\S+"
)
BEARER_RE = re.compile(r"(?i)bearer\s+\S+")

FACT_RULES = json.loads(
    r"""
[
  {
    "id": "cred-service-fact",
    "precondition": "hecho verificado que relaciona credencial y servicio",
    "next_step": "probar la credencial contra el servicio indicado con cred_test.py o el cliente del servicio y registrar evidencia",
    "require": [
      "(?i)(credencial|password|contraseña|hash|token|secret)",
      "(?i)(ssh|smb|winrm|rdp|ldap|clickhouse|mysql|postgres|redis|kafka|https?|servicio|service)"
    ],
    "exclude": "(?i)(falla|fallo|negativo|descartado|sin éxito|sin exito|inválida|invalida|no reutilizable)"
  },
  {
    "id": "linux-formatter",
    "precondition": "foothold Linux con unidad root y script escribible",
    "next_step": "ejecutar la ruta del formatter o servicio root con un comando benigno y capturar identidad y evidencia antes de escalar",
    "require": [
      "(?i)(root|uid=0)",
      "(?i)(formatter|unidad|systemd|service|servicio)",
      "(?i)(escribible|writable|script|parser|worker)"
    ],
    "exclude": "(?i)(no escribible|solo lectura|read-only|descartado|sin éxito|sin exito)"
  },
  {
    "id": "xxe-loopback",
    "precondition": "XXE o SSRF con acceso a loopback o metadata interna",
    "next_step": "leer el servicio interno por XXE/SSRF y registrar el artefacto; usar tools/ssrf-probe para ampliar objetivos",
    "require": [
      "(?i)(xxe|ssrf)",
      "(?i)(127\\.0\\.0\\.1|loopback|localhost|metadata|interno|internal)"
    ],
    "exclude": "(?i)(negativo|descartado|sin hit|no confirmado|no hay|cierra sin respuesta)"
  },
  {
    "id": "windows-admin-hash",
    "precondition": "Windows/AD con privilegio administrativo y hash o SAM disponible",
    "next_step": "validar el privilegio admin y ejecutar secretsdump/--sam; DCSync solo con permiso de replicación",
    "require": [
      "(?i)(windows|winrm|smb|active directory|ntlm)",
      "(?i)(admin|administrador|pwn3d|local admin)",
      "(?i)(hash|ntlm|secretsdump|dcsync|\\bsam\\b)"
    ],
    "exclude": "(?i)(falla|fallo|negativo|descartado|denied)"
  },
  {
    "id": "adcs",
    "precondition": "ADCS con plantilla o certificado potencialmente abusable",
    "next_step": "ejecutar certipy find contra el DC y registrar plantillas/ESC confirmadas",
    "require": [
      "(?i)(adcs|certipy|esc[1-8])",
      "(?i)(plantilla|template|certificado|find|vulnerable)"
    ],
    "exclude": "(?i)(descartado|no vulnerable|sin plantilla|negativo)"
  },
  {
    "id": "webshell",
    "precondition": "superficie de subida o webroot escribible con ejecución web",
    "next_step": "subir un web shell de un solo uso con token y verificar ejecución; limpiar al terminar con tools/webshell-push",
    "require": [
      "(?i)(web ?shell|webshell|upload|subida)",
      "(?i)(php|jsp|aspx|webroot|docroot|uploads|escribible|writable|rce)"
    ],
    "exclude": "(?i)(falla|fallo|negativo|descartado|no permite|bloquead)"
  }
]
"""
)


class ChainPlanError(RuntimeError):
    pass


def _sanitize(value: object) -> str:
    text = ANSI_RE.sub("", "" if value is None else str(value))
    text = SECRET_RE.sub(lambda match: f"{match.group(1)}=***REDACTED***", text)
    text = BEARER_RE.sub("Bearer ***REDACTED***", text)
    return " ".join(text.split())


def _split_refs(value: str) -> list[str]:
    text = str(value or "").strip()
    if text in {"", "—", "-"}:
        return []
    return [item.strip() for item in text.split(",") if item.strip()]


def _target_ip(result: dict) -> str:
    target = result.get("target") or {}
    raw = str(target.get("ip", "") or "")
    match = IPV4_RE.search(raw)
    return match.group(0) if match else ""


def _fact_text(fact: dict) -> str:
    return ANSI_RE.sub("", str(fact.get("hecho", "") or ""))


def _matches(rule: dict, text: str) -> bool:
    exclude = str(rule.get("exclude") or "")
    if exclude and re.search(exclude, text):
        return False
    return all(re.search(pattern, text) for pattern in rule.get("require", []))


def _service_from_url(url: str) -> dict:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.hostname:
        return {}
    port = parts.port or (443 if scheme == "https" else 80)
    return {
        "kind": "http",
        "host": parts.hostname,
        "port": port,
        "url": url,
        "asset_id": "",
        "label": f"{scheme}://{parts.hostname}:{port}",
    }


def _service_from_text(text: str, target_ip: str, label: str = "") -> dict:
    raw = str(text or "").strip()
    if not raw:
        return {}
    url_match = URL_RE.search(raw)
    if url_match:
        info = _service_from_url(url_match.group(0).rstrip(").,;"))
        if info:
            info["label"] = label or info["label"]
            return info
    lower = raw.lower()
    if "clickhouse" in lower:
        kind = "clickhouse"
    elif "kafka" in lower:
        kind = "kafka"
    elif "winrm" in lower or re.search(r"\b598[56]\b", lower):
        kind = "winrm"
    elif "rdp" in lower or re.search(r"\b3389\b", lower):
        kind = "rdp"
    elif "ldap" in lower or re.search(r"\b(389|636)\b", lower):
        kind = "ldap"
    elif "smb" in lower or re.search(r"\b445\b", lower):
        kind = "smb"
    elif "ssh" in lower or "openssh" in lower or re.search(r"\b22\b", lower):
        kind = "ssh"
    elif re.search(r"\b(80|443|8080|8081|8000|8123)\b", lower) or "http" in lower:
        kind = "http"
    else:
        return {}
    if kind == "clickhouse":
        port = 8123
        host = target_ip
        return {
            "kind": kind,
            "host": host,
            "port": port,
            "url": "",
            "asset_id": "",
            "label": label or kind,
        }
    ports = {
        "kafka": 9092,
        "winrm": 5985,
        "rdp": 3389,
        "ldap": 389,
        "smb": 445,
        "ssh": 22,
        "http": 80,
    }
    port = ports[kind]
    if kind == "winrm" and "5986" in lower:
        port = 5986
    else:
        port_match = re.search(r"\b(?:(\d{2,5})/tcp|:(\d{2,5}))\b", lower)
        if port_match:
            port = int(port_match.group(1) or port_match.group(2))
    host = target_ip
    if kind == "http" and port == 443:
        url = f"https://{host}:{port}"
        return {
            "kind": kind,
            "host": host,
            "port": port,
            "url": url,
            "asset_id": "",
            "label": label or f"https://{host}:{port}",
        }
    return {
        "kind": kind,
        "host": host,
        "port": port,
        "url": "",
        "asset_id": "",
        "label": label or f"{kind}://{host}:{port}",
    }


def _asset_service(asset: dict, target_ip: str) -> dict:
    if asset.get("tipo") not in {
        "service",
        "url",
        "endpoint",
        "vhost",
        "ssrf",
        "port",
    }:
        return {}
    info = _service_from_text(
        str(asset.get("valor", "") or ""), target_ip, label=asset.get("id", "")
    )
    if info:
        info["asset_id"] = asset.get("id", "")
    return info


def _next_step(credential: dict, info: dict) -> str:
    cred_id = credential["id"]
    kind = info.get("kind", "")
    host = info.get("host", "")
    port = info.get("port", "")
    if kind in {"ssh", "smb", "winrm", "rdp", "ldap"}:
        return (
            'python3 "$TALOS_ROOT/scripts/cred_test.py" test --campaign "$PWD" '
            f"--id {cred_id} --service {kind}://{host}:{port}"
        )
    if kind == "http":
        url = info.get("url") or f"http://{host}:{port}"
        auth = "bearer" if credential.get("tipo") in {"token", "cookie"} else "basic"
        return (
            'python3 "$TALOS_ROOT/scripts/cred_test.py" test --campaign "$PWD" '
            f'--id {cred_id} --service "{url}" --auth {auth} '
            '--expect-body "<PATRON>"'
        )
    if kind == "clickhouse":
        return (
            f"usar la credencial {cred_id} contra ClickHouse (HTTP) y registrar "
            "el resultado; no pasar el secreto en argv"
        )
    if kind == "kafka":
        return (
            f"usar la credencial {cred_id} contra Kafka y registrar el resultado; "
            "no repetir el intento sin una hipótesis nueva"
        )
    return f"probar la credencial {cred_id} contra {info.get('label') or kind}"


def _related_facts(facts: dict, evidence_ids: set[str]) -> set[str]:
    related: set[str] = set()
    for fact_id, fact in facts.items():
        text = _fact_text(fact)
        if any(evidence_id and evidence_id in text for evidence_id in evidence_ids):
            related.add(fact_id)
    return related


def _credential_service_chains(
    facts: dict, assets: dict, credentials: list[dict], target_ip: str
) -> list[dict]:
    chains: list[dict] = []
    for credential in sorted(credentials, key=lambda item: item.get("id", "")):
        if credential.get("estado") != "ACTIVA":
            continue
        verified = {
            item.rsplit(":", 1)[0]
            for item in _split_refs(credential.get("verificado_en", ""))
        }
        pending = _split_refs(credential.get("pendiente", ""))
        candidates: list[tuple[dict, str]] = []
        if pending:
            for raw in pending:
                asset = assets.get(raw)
                if asset is not None:
                    info = _asset_service(asset, target_ip)
                    if info:
                        candidates.append((info, raw))
                    continue
                info = _service_from_text(raw, target_ip, label=raw)
                if info:
                    candidates.append((info, ""))
        else:
            for asset_id, asset in sorted(assets.items()):
                if asset.get("cobertura") not in {"SIN_PROBAR", "EN_CURSO"}:
                    continue
                if asset_id in verified:
                    continue
                info = _asset_service(asset, target_ip)
                if info:
                    candidates.append((info, asset_id))
        for info, asset_id in candidates:
            service_ref = f"{info.get('kind')}://{info.get('host')}:{info.get('port')}"
            if service_ref in verified or (asset_id and asset_id in verified):
                continue
            evidence_ids = {credential["id"]}
            if asset_id:
                evidence_ids.add(asset_id)
            evidence_ids.update(_related_facts(facts, set(evidence_ids)))
            precondition = _sanitize(
                f"credencial {credential['id']} + servicio "
                f"{asset_id or info.get('label') or info.get('kind')}"
            )
            next_step = _sanitize(_next_step(credential, info))
            chains.append(
                {
                    "chain": "cred-service",
                    "precondition": precondition,
                    "next_step": next_step,
                    "evidence": ",".join(sorted(evidence_ids)),
                    "estado": "SUGERIDA",
                }
            )
            if len(chains) >= MAX_TABLE_CHAINS:
                return chains
    return chains


def _fact_chains(facts: dict) -> list[dict]:
    chains: list[dict] = []
    for rule in FACT_RULES:
        matched = [
            fact_id
            for fact_id, fact in sorted(facts.items())
            if fact.get("tag") in {"VERIFIED", "GATE_APROBADO"}
            and _matches(rule, _fact_text(fact))
        ]
        if not matched:
            continue
        chains.append(
            {
                "chain": rule["id"],
                "precondition": _sanitize(rule["precondition"]),
                "next_step": _sanitize(rule["next_step"]),
                "evidence": ",".join(sorted(matched)),
                "estado": "SUGERIDA",
            }
        )
    return chains


def build_chains(campaign: Path) -> list[dict]:
    result = load(campaign)
    if result.get("errors"):
        print(
            "AVISO: campaña con errores de esquema; se usan los registros legibles",
            file=sys.stderr,
        )
    facts = result.get("facts", {})
    assets = result.get("assets", {})
    target_ip = _target_ip(result)
    credentials = cred_mod.list_credentials(campaign, include_refs=False)
    chains = _credential_service_chains(facts, assets, credentials, target_ip)
    chains.extend(_fact_chains(facts))
    unique: dict[tuple[str, str, str, str], dict] = {}
    for item in chains:
        key = (
            item["chain"],
            item["precondition"],
            item["next_step"],
            item["evidence"],
        )
        unique.setdefault(key, item)
    return sorted(
        unique.values(),
        key=lambda item: (
            item["chain"],
            item["evidence"],
            item["precondition"],
            item["next_step"],
        ),
    )


def render_chains(campaign: Path, chains: list[dict]) -> str:
    rows = [
        [
            item["chain"],
            item["precondition"],
            item["next_step"],
            item["evidence"],
            item["estado"],
        ]
        for item in chains
    ]
    lines = [
        f"# CHAINS — {campaign.name}",
        "",
        "Plan read-only generado por `scripts/chain_plan.py suggest`. No crea",
        "`INTENTS` ni modifica `STATE`; cada fila cita la evidencia que la sostiene.",
        "",
        render_table(CHAIN_COLUMNS, rows),
        "",
    ]
    if not chains:
        lines += ["Sin cadenas sugeridas con la evidencia actual.", ""]
    return "\n".join(lines)


def _output_path(campaign: Path, raw: str | None) -> Path:
    if raw:
        path = Path(raw)
        return path if path.is_absolute() else campaign / path
    return campaign / "notes" / "CHAINS.md"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="chain_plan.py")
    sub = parser.add_subparsers(dest="command", required=True)
    suggest = sub.add_parser("suggest", help="sugiere cadenas a partir de la campaña")
    suggest.add_argument("campaign", nargs="?", default=".")
    suggest.add_argument("--out", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"ERROR: no existe la campaña {campaign}", file=sys.stderr)
        return 2
    try:
        chains = build_chains(campaign)
        output = _output_path(campaign, args.out)
        output.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(output, render_chains(campaign, chains))
    except (OSError, cred_mod.CredentialsError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"{output}: {len(chains)} cadena(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
