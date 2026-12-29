#!/usr/bin/env python3
"""Export sanitized campaign evidence for the public repo.

Usage:
    export_evidence.py --campaigns ~/HTB --out evidence \
        [--map private_map.json] [--secrets private_secrets.txt]

For every campaign folder it writes:
    case-XX/README.md      summary (status, counts, provenance)
    case-XX/facts.md       sanitized FACTS table
    case-XX/intents.md     sanitized INTENTS table
    case-XX/deadends.md    sanitized DEADENDS (if present)
    case-XX/findings.md    sanitized FINDINGS (if non-empty)
    case-XX/metrics.md     sanitized metrics
    case-XX/graph.md       Mermaid fact/intent graph
    case-XX/MANIFEST.sha256

Redactions applied automatically:
  * flags and hashes (32/40/64 hex), bcrypt hashes, JWTs, API keys
  * private key blocks, password assignments, user:password with symbols
  * literal secrets from --secrets (one per line, never committed)
  * IPv4 addresses (target/lab/operator), *.htb hostnames, e-mail addresses
  * operation host/user paths, and campaign names from --map (* -> case-XX)

The script is intentionally conservative: if a secret does not match the
patterns or the private list, it can still leak. Review the output before
publishing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import read_table  # noqa: E402
from validate import load, parse_sources, stats  # noqa: E402

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HTB_HOST_RE = re.compile(r"\b[a-zA-Z0-9][a-zA-Z0-9._-]*\.htb\b", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
HEX64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
HEX40_RE = re.compile(r"\b[0-9a-fA-F]{40}\b")
HEX32_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
BCRYPT_RE = re.compile(r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
SK_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S
)
PASSWORD_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*[\"']?([^\s\"'|,;)]{4,})"
)
USERPASS_RE = re.compile(
    r"\b([A-Za-z0-9_.-]{2,}):([A-Za-z0-9_.!@#$%^&*+=~-]*[!@#$%^&*+=~][A-Za-z0-9_.!@#$%^&*+=~-]*)\b"
)


class Redactor:
    def __init__(self, mapping: dict[str, str], secrets: list[str]):
        self.mapping = mapping
        self.secrets = sorted(set(s for s in secrets if s), key=len, reverse=True)

    def _ip(self, match: re.Match[str]) -> str:
        ip = match.group(0)
        if ip in {"127.0.0.1", "0.0.0.0"}:
            return ip
        if ip.startswith("10.10."):
            return "<operator-ip>"
        if ip.startswith("10.") or ip.startswith("192.168.") or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip):
            return "<target-ip>"
        # Not an RFC1918 address: likely a version string (16.0.40.7) or public IP.
        return ip

    def __call__(self, text: str) -> str:
        # Private blocks and obvious secrets first.
        text = PRIVATE_KEY_RE.sub("<redacted-private-key>", text)
        for secret in self.secrets:
            text = text.replace(secret, "<redacted>")
        text = BCRYPT_RE.sub("<redacted-bcrypt>", text)
        text = JWT_RE.sub("<redacted-jwt>", text)
        text = SK_RE.sub("<redacted-key>", text)
        text = HEX64_RE.sub("<redacted-hex64>", text)
        text = HEX40_RE.sub("<redacted-hex40>", text)
        text = HEX32_RE.sub("<redacted-hex32>", text)
        text = PASSWORD_ASSIGN_RE.sub(lambda m: f"{m.group(1)}=<redacted>", text)
        text = USERPASS_RE.sub(lambda m: f"{m.group(1)}:<redacted>", text)
        text = EMAIL_RE.sub("<email>", text)
        text = IPV4_RE.sub(self._ip, text)
        text = HTB_HOST_RE.sub("<target-host>", text)
        # Campaign names -> anonymous case ids.
        for slug, alias in sorted(self.mapping.items(), key=lambda kv: len(kv[0]), reverse=True):
            if slug and slug != alias:
                text = re.sub(rf"(?i)\b{re.escape(slug)}\b", alias, text)
        # Operator host/paths.
        text = re.sub(r"/home/[A-Za-z0-9._-]+", "~", text)
        return text


def mermaid_escape(text: str, limit: int = 64) -> str:
    text = " ".join(text.split()).replace('"', "'")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def node_id(item_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", item_id)


def build_graph(campaign: Path, redact: Redactor) -> str:
    lines = ["```mermaid", "flowchart TD"]
    facts = {}
    try:
        header, rows = read_table(campaign / "FACTS.md")
        for cells in rows:
            if len(cells) == 7:
                facts[cells[0]] = {"hecho": cells[2], "tag": cells[1], "padre": cells[6]}
                label = f"{cells[0]} {cells[1]} {mermaid_escape(redact(cells[2]))}"
                lines.append(f'  {node_id(cells[0])}["{label}"]')
    except Exception:
        pass
    intents = {}
    try:
        header, rows = read_table(campaign / "INTENTS.md")
        for cells in rows:
            if len(cells) == 9:
                intents[cells[0]] = {"sources": cells[2], "accion": cells[3], "effect": cells[5]}
                label = f"{cells[0]} {cells[1]} {mermaid_escape(redact(cells[3]))}"
                lines.append(f'  {node_id(cells[0])}(["{label}"])')
    except Exception:
        pass

    edges = set()
    for iid, it in intents.items():
        for src in parse_sources(it["sources"]):
            if src in facts:
                edges.add((src, iid))
        for fid in re.findall(r"\bF-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\b", it["effect"]):
            if fid in facts:
                edges.add((iid, fid))
    for fid, fact in facts.items():
        padre = fact["padre"]
        if padre in intents:
            edges.add((padre, fid))
        elif padre in facts:
            edges.add((padre, fid))
    for a, b in sorted(edges):
        lines.append(f"  {node_id(a)} --> {node_id(b)}")
    lines.append("```")
    return "\n".join(lines) + "\n"


def sanitize_file(src: Path, dst: Path, redact: Redactor) -> bool:
    if not src.exists():
        return False
    text = src.read_text(encoding="utf-8")
    if not text.strip():
        return False
    dst.write_text(redact(text), encoding="utf-8")
    return True


def write_case(
    campaign: Path,
    out_dir: Path,
    alias: str,
    redact: Redactor,
    st: dict,
    state: dict,
) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for src_name, dst_name in (
        ("FACTS.md", "facts.md"),
        ("INTENTS.md", "intents.md"),
        ("DEADENDS.md", "deadends.md"),
        ("FINDINGS.md", "findings.md"),
        ("metrics.md", "metrics.md"),
    ):
        if sanitize_file(campaign / src_name, out_dir / dst_name, redact):
            written.append(dst_name)

    graph = redact(build_graph(campaign, redact))
    (out_dir / "graph.md").write_text(graph, encoding="utf-8")
    written.append("graph.md")

    readme = [
        f"# {alias}",
        "",
        f"- Estado: **{st['status'] or 'desconocido'}**",
        f"- Fase: {st['phase'] or '—'}",
        f"- Hechos: {st['facts_total']} ({st['facts_verified']} VERIFIED, "
        f"{st['facts_failed']} FAILED, {st['facts_provisional']} PROVISIONAL)",
        f"- Intenciones: {st['intents_total']} ({st['intents_done']} DONE, "
        f"{st['intents_dropped']} DROPPED, {st['intents_open']} OPEN)",
        f"- Alcance: {redact(state.get('TARGET', '—') or '—')}",
        "",
        "Export sanitizado de una campaña real de laboratorio: se ocultaron el",
        "nombre de la máquina, IPs, flags, credenciales y claves. El nombre se",
        "revela cuando la máquina esté retirada. Los artefactos crudos (logs,",
        "loot, capturas) no se publican; los hechos citan su ruta en la caja",
        "privada.",
        "",
        "## Archivos",
        "",
        "- [facts.md](facts.md) — hechos verificados y fallidos de la cadena",
        "- [intents.md](intents.md) — intenciones con fuentes, comando y efecto",
        "- [graph.md](graph.md) — grafo hecho/intención",
        "- [metrics.md](metrics.md) — métricas de la campaña",
        "- [MANIFEST.sha256](MANIFEST.sha256) — integridad de este directorio",
        "",
    ]
    if (out_dir / "findings.md").exists():
        readme.insert(-3, "- [findings.md](findings.md) — reporte de cierre")
    if (out_dir / "deadends.md").exists():
        readme.insert(-3, "- [deadends.md](deadends.md) — vectores descartados")
    if (out_dir / "chain.md").exists():
        readme.insert(-3, "- [chain.md](chain.md) — resumen curado de la cadena")
        written.append("chain.md")
    (out_dir / "README.md").write_text("\n".join(readme), encoding="utf-8")
    written.append("README.md")

    manifest_lines = []
    for name in sorted(set(written)):
        path = out_dir / name
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest_lines.append(f"{digest}  {name}")
    (out_dir / "MANIFEST.sha256").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
    return written


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--campaigns", required=True)
    ap.add_argument("--out", default="evidence")
    ap.add_argument("--map", help="JSON {carpeta: alias} (privado)")
    ap.add_argument("--secrets", help="archivo con secretos literales, uno por línea (privado)")
    args = ap.parse_args()

    campaigns = Path(args.campaigns).resolve()
    out = Path(args.out).resolve()
    mapping = json.loads(Path(args.map).read_text(encoding="utf-8")) if args.map else {}
    secrets: list[str] = []
    if args.secrets:
        secrets = [
            line.rstrip("\n")
            for line in Path(args.secrets).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
    redact = Redactor(mapping, secrets)

    out.mkdir(parents=True, exist_ok=True)
    cases = []
    for child in sorted(campaigns.iterdir()):
        if child.name.startswith("_"):
            continue
        if not child.is_dir() or not (child / "FACTS.md").exists() or not (child / "STATE.md").exists():
            continue
        alias = mapping.get(child.name, child.name)
        result = load(child)
        st = stats(result)
        state = result["state"]
        state = {**state, "TARGET": state.get("TARGET", "")}
        written = write_case(child, out / alias, alias, redact, st, state)
        cases.append((alias, child.name, st, written))
        print(f"{child.name} -> {alias} ({len(written)} archivos)")

    repo_root = Path(__file__).resolve().parent.parent
    lines = [
        "# Evidence",
        "",
        "Exports sanitizados de campañas reales ejecutadas con este harness sobre",
        "máquinas de laboratorio (Hack The Box). Cada carpeta es autocontenida y",
        "trae su `MANIFEST.sha256`.",
        "",
        "| caso | estado | fase | VERIFIED | intents DONE | intents DROPPED |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for alias, slug, st, _ in sorted(cases, key=lambda item: item[0]):
        lines.append(
            f"| [{alias}]({alias}/README.md) | {st['status']} | {st['phase']} | "
            f"{st['facts_verified']} | {st['intents_done']} | {st['intents_dropped']} |"
        )
    lines += [
        "",
        "## Qué se redactó",
        "",
        "Nombres de máquina, IPs, hostnames `.htb`, e-mails, flags/hashes de 32+",
        "hex, hashes bcrypt, JWT/API keys, bloques de clave privada, asignaciones de",
        "password y pares usuario:password. El mapeo caso→máquina se guarda en",
        "privado y se publica cuando la máquina esté retirada.",
        "",
        "## Verificar integridad",
        "",
        "```bash",
        "scripts/verify-evidence.sh",
        "```",
        "",
        "Los artefactos crudos (logs, loot, capturas) permanecen en la carpeta",
        "privada de campañas; los hechos de cada caso citan su ruta. No se publican",
        "flags ni soluciones paso a paso de máquinas activas.",
        "",
    ]
    (out / "README.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"casos: {len(cases)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
