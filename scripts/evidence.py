#!/usr/bin/env python3
"""Verify, index and export TALOS HTTP evidence bundles.

Each exchange lives in ``notes/evidence/E-####/`` and contains:

  record.json        HAR 1.2 entry plus _talos metadata and hashes
  request.trace      curl --trace-ascii output
  request.body       exact request body (only when there is one)
  response.headers   exact response header bytes
  response.body      exact response body bytes
  curl.stderr        curl diagnostics

The local bundle is exact and may contain credentials. ``export-har --redact``
is the sharing path; it never rewrites the original artifacts.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import render_table, write_text_atomic  # noqa: E402

EVIDENCE_ROOT = Path("notes") / "evidence"
ID_RE = re.compile(r"^E-(\d{4,})$")
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
}
JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)
SECRET_KEY_RE = re.compile(
    r"(?i)(\"?(?:password|passwd|pwd|secret|api[_-]?key|token)\"?\s*[:=]\s*[\"']?)"
    r"([^\"',\s}]{3,})"
)
SK_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")
SENSITIVE_QUERY = {"password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "key", "auth"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evidence_root(campaign: Path) -> Path:
    return campaign / EVIDENCE_ROOT


def record_dirs(campaign: Path) -> list[Path]:
    root = evidence_root(campaign)
    if not root.is_dir():
        return []
    return sorted(
        path
        for path in root.iterdir()
        if path.is_dir() and ID_RE.match(path.name)
    )


def next_evidence_id(root: Path) -> str:
    maximum = 0
    if root.is_dir():
        for path in root.iterdir():
            match = ID_RE.match(path.name)
            if match and path.is_dir():
                maximum = max(maximum, int(match.group(1)))
    return f"E-{maximum + 1:04d}"


def load_entry(record_dir: Path) -> tuple[dict, dict]:
    data = json.loads((record_dir / "record.json").read_text(encoding="utf-8"))
    entries = ((data.get("log") or {}).get("entries") or [])
    if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict):
        raise ValueError("record.json no tiene log.entries[0]")
    return data, entries[0]


def verify_record(record_dir: Path) -> list[str]:
    errors: list[str] = []
    record_path = record_dir / "record.json"
    if not record_path.is_file():
        return [f"{record_dir.name}: falta record.json"]
    try:
        _, entry = load_entry(record_dir)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return [f"{record_dir.name}: record.json inválido: {exc}"]
    talos = entry.get("_talos")
    if not isinstance(talos, dict):
        return [f"{record_dir.name}: falta _talos"]
    if talos.get("id") != record_dir.name:
        errors.append(
            f"{record_dir.name}: _talos.id={talos.get('id')!r} no coincide con la carpeta"
        )
    artifacts = talos.get("artifacts")
    hashes = talos.get("hashes")
    if not isinstance(artifacts, dict) or not isinstance(hashes, dict):
        errors.append(f"{record_dir.name}: faltan artifacts/hashes")
        return errors
    required = {"request_trace", "response_headers", "response_body", "curl_stderr"}
    missing_required = sorted(required - set(artifacts))
    if missing_required:
        errors.append(
            f"{record_dir.name}: faltan artefactos obligatorios: "
            + ", ".join(missing_required)
        )
    for key, relative in artifacts.items():
        if not isinstance(relative, str) or not relative:
            errors.append(f"{record_dir.name}: artifact {key} inválido")
            continue
        relative_path = Path(relative)
        if relative_path.is_absolute() or ".." in relative_path.parts:
            errors.append(f"{record_dir.name}: artifact {key} fuera del expediente")
            continue
        path = record_dir / relative
        if not path.is_file():
            errors.append(f"{record_dir.name}: falta {relative}")
            continue
        expected = hashes.get(key)
        if not isinstance(expected, str) or not expected:
            errors.append(f"{record_dir.name}: falta hash para {key}")
            continue
        actual = sha256_file(path)
        if actual != expected:
            errors.append(
                f"{record_dir.name}: hash distinto para {relative} "
                f"(esperado {expected[:12]}…, actual {actual[:12]}…)"
            )
    return errors


def verify_campaign(campaign: Path) -> tuple[list[str], int]:
    errors: list[str] = []
    dirs = record_dirs(campaign)
    for record_dir in dirs:
        errors.extend(verify_record(record_dir))
    return errors, len(dirs)


def index_text(campaign: Path) -> str:
    rows: list[list[str]] = []
    for record_dir in record_dirs(campaign):
        try:
            _, entry = load_entry(record_dir)
            talos = entry.get("_talos") or {}
            request = entry.get("request") or {}
            response = entry.get("response") or {}
            hashes = talos.get("hashes") or {}
            content = response.get("content") or {}
            rows.append(
                [
                    record_dir.name,
                    str(talos.get("created_at", "") or ""),
                    str(talos.get("tag", "") or ""),
                    str(request.get("method", "") or ""),
                    str(request.get("url", "") or ""),
                    str(response.get("status", "") or ""),
                    str(content.get("size", "") or ""),
                    str(hashes.get("response_body", "") or ""),
                ]
            )
        except (OSError, ValueError, json.JSONDecodeError):
            rows.append([record_dir.name, "INVALID", "", "", "", "", "", ""])
    header = ["E-ID", "fecha", "tag", "método", "URL", "status", "bytes", "response_sha256"]
    intro = (
        "# EVIDENCE\n\n"
        "Generado por `scripts/evidence.py index`; no editar a mano. Cada fila\n"
        "apunta a un expediente local en `notes/evidence/<E-ID>/`.\n\n"
    )
    return intro + render_table(header, rows) + "\n"


def redact_text(text: str) -> str:
    text = JWT_RE.sub("<redacted-jwt>", text)
    text = SK_RE.sub("<redacted-key>", text)
    return SECRET_KEY_RE.sub(lambda match: f"{match.group(1)}<redacted>", text)


def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.query:
        return url
    items = []
    changed = False
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if name.lower() in SENSITIVE_QUERY:
            items.append((name, "<redacted>"))
            changed = True
        else:
            items.append((name, value))
    if not changed:
        return url
    return urlunsplit(parts._replace(query=urlencode(items)))


def redact_entry(entry: dict) -> dict:
    redacted = copy.deepcopy(entry)
    request = redacted.get("request") or {}
    response = redacted.get("response") or {}
    for container in (request, response):
        headers = container.get("headers")
        if isinstance(headers, list):
            for item in headers:
                if isinstance(item, dict) and str(item.get("name", "")).lower() in SENSITIVE_HEADERS:
                    item["value"] = "<redacted>"
    if isinstance(request.get("url"), str):
        request["url"] = redact_url(request["url"])
    post = request.get("postData")
    if isinstance(post, dict) and isinstance(post.get("text"), str):
        post["text"] = redact_text(post["text"])
    content = response.get("content")
    if isinstance(content, dict) and isinstance(content.get("text"), str):
        content["text"] = redact_text(content["text"])
    talos = redacted.get("_talos")
    if isinstance(talos, dict) and isinstance(talos.get("note"), str):
        talos["note"] = redact_text(talos["note"])
    return redacted


def export_har(campaign: Path, out: Path, redact: bool) -> int:
    entries: list[dict] = []
    for record_dir in record_dirs(campaign):
        try:
            _, entry = load_entry(record_dir)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        entries.append(redact_entry(entry) if redact else entry)
    if not entries:
        print("ERROR: no hay expedientes para exportar", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "TALOS evidence", "version": "1"},
            "entries": entries,
        }
    }
    if redact:
        har["log"]["comment"] = "Export redactado; los artefactos crudos quedan en la campaña."
    write_text_atomic(out, json.dumps(har, ensure_ascii=False, indent=2) + "\n")
    print(f"export-har: {len(entries)} expediente(s) -> {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evidencia HTTP de una campaña TALOS")
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verifica hashes de todos los expedientes")
    verify.add_argument("campaign", nargs="?", default=".")
    index = sub.add_parser("index", help="genera EVIDENCE.md")
    index.add_argument("campaign", nargs="?", default=".")
    index.add_argument("--out", help="ruta de salida (default <campaña>/EVIDENCE.md)")
    export = sub.add_parser("export-har", help="combina los expedientes en una HAR")
    export.add_argument("campaign", nargs="?", default=".")
    export.add_argument("--out", help="ruta de salida (default notes/evidence/export.har)")
    export.add_argument("--redact", action="store_true", help="redacta headers y tokens sensibles")
    args = parser.parse_args(argv)

    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"ERROR: no existe la campaña {campaign}", file=sys.stderr)
        return 2

    if args.command == "verify":
        errors, count = verify_campaign(campaign)
        if count == 0:
            print("sin expedientes de evidencia")
            return 0
        for error in errors:
            print(error, file=sys.stderr)
        if errors:
            print(f"evidence verify: FALLO ({len(errors)} error(es), {count} expediente(s))")
            return 1
        print(f"evidence verify: OK ({count} expediente(s))")
        return 0
    if args.command == "index":
        out = Path(args.out).resolve() if args.out else campaign / "EVIDENCE.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(out, index_text(campaign))
        print(f"index: {out}")
        return 0
    out = Path(args.out).resolve() if args.out else evidence_root(campaign) / "export.har"
    return export_har(campaign, out, args.redact)


if __name__ == "__main__":
    sys.exit(main())
