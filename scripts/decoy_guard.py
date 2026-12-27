#!/usr/bin/env python3
"""Deterministic anti-honeypot/decoy and fake-win alerts from E1 evidence."""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import statistics
import sys
from pathlib import Path
from urllib.parse import urlsplit

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
from campaign_lib import (  # noqa: E402
    artifact_paths,
    clean_untrusted_inline,
    read_table,
    write_text_atomic,
)
from evidence import verify_record  # noqa: E402
from proof_check import normalize_text, strip_reflections  # noqa: E402

ALERT_LIMIT = 12
KIND_ORDER = (
    "catch_all_200",
    "generic_success_only",
    "tarpit_suspected",
    "server_flap",
)
GENERIC_SUCCESS_RE = re.compile(
    r"\b(success|succeeded|ok|\"ok\"\s*:\s*true|\"success\"\s*:\s*true)\b",
    re.I,
)
LOGIN_FACT_RE = re.compile(
    r"\b(login\s+(exitoso|v[aá]lido|correcto)|successful\s+login|"
    r"sesi[oó]n\s+(autenticada|iniciada)|credencial(es)?\s+(v[aá]lida|correcta)|"
    r"valid\s+credentials|token\s+(v[aá]lido|obtenido)|acceso\s+autenticado)\b",
    re.I,
)
SPECIFIC_RE = re.compile(
    r'uid=\d+\(|diferencial|control_negativo|'
    r'http_status.*(?:200.*401|401.*200)|set-cookie:\s*\S+=\S{8,}|'
    r'"(?:username|user_id|email|sub)"\s*:\s*"[^"]{2,}"',
    re.I,
)


def _now_iso() -> str:
    from datetime import datetime

    return datetime.now().astimezone().isoformat(timespec="seconds")


def normalize_path(path_or_url: str) -> str:
    value = str(path_or_url or "").strip()
    if value.startswith("http://") or value.startswith("https://") or "/" in value:
        parsed = urlsplit(value)
        path = parsed.path or "/"
    else:
        path = value or "/"
    return (path.rstrip("/") or "/").lower()


def body_signature(body_text: str, path: str) -> str:
    variants = [path, path.lower(), path.upper(), path.replace("-", "_")]
    cleaned = normalize_text(strip_reflections(str(body_text or ""), variants))
    return hashlib.sha256(cleaned.encode("utf-8", errors="replace")).hexdigest()


def similarity_ratio(a: str, b: str) -> float:
    left = str(a or "")[:12000]
    right = str(b or "")[:12000]
    if not left and not right:
        return 1.0
    return difflib.SequenceMatcher(None, left, right).ratio()


def detect_catch_all(samples: list[dict], min_paths: int = 8) -> list[dict]:
    groups: dict[tuple[str, int], list[dict]] = {}
    not_found: dict[str, set[str]] = {}
    for sample in samples or []:
        try:
            status = int(sample.get("status", 0) or 0)
        except (TypeError, ValueError):
            continue
        origin = str(sample.get("origin") or sample.get("host") or "").strip()
        path = normalize_path(str(sample.get("path", "") or ""))
        if not origin or not path:
            continue
        sig = body_signature(str(sample.get("body", "") or ""), path)
        if status == 404:
            not_found.setdefault(origin, set()).add(sig)
            continue
        if not (200 <= status < 300):
            continue
        groups.setdefault((origin, status), []).append(
            {**sample, "origin": origin, "path": path, "sig": sig}
        )
    alerts: list[dict] = []
    for (origin, status), items in sorted(groups.items()):
        by_path: dict[str, dict] = {}
        for item in items:
            by_path.setdefault(item["path"], item)
        sig_paths: dict[str, list[dict]] = {}
        for item in by_path.values():
            sig_paths.setdefault(item["sig"], []).append(item)
        best_sig, best_items = max(
            sig_paths.items(), key=lambda pair: len(pair[1]), default=("", [])
        )
        if len(best_items) < int(min_paths):
            continue
        evidence_ids = sorted(
            {
                str(item.get("evidence_id", ""))
                for item in best_items
                if str(item.get("evidence_id", ""))
            }
        )[:8]
        extra = ""
        if best_sig in not_found.get(origin, set()):
            extra = " (el body es idéntico a respuestas 404 del propio servidor)"
        summary = (
            f"catch-all HTTP {status}: {len(best_items)} rutas distintas devuelven "
            f"contenido base idéntico en {origin} (ignorando reflejo de la ruta) — "
            "no contar rutas del fuzzing sin diferencial contra 404 real" + extra
        )
        alerts.append(
            {
                "kind": "catch_all_200",
                "severity": "warn",
                "origin": origin,
                "status": status,
                "path_count": len(best_items),
                "evidence_ids": evidence_ids,
                "fact_ids": [],
                "summary": summary,
            }
        )
    return alerts


def detect_tarpit(samples_by_endpoint: dict[str, list[dict]]) -> list[dict]:
    alerts: list[dict] = []
    for key, seq in sorted((samples_by_endpoint or {}).items()):
        usable = [
            item
            for item in (seq or [])
            if float(item.get("elapsed_ms", 0) or 0) > 0
        ]
        if len(usable) < 6:
            continue
        tail = usable[-8:] if len(usable) >= 8 else usable
        n = len(tail)
        if n < 6:
            continue
        third = n // 3
        first = [float(item["elapsed_ms"]) for item in tail[:third]]
        middle = [float(item["elapsed_ms"]) for item in tail[third : 2 * third]]
        last = [float(item["elapsed_ms"]) for item in tail[2 * third :]]
        if not first or not middle or not last:
            continue
        m1 = statistics.median(first)
        m2 = statistics.median(middle)
        m3 = statistics.median(last)
        if not (m1 <= m2 <= m3):
            continue
        if m3 < 3 * m1 or (m3 - m1) < 1500:
            continue
        ratio = m3 / m1 if m1 > 0 else 99.9
        sample0 = tail[0]
        origin = str(sample0.get("origin", "") or "")
        path = normalize_path(str(sample0.get("path", key) or key))[:120]
        evidence_ids = [
            str(item.get("evidence_id", ""))
            for item in tail[-3:]
            if item.get("evidence_id")
        ]
        alerts.append(
            {
                "kind": "tarpit_suspected",
                "severity": "warn",
                "origin": origin,
                "evidence_ids": evidence_ids,
                "fact_ids": [],
                "summary": (
                    f"posible tarpit/rate-limit de latencia: peticiones idénticas a "
                    f"{path} pasaron de mediana {m1:.0f}ms a {m3:.0f}ms "
                    f"(×{ratio:.1f}) — reducir ritmo o pivotar en vez de escalar fuerza bruta"
                ),
            }
        )
    return alerts


def detect_server_flip(samples: list[dict]) -> list[dict]:
    by_origin: dict[str, list[dict]] = {}
    for sample in samples or []:
        origin = str(sample.get("origin", "") or "")
        if origin:
            by_origin.setdefault(origin, []).append(sample)
    alerts: list[dict] = []
    for origin, items in sorted(by_origin.items()):
        if len(items) < 6:
            continue
        tokens: set[str] = set()
        for item in items:
            headers = item.get("headers") or {}
            if not isinstance(headers, dict):
                continue
            raw = ""
            for key, value in headers.items():
                if str(key).lower() == "server":
                    raw = str(value or "")
                    break
            token = raw.split("/")[0].strip().lower()
            if token:
                tokens.add(token)
        if len(tokens) < 3:
            continue
        alerts.append(
            {
                "kind": "server_flap",
                "severity": "info",
                "origin": origin,
                "evidence_ids": [
                    str(item.get("evidence_id", ""))
                    for item in items[:4]
                    if item.get("evidence_id")
                ],
                "fact_ids": [],
                "summary": (
                    f"cabecera Server cambia entre {sorted(tokens)} en peticiones "
                    f"seguidas a {origin} (proxy rotativo/honeypot/multi-backend) — "
                    "verificar estabilidad de respuestas"
                ),
            }
        )
    return alerts


def detect_generic_cred_facts(campaign: Path) -> list[dict]:
    campaign = Path(campaign)
    try:
        header, rows = read_table(campaign / "FACTS.md")
    except Exception:
        return []
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    id_i = index.get("id")
    tag_i = index.get("tag")
    hecho_i = index.get("hecho")
    art_i = index.get("artefacto")
    cmd_i = index.get("comando")
    if None in {id_i, tag_i, hecho_i, art_i}:
        return []
    alerts: list[dict] = []
    for row in rows:
        if max(id_i, tag_i, hecho_i, art_i) >= len(row):
            continue
        if str(row[tag_i]).strip() != "VERIFIED":
            continue
        hecho = str(row[hecho_i])
        if not LOGIN_FACT_RE.search(hecho):
            continue
        fid = str(row[id_i]).strip()
        raw_art = str(row[art_i])
        valid_paths = []
        for path in artifact_paths(campaign, raw_art):
            try:
                if path.is_file() and path.stat().st_size <= 4096:
                    valid_paths.append(path)
            except OSError:
                continue
        if not valid_paths:
            continue
        blob_text = ""
        weak = False
        for path in valid_paths:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            blob_text += "\n" + text
            stripped = re.sub(r"\b(ok|success|succeeded)\b", "", text, flags=re.I).strip()
            if (len(text.strip()) <= 400 or not stripped) and GENERIC_SUCCESS_RE.search(text):
                weak = True
        if SPECIFIC_RE.search(blob_text) or not weak:
            continue
        evidence_ids = sorted(
            set(re.findall(r"\bE-\d{3,}\b", raw_art + " " + (str(row[cmd_i]) if cmd_i is not None and cmd_i < len(row) else "")))
        )
        alerts.append(
            {
                "kind": "generic_success_only",
                "severity": "warn",
                "origin": "",
                "evidence_ids": evidence_ids,
                "fact_ids": [fid],
                "summary": (
                    f"{fid}: hecho de login/credencial afirma éxito pero sus "
                    "artefactos solo muestran señal genérica sin control/diferencial "
                    "— probar con cred_test.py (control negativo) o endpoint de identidad"
                ),
            }
        )
    return alerts


def _headers_lower(headers) -> dict:
    out: dict[str, str] = {}
    if isinstance(headers, dict):
        return {str(key).lower(): str(value) for key, value in headers.items()}
    if isinstance(headers, list):
        for item in headers:
            if isinstance(item, dict) and "name" in item:
                out[str(item["name"]).lower()] = str(item.get("value", ""))
    return out


def extract_elapsed_ms(entry: dict, record: dict) -> float:
    response = entry.get("response") or {}
    timings = response.get("timings") or {}
    if isinstance(timings, dict) and timings.get("total") is not None:
        try:
            return float(timings["total"])
        except (TypeError, ValueError):
            pass
    if response.get("_elapsed_ms") is not None:
        try:
            return float(response["_elapsed_ms"])
        except (TypeError, ValueError):
            pass
    talos = entry.get("_talos") or {}
    metrics = talos.get("metrics") if isinstance(talos, dict) else {}
    if isinstance(metrics, dict) and metrics.get("time_total") is not None:
        try:
            return float(metrics["time_total"]) * 1000.0
        except (TypeError, ValueError):
            pass
    entry_timings = entry.get("timings") or {}
    if isinstance(entry_timings, dict):
        wait = float(entry_timings.get("wait", 0) or 0)
        receive = float(entry_timings.get("receive", 0) or 0)
        if wait + receive > 0:
            return wait + receive
    try:
        return float(entry.get("time", 0) or 0)
    except (TypeError, ValueError):
        return 0.0


def load_e1_samples(campaign: Path, limit: int = 40) -> list[dict]:
    campaign = Path(campaign)
    root = campaign / "notes" / "evidence"
    if not root.is_dir():
        return []
    dirs = [path for path in root.glob("E-*") if path.is_dir()]

    def _num(path: Path) -> int:
        try:
            return int(path.name.split("-", 1)[1])
        except (ValueError, IndexError):
            return -1

    dirs.sort(key=_num, reverse=True)
    samples: list[dict] = []
    for cdir in dirs[: int(limit)]:
        try:
            if verify_record(cdir):
                continue
            record = json.loads((cdir / "record.json").read_text(encoding="utf-8"))
            entry = record["log"]["entries"][0]
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            method = str(req.get("method", "GET") or "GET").upper()
            url = str(req.get("url", "") or "")
            status = int(resp.get("status", 0) or 0)
            posted = req.get("postData")
            req_body = str(posted.get("text", "") or "") if isinstance(posted, dict) else ""
            parsed = urlsplit(url)
            origin = f"{parsed.scheme or 'http'}://{parsed.netloc.lower()}"
            path = normalize_path(parsed.path or "/")
            req_material = parsed.query if method == "GET" else req_body
            fingerprint = hashlib.sha256(
                (method + "\n" + str(req_material or "")).encode("utf-8")
            ).hexdigest()[:12]
            body_path = cdir / "response.body"
            try:
                body_bytes = body_path.read_bytes()[:524288] if body_path.is_file() else b""
            except OSError:
                body_bytes = b""
            evidence_id = cdir.name
            talos = entry.get("_talos")
            if isinstance(talos, dict) and talos.get("id"):
                evidence_id = str(talos["id"])
            samples.append(
                {
                    "url": url,
                    "origin": origin,
                    "host": parsed.netloc.lower(),
                    "path": path,
                    "method": method,
                    "status": status,
                    "headers": _headers_lower(resp.get("headers")),
                    "body": body_bytes.decode("utf-8", errors="replace"),
                    "evidence_id": evidence_id,
                    "elapsed_ms": extract_elapsed_ms(entry, record),
                    "req_fingerprint": fingerprint,
                    "started": str(entry.get("startedDateTime", "") or ""),
                }
            )
        except Exception:
            continue
    samples.sort(key=lambda item: (str(item.get("started", "")), str(item.get("evidence_id", ""))))
    return samples


def evaluate(campaign: Path, evidence_limit: int = 40) -> dict:
    campaign = Path(campaign)
    samples = load_e1_samples(campaign, limit=evidence_limit)
    alerts: list[dict] = []
    alerts.extend(detect_catch_all(samples))
    alerts.extend(detect_server_flip(samples))
    grouped: dict[str, list[dict]] = {}
    for sample in samples:
        key = "|".join(
            [
                str(sample.get("origin", "")),
                str(sample.get("method", "")),
                str(sample.get("path", "")),
                str(sample.get("req_fingerprint", "")),
            ]
        )
        grouped.setdefault(key, []).append(sample)
    alerts.extend(detect_tarpit(grouped))
    alerts.extend(detect_generic_cred_facts(campaign))
    alerts.sort(
        key=lambda alert: (
            KIND_ORDER.index(alert.get("kind"))
            if alert.get("kind") in KIND_ORDER
            else 99,
            -len(alert.get("evidence_ids", []) or [])
            - len(alert.get("fact_ids", []) or []),
            str(alert.get("summary", "")),
        )
    )
    alerts = alerts[:ALERT_LIMIT]
    for alert in alerts:
        alert["summary"] = clean_untrusted_inline(
            str(alert.get("summary", "")), 320
        )
        alert["evidence_ids"] = [
            str(item)
            for item in alert.get("evidence_ids", [])
            if re.fullmatch(r"E-\d+", str(item))
        ][:8]
        alert["fact_ids"] = [
            str(item)
            for item in alert.get("fact_ids", [])
            if re.fullmatch(r"F-\d+", str(item))
        ][:8]
    logs = campaign / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    write_text_atomic(
        logs / "DECOY_ALERTS.json",
        json.dumps(
            {
                "version": 1,
                "checked_bundles": len(samples),
                "alerts": alerts,
                "updated": _now_iso(),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
    )
    return {"checked_bundles": len(samples), "alerts": alerts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="decoy_guard.py")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("--campaign", required=True)
    args = parser.parse_args(argv)
    campaign = Path(args.campaign)
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    try:
        result = evaluate(campaign)
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "checked_bundles": result["checked_bundles"],
                "alert_count": len(result["alerts"]),
                "kinds": sorted({a["kind"] for a in result["alerts"]}),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
