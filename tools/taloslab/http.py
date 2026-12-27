"""HTTP helpers for TALOS probes: E1 evidence by default, redacted raw mode."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from datetime import datetime
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from . import _repo_root, load_script_module, scope as talos_scope

REDACTED_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie"}
)
MAX_BODY_BYTES = 8 * 1024 * 1024


def _clean_tag(tag: str) -> str:
    value = re.sub(r"[^a-z0-9-]+", "-", str(tag or "").lower())
    value = re.sub(r"-{2,}", "-", value).strip("-")[:32]
    return value or "probe"


def _clean(text: object, limit: int) -> str:
    ensure = load_script_module("_talos_campaign_lib_http", "campaign_lib.py")
    return ensure.clean_untrusted_inline(text, limit)


def _extract_resolve_ip(resolve: str | None) -> str | None:
    if not resolve:
        return None
    value = str(resolve).strip()
    if ":" not in value:
        return None
    candidate = value.rsplit(":", 1)[-1].strip().strip("[]")
    return candidate or None


def _blocked_response(reason: str) -> dict:
    return {
        "ok": False,
        "status": 0,
        "error": "scope_blocked: " + reason,
        "evidence_id": "",
        "evidence_dir": "",
        "evidence_record": "",
        "body": "",
        "headers": {},
        "body_bytes": 0,
        "body_sha256": "",
        "elapsed_ms": 0,
        "truncated": False,
        "recorded": False,
    }


def _log_scope_block(campaign: Path, url: str, reason: str) -> None:
    try:
        logs = Path(campaign) / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
            "url": str(url)[:200],
            "reason": str(reason)[:300],
        }
        with (logs / "http-scope-blocks.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _header_value(headers: Mapping[str, str], name: str) -> str:
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


def _response_headers_dict(entry: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        raw = entry.get("response", {}).get("headers", [])
    except AttributeError:
        return out
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("name") is not None:
                out[str(item["name"])] = str(item.get("value", ""))
    return out


def _record_once(
    method: str,
    url: str,
    campaign: Path,
    body: bytes | str | None,
    headers: Mapping[str, str] | None,
    timeout: int,
    clean_tag: str,
    note: str,
    resolve: str | None,
    max_chars: int,
) -> dict:
    http_record = _repo_root() / "tools" / "http-record"
    evidence_root = campaign / "notes" / "evidence"
    before = set(evidence_root.glob("E-*")) if evidence_root.is_dir() else set()
    cmd = [
        sys.executable,
        str(http_record),
        "--url",
        url,
        "--timeout",
        str(timeout),
        "--tag",
        clean_tag,
        "--method",
        str(method).upper(),
    ]
    for key, value in (headers or {}).items():
        cmd += ["--header", f"{key}: {value}"]
    if resolve:
        cmd += ["--resolve", resolve]
    if note:
        cmd += ["--note", _clean(note, 200)]
    tmp_name = ""
    if body is not None:
        body_bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        notes = campaign / "notes"
        notes.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            dir=str(notes),
            prefix=".talos-body-",
            suffix=".bin",
            delete=False,
        )
        tmp_name = handle.name
        with handle:
            handle.write(body_bytes)
        os.chmod(tmp_name, 0o600)
        cmd += ["--data-file", tmp_name]
    env = os.environ.copy()
    env["TALOS_ROOT"] = str(_repo_root())
    started = time.monotonic()
    completed = None
    timed_out = False
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(campaign),
            capture_output=True,
            timeout=timeout + 30,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    elapsed_ms = round((time.monotonic() - started) * 1000)
    if timed_out or completed is None:
        return {
            "ok": False,
            "status": 0,
            "error": "timeout ejecutando http-record",
            "evidence_id": "",
            "evidence_dir": "",
            "evidence_record": "",
            "body": "",
            "body_file": "",
            "headers": {},
            "body_bytes": 0,
            "body_sha256": "",
            "elapsed_ms": elapsed_ms,
            "truncated": False,
            "recorded": False,
        }
    after = set(evidence_root.glob("E-*")) if evidence_root.is_dir() else set()
    new_dirs = sorted(after - before, key=lambda item: item.name, reverse=True)
    evidence_dir = None
    for candidate in new_dirs:
        if (candidate / "record.json").is_file():
            evidence_dir = candidate
            break
    if evidence_dir is None:
        return {
            "ok": False,
            "status": 0,
            "error": _clean(completed.stderr.decode("utf-8", errors="replace"), 400),
            "evidence_id": "",
            "evidence_dir": "",
            "evidence_record": "",
            "body": "",
            "body_file": "",
            "headers": {},
            "body_bytes": 0,
            "body_sha256": "",
            "elapsed_ms": elapsed_ms,
            "truncated": False,
            "recorded": False,
        }
    try:
        record = json.loads((evidence_dir / "record.json").read_text(encoding="utf-8"))
        entries = record.get("log", {}).get("entries") or []
        entry = entries[0] if entries else {}
    except (OSError, ValueError, AttributeError):
        entry = {}
    try:
        status = int(entry.get("response", {}).get("status", 0) or 0)
    except (TypeError, ValueError, AttributeError):
        status = 0
    response_headers = _response_headers_dict(entry)
    body_path = evidence_dir / "response.body"
    try:
        body_bytes = body_path.read_bytes()
    except OSError:
        body_bytes = completed.stdout or b""
    text = body_bytes.decode("utf-8", errors="replace")
    truncated = len(text) > max_chars
    body_text = text[:max_chars]
    try:
        timing = entry.get("response", {}).get("timings", {})
        total_ms = timing.get("total") if isinstance(timing, dict) else None
        elapsed_ms = int(round(float(total_ms))) if isinstance(total_ms, (int, float)) else elapsed_ms
    except (TypeError, ValueError):
        pass
    return {
        "ok": completed.returncode == 0,
        "status": status,
        "error": "" if completed.returncode == 0 else _clean(
            completed.stderr.decode("utf-8", errors="replace"), 400
        ),
        "evidence_id": evidence_dir.name,
        "evidence_dir": str(evidence_dir),
        "evidence_record": str(evidence_dir / "record.json"),
        "body": body_text,
        "body_file": str(body_path),
        "headers": response_headers,
        "body_bytes": len(body_bytes),
        "body_sha256": hashlib.sha256(body_bytes).hexdigest(),
        "elapsed_ms": elapsed_ms,
        "truncated": truncated,
        "recorded": True,
    }


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        str(key): (
            "***REDACTED***" if str(key).lower() in REDACTED_HEADERS else str(value)
        )
        for key, value in headers.items()
    }


def _raw_once(
    method: str,
    url: str,
    campaign: Path,
    body: bytes | str | None,
    headers: Mapping[str, str] | None,
    timeout: int,
    clean_tag: str,
    resolve: str | None,
    max_chars: int,
    redact_body: bool,
    verify_tls: bool,
) -> dict:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    hostname = parts.hostname or ""
    port = parts.port or (443 if scheme == "https" else 80)
    connect_host = _extract_resolve_ip(resolve) or hostname
    send_headers: dict[str, str] = {
        str(key): str(value) for key, value in (headers or {}).items()
    }
    if not any(key.lower() == "host" for key in send_headers):
        host_header = hostname
        default_port = 443 if scheme == "https" else 80
        if port != default_port:
            host_header = f"{host_header}:{port}"
        send_headers["Host"] = host_header
    body_bytes = None
    if body is not None:
        body_bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    context = (
        ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
    )
    conn = None
    started = time.monotonic()
    try:
        if scheme == "https":
            conn = http.client.HTTPSConnection(
                connect_host, port=port, timeout=timeout, context=context
            )
        else:
            conn = http.client.HTTPConnection(connect_host, port=port, timeout=timeout)
        conn.request(str(method).upper(), target, body=body_bytes, headers=send_headers)
        response = conn.getresponse()
        raw = response.read(MAX_BODY_BYTES + 1)
        capped = len(raw) > MAX_BODY_BYTES
        if capped:
            raw = raw[:MAX_BODY_BYTES]
        status = int(response.status)
        received_headers = {str(k): str(v) for k, v in response.getheaders()}
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
        return {
            "ok": False,
            "status": 0,
            "error": _clean(str(exc), 400),
            "evidence_id": "",
            "evidence_dir": "",
            "evidence_record": "",
            "body": "",
            "body_file": "",
            "headers": {},
            "body_bytes": 0,
            "body_sha256": "",
            "elapsed_ms": round((time.monotonic() - started) * 1000),
            "truncated": False,
            "recorded": False,
            "raw_log": "",
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
    elapsed_ms = round((time.monotonic() - started) * 1000)
    text = raw.decode("utf-8", errors="replace")
    truncated = capped or len(text) > max_chars
    raw_dir = campaign / "notes" / "raw-http"
    raw_log = ""
    try:
        raw_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S-%f")
        log_path = raw_dir / f"{stamp}-{clean_tag}.json"
        payload = {
            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
            "method": str(method).upper(),
            "url": url,
            "request": {
                "headers": _redact_headers(send_headers),
                "body_sha256": hashlib.sha256(body_bytes).hexdigest()
                if body_bytes is not None
                else "",
                "body_len": len(body_bytes) if body_bytes is not None else 0,
                "body": "<redacted>" if redact_body else "<not logged>",
            },
            "response": {
                "status": status,
                "headers": _redact_headers(received_headers),
                "body_sha256": hashlib.sha256(raw).hexdigest(),
                "body_len": len(raw),
                "body": "<redacted>" if redact_body else "<not logged>",
            },
        }
        log_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        raw_log = str(log_path)
    except OSError:
        raw_log = ""
    return {
        "ok": True,
        "status": status,
        "error": "",
        "evidence_id": "",
        "evidence_dir": "",
        "evidence_record": "",
        "body": text[:max_chars],
        "body_file": "",
        "headers": received_headers,
        "body_bytes": len(raw),
        "body_sha256": hashlib.sha256(raw).hexdigest(),
        "elapsed_ms": elapsed_ms,
        "truncated": truncated,
        "recorded": False,
        "raw_log": raw_log,
    }


def request(
    method: str,
    url: str,
    *,
    campaign: Path | None = None,
    body: bytes | str | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: int = 15,
    tag: str = "probe",
    note: str = "",
    allow_redirects: bool = False,
    record: bool = True,
    resolve: str | None = None,
    max_chars: int = 4000,
    raw: bool = False,
    redact_body: bool = False,
    verify_tls: bool = False,
) -> dict:
    """Run one HTTP request; ``ok`` means transport success, check ``status``.

    ``record=True`` creates an E1 evidence bundle through tools/http-record.
    ``raw=True`` uses http.client and writes a redacted log in notes/raw-http.
    """
    camp = Path(campaign).resolve() if campaign is not None else Path.cwd()
    try:
        timeout = max(1, min(120, int(timeout)))
    except (TypeError, ValueError):
        timeout = 15
    clean_tag = _clean_tag(tag)
    try:
        max_chars = max(0, int(max_chars))
    except (TypeError, ValueError):
        max_chars = 4000
    resolve_ip = _extract_resolve_ip(resolve)
    allowed, reason = talos_scope.check_url(
        url, camp, resolve_ip=resolve_ip, resolve_dns=True
    )
    if not allowed:
        _log_scope_block(camp, url, reason)
        return _blocked_response(reason)
    current_url = url
    current_resolve = resolve
    hops = 0
    result: dict = {}
    while True:
        if raw:
            result = _raw_once(
                method,
                current_url,
                camp,
                body,
                headers,
                timeout,
                clean_tag,
                current_resolve,
                max_chars,
                redact_body,
                verify_tls,
            )
        else:
            result = _record_once(
                method,
                current_url,
                camp,
                body,
                headers,
                timeout,
                clean_tag,
                note,
                current_resolve,
                max_chars,
            )
        if not allow_redirects:
            break
        if result.get("status") not in {301, 302, 303, 307, 308}:
            break
        location = _header_value(result.get("headers") or {}, "location")
        if not location or hops >= 3:
            break
        next_url = urljoin(current_url, location)
        next_ok, next_reason = talos_scope.check_url(
            next_url, camp, resolve_ip=None, resolve_dns=True
        )
        if not next_ok:
            result["error"] = "redirect_blocked_out_of_scope"
            result["redirect_block_reason"] = next_reason
            break
        current_url = next_url
        current_resolve = None
        hops += 1
    return result


def _session_name(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or ""))
    clean = clean.strip("._")[:64]
    if not clean:
        raise ValueError("nombre de sesión inválido")
    return clean


def _sessions_dir(campaign: Path) -> Path:
    path = Path(campaign) / "loot" / "sessions"
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def save_session(campaign: Path, name: str, cookies: Mapping[str, str]) -> Path:
    directory = _sessions_dir(campaign)
    path = directory / f"{_session_name(name)}.json"
    if path.is_symlink():
        raise ValueError("sesión symlink no permitida")
    payload = json.dumps(
        {str(k): str(v) for k, v in cookies.items()}, ensure_ascii=False, indent=2
    ) + "\n"
    fd = os.open(
        str(path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
    except OSError:
        raise
    os.chmod(path, 0o600)
    return path


def load_session(campaign: Path, name: str) -> dict:
    path = _sessions_dir(campaign) / f"{_session_name(name)}.json"
    if not path.exists():
        return {}
    if path.is_symlink():
        raise ValueError("sesión symlink no permitida")
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return {}
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except ValueError:
            return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items()}


def download_file(
    url: str,
    out_path: Path,
    *,
    campaign: Path | None = None,
    timeout: int = 30,
    resolve: str | None = None,
    headers: Mapping[str, str] | None = None,
    max_bytes: int = 50 * 1024 * 1024,
) -> dict:
    camp = Path(campaign).resolve() if campaign is not None else Path.cwd()
    resolve_ip = _extract_resolve_ip(resolve)
    allowed, reason = talos_scope.check_url(
        url, camp, resolve_ip=resolve_ip, resolve_dns=True
    )
    if not allowed:
        _log_scope_block(camp, url, reason)
        return {
            "ok": False,
            "path": "",
            "size": 0,
            "sha256": "",
            "status": 0,
            "error": "scope_blocked: " + reason,
        }
    target = Path(out_path)
    absolute = target if target.is_absolute() else Path.cwd() / target
    resolved = absolute.resolve(strict=False)
    try:
        resolved.relative_to(camp)
    except ValueError:
        return {
            "ok": False,
            "path": "",
            "size": 0,
            "sha256": "",
            "status": 0,
            "error": "out_path fuera de la campaña",
        }
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    hostname = parts.hostname or ""
    port = parts.port or (443 if scheme == "https" else 80)
    connect_host = resolve_ip or hostname
    send_headers = {str(k): str(v) for k, v in (headers or {}).items()}
    if not any(key.lower() == "host" for key in send_headers):
        send_headers["Host"] = hostname
    target_path = parts.path or "/"
    if parts.query:
        target_path += "?" + parts.query
    conn = None
    try:
        try:
            timeout = max(1, min(120, int(timeout)))
        except (TypeError, ValueError):
            timeout = 30
        if scheme == "https":
            conn = http.client.HTTPSConnection(
                connect_host,
                port=port,
                timeout=timeout,
                context=ssl._create_unverified_context(),
            )
        else:
            conn = http.client.HTTPConnection(connect_host, port=port, timeout=timeout)
        conn.request("GET", target_path, headers=send_headers)
        response = conn.getresponse()
        data = response.read(max_bytes + 1)
        status = int(response.status)
        if len(data) > max_bytes:
            return {
                "ok": False,
                "path": "",
                "size": 0,
                "sha256": "",
                "status": status,
                "error": "max_bytes excedido",
            }
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
        return {
            "ok": False,
            "path": "",
            "size": 0,
            "sha256": "",
            "status": 0,
            "error": _clean(str(exc), 300),
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
    try:
        resolved.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(
            str(resolved),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
            0o644,
        )
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(resolved, 0o644)
    except OSError as exc:
        return {
            "ok": False,
            "path": "",
            "size": 0,
            "sha256": "",
            "status": status,
            "error": _clean(str(exc), 300),
        }
    return {
        "ok": True,
        "path": str(resolved),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "status": status,
        "error": "",
    }
