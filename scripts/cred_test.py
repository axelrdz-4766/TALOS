#!/usr/bin/env python3
"""Test C-### credentials without passing secrets in argv.

SSH uses SSH_ASKPASS reading the 0600 secret file; HTTP uses taloslab.http raw
mode (in-process http.client) with a negative control and --expect-body
differential. Windows/AD uses NetExec (SMB, WinRM, RDP, LDAP) with the password
in a temporary 0600 file. Secret values never appear in argv, logs, or stdout.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode, urlsplit

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(REPO_ROOT / "tools"))
import credentials as cred_mod  # noqa: E402
import scope as root_scope  # noqa: E402
from taloslab import http as lab_http  # noqa: E402
from taloslab import scope as lab_scope  # noqa: E402
try:  # noqa: E402
    import ad_policy
except Exception:  # noqa: BLE001
    ad_policy = None


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _shq(value: str) -> str:
    return "'" + str(value).replace("'", "'\\''") + "'"


def redact_secret(text: object, secret: str, extra_terms: list[str] | None = None) -> str:
    value = "" if text is None else str(text)
    terms = [str(secret)] if secret else []
    terms.extend(str(item) for item in (extra_terms or []) if item)
    for term in sorted(set(terms), key=len, reverse=True):
        if term:
            value = value.replace(term, "***REDACTED***")
    return value


def _env_int_local(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, str(default)) or default)
    except ValueError:
        return default


def effective_lockout_for_test(
    campaign: Path, min_interval_s: float | None = None
) -> dict:
    env_fail = _env_int_local("TALOS_CRED_FAIL_PAUSE", 3)
    env_pause = _env_int_local("TALOS_CRED_PAUSE_S", 300)
    env_interval = (
        float(min_interval_s)
        if min_interval_s is not None
        else float(_env_int_local("TALOS_CRED_MIN_INTERVAL", 5))
    )
    if ad_policy is None:
        return {
            "fail_pause": env_fail,
            "pause_s": env_pause,
            "min_interval": env_interval,
            "manual_unlock_block": False,
            "source": "env",
        }
    combined = ad_policy.combine_limits(
        env_fail, env_pause, int(env_interval), ad_policy.load_policy(campaign)
    )
    if min_interval_s is not None:
        combined["min_interval"] = env_interval
    return combined


def _manual_unlock_skip(
    campaign: Path, cred_id: str, principal: str, service_label: str
) -> dict:
    _append_log(
        campaign,
        {
            "ts": _now_iso(),
            "cred_id": cred_id,
            "user": principal,
            "service": service_label,
            "skipped": True,
            "reason": "manual_unlock_policy_ad",
            "manual_unlock_block": True,
        },
    )
    return {
        "ok": False,
        "skipped": True,
        "lockout": True,
        "manual_unlock_block": True,
        "reason": "manual_unlock_policy_ad",
        "error": "manual_unlock_policy_ad",
        "cred_id": cred_id,
        "service": service_label,
    }


def clean_env_for_target_tools(env: dict | None = None) -> dict:
    source = os.environ if env is None else env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        if key == "SSH_AUTH_SOCK":
            continue
        if key in {"TOKEN", "PASSWORD"}:
            continue
        if key.endswith(("_API_KEY", "_API_TOKEN", "_ACCESS_TOKEN", "_AUTH_TOKEN", "_SECRET_KEY")):
            continue
        cleaned[key] = value
    return cleaned


def _write_temp_secret(
    campaign: Path, prefix: str, content: str, mode: int = 0o700
) -> str:
    logs = (Path(campaign).resolve()) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=str(logs), prefix=prefix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


def service_host_allowed(campaign: Path, host: str) -> tuple[bool, str]:
    info = root_scope.target_info(Path(campaign))
    normalized = root_scope.normalize_host(host)
    if not normalized:
        return False, "host vacío"
    try:
        ipaddress.ip_address(normalized)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        if root_scope.in_scope_ip(normalized, info):
            return True, f"IP en alcance: {normalized}"
        return False, f"IP fuera de alcance: {normalized}"
    if not root_scope.guard_allows(normalized, info):
        return False, f"host fuera de TARGET.md: {normalized}"
    hosts = root_scope.resolve_hosts(normalized)
    if hosts:
        external = [
            address for address in hosts if not root_scope.in_scope_ip(address, info)
        ]
        if external:
            return (
                False,
                f"{normalized} resuelve a IPs fuera de alcance: {','.join(sorted(external))}",
            )
    return True, f"host en alcance: {normalized}"


def _credential_row(campaign: Path, cred_id: str) -> dict:
    for item in cred_mod.list_credentials(Path(campaign), include_refs=True):
        if item["id"] == cred_id:
            return item
    raise cred_mod.CredentialsError(f"credencial inexistente {cred_id}")


def _append_log(campaign: Path, entry: dict) -> None:
    logs = Path(campaign) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    with (logs / "cred-test.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def test_ssh(
    campaign: Path,
    cred_id: str,
    host: str,
    port: int = 22,
    user: str | None = None,
    timeout: float = 12,
    fact_id: str = "",
    min_interval_s: float | None = None,
    allow_manual_lockout_risk: bool = False,
) -> dict:
    campaign = Path(campaign).resolve()
    allowed, reason = service_host_allowed(campaign, host)
    if not allowed:
        return {
            "ok": False,
            "scope_blocked": True,
            "error": "scope_blocked: " + reason,
            "cred_id": cred_id,
        }
    row = _credential_row(campaign, cred_id)
    principal = user or row["principal"]
    service = f"{host}:{port}"
    limits = effective_lockout_for_test(campaign, min_interval_s)
    if limits.get("manual_unlock_block") and not allow_manual_lockout_risk:
        return _manual_unlock_skip(
            campaign, cred_id, principal, f"ssh://{host}:{port}"
        )
    can, why = cred_mod.can_try(
        campaign,
        principal=principal,
        service=service,
        cred_id=cred_id,
        min_interval_s=min_interval_s,
        max_consecutive_fails=int(limits.get("fail_pause", 3)),
        pause_s=float(limits.get("pause_s", 300)),
    )
    if not can:
        entry = {
            "ts": _now_iso(),
            "cred_id": cred_id,
            "user": principal,
            "service": f"ssh://{host}:{port}",
            "skipped": True,
            "reason": why,
        }
        _append_log(campaign, entry)
        return {
            "ok": False,
            "skipped": True,
            "lockout": True,
            "error": why,
            "cred_id": cred_id,
            "service": service,
        }
    secret = cred_mod.read_secret(campaign, cred_id)
    fact_ref = fact_id or "logs/cred-test.jsonl"
    use_key = row["tipo"] == "ssh_key"
    secret_file = str((campaign / row["secreto_ref"]).resolve())
    askpass_path = ""
    try:
        if not use_key:
            askpass_path = _write_temp_secret(
                campaign,
                ".askpass-",
                f"#!/bin/sh\nexec /bin/cat {_shq(secret_file)}\n",
                0o700,
            )
        env = clean_env_for_target_tools()
        if not use_key:
            env["SSH_ASKPASS"] = askpass_path
            env["SSH_ASKPASS_REQUIRE"] = "force"
            if not env.get("DISPLAY"):
                env["DISPLAY"] = ":0"
        argv = [
            "ssh",
            "-o",
            "BatchMode=no",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-p",
            str(port),
        ]
        if use_key:
            argv += [
                "-i",
                secret_file,
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "PreferredAuthentications=publickey",
            ]
        else:
            argv += [
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PreferredAuthentications=password",
            ]
        argv += ["-l", str(principal), str(host), "id"]
        rc = 124
        stdout = ""
        stderr = ""
        missing_tool = False
        try:
            completed = subprocess.run(
                argv,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                start_new_session=True,
            )
            rc = completed.returncode
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
        except subprocess.TimeoutExpired:
            rc = 124
            stderr = "timeout"
        except FileNotFoundError:
            missing_tool = True
            stderr = "missing_tool"
    finally:
        if askpass_path:
            try:
                os.unlink(askpass_path)
            except OSError:
                pass
    if missing_tool:
        return {
            "ok": False,
            "missing_tool": True,
            "tool": "ssh",
            "error": "missing_tool",
            "cred_id": cred_id,
        }
    match = re.search(r"uid=(\d+)\(([^)]*)\)", stdout)
    ok_auth = rc == 0 and match is not None
    uid = int(match.group(1)) if match else None
    user_remote = match.group(2) if match else ""
    extra_terms = [base64.b64encode(f"{principal}:{secret}".encode()).decode()]
    safe_stdout = redact_secret(stdout, secret, extra_terms)
    safe_stderr = redact_secret(stderr, secret, extra_terms)
    cred_mod.record_attempt(
        campaign,
        principal=principal,
        service=service,
        ok=ok_auth,
        cred_id=cred_id,
        fact_id=fact_ref,
    )
    try:
        cred_mod.record_result(campaign, cred_id, service, ok_auth, fact_ref)
    except cred_mod.CredentialsError:
        pass
    entry = {
        "ts": _now_iso(),
        "cred_id": cred_id,
        "user": principal,
        "service": f"ssh://{host}:{port}",
        "ok": ok_auth,
        "uid": uid,
        "user_remote": user_remote,
        "rc": rc,
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stdout_redacted": safe_stdout[:400],
        "stderr_redacted": safe_stderr[:200],
    }
    _append_log(campaign, entry)
    return {
        "ok": ok_auth,
        "cred_id": cred_id,
        "user": principal,
        "service": service,
        "manual_unlock_override_usado": bool(
            allow_manual_lockout_risk and limits.get("manual_unlock_block")
        ),
        "rc": rc,
        "uid": uid,
        "user_remote": user_remote,
        "stdout": safe_stdout[:400],
        "stderr": safe_stderr[:200],
    }


def test_http(
    campaign: Path,
    cred_id: str,
    url: str,
    auth_mode: str | None = None,
    user: str | None = None,
    timeout: float = 12,
    expect_body: str | None = None,
    expect_status: int = 200,
    user_field: str = "login",
    pass_field: str = "password",
    fact_id: str = "",
    min_interval_s: float | None = None,
    allow_manual_lockout_risk: bool = False,
) -> dict:
    campaign = Path(campaign).resolve()
    allowed, reason = lab_scope.check_url(url, campaign=campaign, resolve_dns=True)
    if not allowed:
        return {
            "ok": False,
            "scope_blocked": True,
            "error": "scope_blocked: " + reason,
            "cred_id": cred_id,
        }
    row = _credential_row(campaign, cred_id)
    principal = user or row["principal"]
    parts = urlsplit(url)
    hostname = parts.hostname or ""
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    service = f"{parts.scheme.lower()}://{hostname}:{port}"
    limits = effective_lockout_for_test(campaign, min_interval_s)
    if limits.get("manual_unlock_block") and not allow_manual_lockout_risk:
        return _manual_unlock_skip(campaign, cred_id, principal, service)
    if not expect_body or not str(expect_body).strip():
        return {
            "ok": False,
            "inconclusive": True,
            "error": "expect_body requerido para HTTP",
            "cred_id": cred_id,
            "service": service,
        }
    try:
        pattern = re.compile(str(expect_body))
    except re.error as exc:
        return {
            "ok": False,
            "inconclusive": True,
            "error": f"expect_body regex inválida: {exc}",
            "cred_id": cred_id,
            "service": service,
        }
    can, why = cred_mod.can_try(
        campaign,
        principal=principal,
        service=service,
        cred_id=cred_id,
        min_interval_s=min_interval_s,
        max_consecutive_fails=int(limits.get("fail_pause", 3)),
        pause_s=float(limits.get("pause_s", 300)),
    )
    if not can:
        entry = {
            "ts": _now_iso(),
            "cred_id": cred_id,
            "user": principal,
            "service": service,
            "skipped": True,
            "reason": why,
        }
        _append_log(campaign, entry)
        return {
            "ok": False,
            "skipped": True,
            "lockout": True,
            "error": why,
            "cred_id": cred_id,
            "service": service,
        }
    if not auth_mode:
        auth_mode = "bearer" if row["tipo"] in {"token", "cookie"} else "basic"
    secret = cred_mod.read_secret(campaign, cred_id)
    fact_ref = fact_id or "logs/cred-test.jsonl"
    method = "GET"
    auth_headers: dict[str, str] = {}
    auth_body: bytes | None = None
    control_headers: dict[str, str] = {}
    control_body: bytes | None = None
    if auth_mode == "basic":
        token = base64.b64encode(f"{principal}:{secret}".encode("utf-8")).decode(
            "ascii"
        )
        auth_headers["Authorization"] = "Basic " + token
    elif auth_mode == "bearer":
        auth_headers["Authorization"] = "Bearer " + secret
    elif auth_mode == "form":
        method = "POST"
        auth_headers["Content-Type"] = "application/x-www-form-urlencoded"
        auth_body = urlencode(
            {user_field: principal, pass_field: secret}
        ).encode("utf-8")
        control_headers["Content-Type"] = "application/x-www-form-urlencoded"
        control_body = urlencode(
            {user_field: "", pass_field: ""}
        ).encode("utf-8")
    else:
        raise cred_mod.CredentialsError(f"auth_mode inválido: {auth_mode}")

    def call(headers: dict[str, str], body: bytes | None, tag: str) -> dict:
        return lab_http.request(
            method,
            url,
            campaign=campaign,
            body=body,
            headers=headers,
            timeout=max(1, int(round(timeout))),
            tag=tag,
            raw=True,
            redact_body=True,
        )

    auth_response = call(auth_headers, auth_body, "cred-test-auth")

    def matched(response: dict) -> bool:
        status = int(response.get("status", 0) or 0)
        body_text = str(response.get("body", "") or "")
        return (
            status == expect_status
            and status not in (401, 403)
            and bool(pattern.search(body_text))
        )

    auth_ok = matched(auth_response)
    control_response = call(control_headers, control_body, "cred-test-control")
    control_ok = matched(control_response)
    ok_auth = bool(auth_ok and not control_ok)
    inconclusive = bool(auth_ok and control_ok)
    token_b64 = base64.b64encode(f"{principal}:{secret}".encode("utf-8")).decode(
        "ascii"
    )
    redact_terms = [secret, token_b64]
    auth_preview = redact_secret(
        str(auth_response.get("body", "") or "")[:120], secret, redact_terms
    )
    cred_mod.record_attempt(
        campaign,
        principal=principal,
        service=service,
        ok=ok_auth,
        cred_id=cred_id,
        fact_id=fact_ref,
    )
    try:
        cred_mod.record_result(campaign, cred_id, service, ok_auth, fact_ref)
    except cred_mod.CredentialsError:
        pass
    entry = {
        "ts": _now_iso(),
        "cred_id": cred_id,
        "user": principal,
        "service": service,
        "auth": auth_mode,
        "ok": ok_auth,
        "inconclusive": inconclusive,
        "auth_status": int(auth_response.get("status", 0) or 0),
        "baseline_status": int(control_response.get("status", 0) or 0),
        "auth_matches": auth_ok,
        "baseline_matches": control_ok,
        "auth_body_sha256": auth_response.get("body_sha256", ""),
        "baseline_body_sha256": control_response.get("body_sha256", ""),
        "auth_preview": auth_preview,
        "evidence_auth": auth_response.get("evidence_record", "")
        or auth_response.get("raw_log", ""),
        "evidence_control": control_response.get("evidence_record", "")
        or control_response.get("raw_log", ""),
    }
    safe_entry = json.loads(
        redact_secret(json.dumps(entry, ensure_ascii=False), secret, redact_terms)
    )
    _append_log(campaign, safe_entry)
    return {
        "ok": ok_auth,
        "inconclusive": inconclusive,
        "cred_id": cred_id,
        "user": principal,
        "service": service,
        "manual_unlock_override_usado": bool(
            allow_manual_lockout_risk and limits.get("manual_unlock_block")
        ),
        "auth": auth_mode,
        "auth_status": int(auth_response.get("status", 0) or 0),
        "baseline_status": int(control_response.get("status", 0) or 0),
        "auth_matches": auth_ok,
        "baseline_matches": control_ok,
        "auth_preview": auth_preview,
        "evidence_auth": auth_response.get("evidence_record", "")
        or auth_response.get("raw_log", ""),
        "evidence_control": control_response.get("evidence_record", "")
        or control_response.get("raw_log", ""),
    }


NXC_SCHEMES = ("smb", "winrm", "rdp", "ldap")
NXC_DEFAULT_PORTS = {"smb": 445, "winrm": 5985, "rdp": 3389, "ldap": 389}
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def classify_nxc_output(stdout: str, stderr: str) -> str:
    """Clasifica la salida de NetExec sin asumir que todo error es de credencial."""
    text = _ANSI_RE.sub("", f"{stdout or ''}\n{stderr or ''}").lower()
    if (
        "status_account_locked_out" in text
        or "account locked out" in text
        or "account is locked" in text
        or "account has been locked" in text
    ):
        return "account_locked"
    if (
        "status_logon_failure" in text
        or "logon failure" in text
        or "authentication failed" in text
    ):
        return "auth_failed"
    network_markers = (
        "connection refused",
        "connection reset",
        "no route to host",
        "network is unreachable",
        "name or service not known",
        "failed to resolve",
        "could not connect",
        "connection error",
        "timed out",
        "timeout",
        "status_connection_error",
    )
    if any(marker in text for marker in network_markers):
        return "network_error"
    if "status_success" in text or re.search(r"\[\+\]", text):
        return "success"
    if re.search(r"\[\-\]\s+\S+\\[^:\s]+:", text):
        return "auth_failed"
    return "unknown"


def test_nxc(
    campaign: Path,
    cred_id: str,
    scheme: str,
    host: str,
    port: int | None = None,
    user: str | None = None,
    domain: str | None = None,
    local_auth: bool = False,
    timeout: float = 15,
    fact_id: str = "",
    min_interval_s: float | None = None,
    allow_manual_lockout_risk: bool = False,
) -> dict:
    """Prueba una credencial en SMB/WinRM/RDP/LDAP con NetExec.

    El secreto se entrega a NetExec mediante un fichero temporal 0600; nunca
    aparece en argv, en stdout/stderr ni en cred-test.jsonl.
    """
    campaign = Path(campaign).resolve()
    scheme = str(scheme or "").lower()
    if scheme not in NXC_SCHEMES:
        raise ValueError(f"scheme NetExec no soportado: {scheme}")
    port = int(port or NXC_DEFAULT_PORTS[scheme])
    allowed, reason = service_host_allowed(campaign, host)
    if not allowed:
        return {
            "ok": False,
            "scope_blocked": True,
            "error": "scope_blocked: " + reason,
            "cred_id": cred_id,
            "service": f"{scheme}://{host}:{port}",
        }
    row = _credential_row(campaign, cred_id)
    principal = user or row["principal"]
    service = f"{scheme}://{host}:{port}"
    limits = effective_lockout_for_test(campaign, min_interval_s)
    if limits.get("manual_unlock_block") and not allow_manual_lockout_risk:
        return _manual_unlock_skip(campaign, cred_id, principal, service)
    can, why = cred_mod.can_try(
        campaign,
        principal=principal,
        service=service,
        cred_id=cred_id,
        min_interval_s=min_interval_s,
        max_consecutive_fails=int(limits.get("fail_pause", 3)),
        pause_s=float(limits.get("pause_s", 300)),
    )
    if not can:
        entry = {
            "ts": _now_iso(),
            "cred_id": cred_id,
            "user": principal,
            "service": service,
            "scheme": scheme,
            "skipped": True,
            "reason": why,
        }
        _append_log(campaign, entry)
        return {
            "ok": False,
            "skipped": True,
            "lockout": True,
            "error": why,
            "cred_id": cred_id,
            "service": service,
        }
    nxc_path = shutil.which("nxc")
    if not nxc_path:
        return {
            "ok": False,
            "missing_tool": True,
            "tool": "nxc",
            "error": "missing_tool",
            "cred_id": cred_id,
            "service": service,
        }
    secret = cred_mod.read_secret(campaign, cred_id)
    fact_ref = fact_id or "logs/cred-test.jsonl"
    password_file = ""
    argv = [
        nxc_path,
        scheme,
        host,
        "-u",
        str(principal),
        "-p",
        "",
        "--no-progress",
    ]
    if port != NXC_DEFAULT_PORTS[scheme]:
        argv += ["--port", str(port)]
    if local_auth:
        argv.append("--local-auth")
    elif domain:
        argv += ["-d", str(domain)]
    rc = 124
    stdout = ""
    stderr = ""
    missing_tool = False
    timed_out = False
    try:
        password_file = _write_temp_secret(
            campaign, ".nxc-pw-", secret, 0o600
        )
        argv[argv.index("-p") + 1] = password_file
        env = clean_env_for_target_tools()
        try:
            completed = subprocess.run(
                argv,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=max(1.0, float(timeout)),
                start_new_session=True,
            )
            rc = completed.returncode
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
        except subprocess.TimeoutExpired:
            rc = 124
            timed_out = True
        except FileNotFoundError:
            missing_tool = True
            stderr = "missing_tool"
    finally:
        if password_file:
            try:
                os.unlink(password_file)
            except OSError:
                pass
    if missing_tool:
        return {
            "ok": False,
            "missing_tool": True,
            "tool": "nxc",
            "error": "missing_tool",
            "cred_id": cred_id,
            "service": service,
        }
    classification = (
        "network_error" if timed_out else classify_nxc_output(stdout, stderr)
    )
    credential_ok = classification == "success"
    credential_failure = classification in {"auth_failed", "account_locked"}
    extra_terms = [
        base64.b64encode(f"{principal}:{secret}".encode("utf-8")).decode("ascii")
    ]
    safe_stdout = redact_secret(stdout, secret, extra_terms)
    safe_stderr = redact_secret(stderr, secret, extra_terms)
    if credential_ok or credential_failure:
        cred_mod.record_attempt(
            campaign,
            principal=principal,
            service=service,
            ok=credential_ok,
            cred_id=cred_id,
            fact_id=fact_ref,
        )
        try:
            cred_mod.record_result(
                campaign, cred_id, service, credential_ok, fact_ref
            )
        except cred_mod.CredentialsError:
            pass
    entry = {
        "ts": _now_iso(),
        "cred_id": cred_id,
        "user": principal,
        "service": service,
        "scheme": scheme,
        "domain": str(domain or ""),
        "local_auth": bool(local_auth),
        "classification": classification,
        "ok": credential_ok,
        "credential_failure": credential_failure,
        "not_credential_failure": classification == "network_error",
        "rc": rc,
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stdout_redacted": safe_stdout[:400],
        "stderr_redacted": safe_stderr[:200],
    }
    safe_entry = json.loads(
        redact_secret(
            json.dumps(entry, ensure_ascii=False), secret, extra_terms
        )
    )
    _append_log(campaign, safe_entry)
    return {
        "ok": credential_ok,
        "classification": classification,
        "credential_failure": credential_failure,
        "not_credential_failure": classification == "network_error",
        "cred_id": cred_id,
        "user": principal,
        "service": service,
        "manual_unlock_override_usado": bool(
            allow_manual_lockout_risk and limits.get("manual_unlock_block")
        ),
        "rc": rc,
        "stdout": safe_stdout[:400],
        "stderr": safe_stderr[:200],
        "evidence": "logs/cred-test.jsonl",
    }


def _parse_service(service: str, port_override: int | None) -> dict:
    raw = str(service or "").strip()
    if not raw:
        raise ValueError("service vacío")
    if "://" not in raw:
        raw = "ssh://" + raw
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if not host:
        raise ValueError("service sin host")
    if scheme == "ssh":
        return {
            "scheme": "ssh",
            "host": host,
            "port": int(port_override or parts.port or 22),
        }
    if scheme in {"http", "https"}:
        return {"scheme": scheme, "url": raw}
    if scheme in NXC_SCHEMES:
        return {
            "scheme": scheme,
            "host": host,
            "port": int(port_override or parts.port or NXC_DEFAULT_PORTS[scheme]),
        }
    raise ValueError(f"scheme no soportado: {scheme}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cred_test.py")
    sub = parser.add_subparsers(dest="command", required=True)
    test_parser = sub.add_parser("test")
    test_parser.add_argument("--campaign", default=".")
    test_parser.add_argument("--id", required=True)
    test_parser.add_argument("--service", required=True)
    test_parser.add_argument("--user", default=None)
    test_parser.add_argument("--port", type=int, default=None)
    test_parser.add_argument("--timeout", type=float, default=15)
    test_parser.add_argument("--fact", default="")
    network_group = test_parser.add_mutually_exclusive_group()
    network_group.add_argument("--domain", default=None)
    network_group.add_argument(
        "--local-auth", action="store_true", default=False, dest="local_auth"
    )
    test_parser.add_argument("--auth", choices=("basic", "bearer", "form"), default=None)
    test_parser.add_argument("--user-field", default="login")
    test_parser.add_argument("--pass-field", default="password", dest="pass_field")
    test_parser.add_argument("--expect-body", default=None)
    test_parser.add_argument("--expect-status", type=int, default=200)
    test_parser.add_argument("--min-interval-s", type=float, default=None)
    test_parser.add_argument(
        "--i-accept-manual-lockout-risk", action="store_true", default=False
    )
    sample_parser = sub.add_parser("sample")
    sample_parser.add_argument("--campaign", default=".")
    sample_parser.add_argument("--service", required=True)
    sample_parser.add_argument("--count", type=int, default=10)
    sample_parser.add_argument("--seed", default="0")
    sample_parser.add_argument("--timeout", type=float, default=15)
    sample_parser.add_argument("--expect-body", default=None)
    sample_parser.add_argument("--min-interval-s", type=float, default=None)
    sample_parser.add_argument(
        "--i-accept-manual-lockout-risk", action="store_true", default=False
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    campaign = Path(args.campaign).resolve()
    try:
        if args.command == "test":
            parsed = _parse_service(args.service, args.port)
            if parsed["scheme"] == "ssh":
                result = test_ssh(
                    campaign,
                    args.id,
                    parsed["host"],
                    parsed["port"],
                    user=args.user,
                    timeout=args.timeout,
                    fact_id=args.fact,
                    min_interval_s=args.min_interval_s,
                    allow_manual_lockout_risk=args.i_accept_manual_lockout_risk,
                )
            elif parsed["scheme"] in NXC_SCHEMES:
                result = test_nxc(
                    campaign,
                    args.id,
                    parsed["scheme"],
                    parsed["host"],
                    parsed["port"],
                    user=args.user,
                    domain=args.domain,
                    local_auth=args.local_auth,
                    timeout=args.timeout,
                    fact_id=args.fact,
                    min_interval_s=args.min_interval_s,
                    allow_manual_lockout_risk=args.i_accept_manual_lockout_risk,
                )
            else:
                result = test_http(
                    campaign,
                    args.id,
                    parsed["url"],
                    auth_mode=args.auth,
                    user=args.user,
                    timeout=args.timeout,
                    expect_body=args.expect_body,
                    expect_status=args.expect_status,
                    user_field=args.user_field,
                    pass_field=args.pass_field,
                    fact_id=args.fact,
                    min_interval_s=args.min_interval_s,
                    allow_manual_lockout_risk=args.i_accept_manual_lockout_risk,
                )
            print(json.dumps(result, ensure_ascii=False))
            if result.get("ok"):
                return 0
            if result.get("lockout") or result.get("skipped"):
                return 3
            if result.get("scope_blocked"):
                return 4
            if result.get("missing_tool"):
                return 5
            return 1
        if args.command == "sample":
            candidates = [
                item
                for item in cred_mod.list_credentials(campaign, include_refs=False)
                if item["estado"] == "ACTIVA" and item["principal"] != "—"
            ]
            candidates.sort(key=lambda item: item["id"])
            rng = random.Random(str(args.seed))
            chosen = rng.sample(candidates, min(max(0, args.count), len(candidates)))
            tested = 0
            valid = 0
            skipped_lockout = 0
            results = []
            for item in chosen:
                outcome = test_http(
                    campaign,
                    item["id"],
                    args.service,
                    timeout=args.timeout,
                    expect_body=args.expect_body,
                    min_interval_s=args.min_interval_s,
                    allow_manual_lockout_risk=args.i_accept_manual_lockout_risk,
                )
                results.append({"id": item["id"], "ok": outcome.get("ok"), "skipped": outcome.get("skipped", False)})
                if outcome.get("skipped"):
                    skipped_lockout += 1
                    continue
                if outcome.get("scope_blocked") or outcome.get("missing_tool"):
                    continue
                tested += 1
                if outcome.get("ok"):
                    valid += 1
            payload = {
                "requested_count": int(args.count),
                "available_candidates": len(candidates),
                "sampled_count": len(chosen),
                "tested_count": tested,
                "valid_count": valid,
                "skipped_lockout": skipped_lockout,
                "valid_rate_over_tested": round(valid / tested, 4) if tested else None,
                "seed": str(args.seed),
                "service": args.service,
                "note": "Tasa estimada sobre muestra; no equivale a validez del 100% del corpus",
                "results": results,
            }
            logs = campaign / "logs"
            logs.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
            (logs / f"cred-sample-{stamp}.json").write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            print(json.dumps(payload, ensure_ascii=False))
            if tested == 0 and skipped_lockout == 0:
                return 1
            return 0
    except (cred_mod.CredentialsError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
