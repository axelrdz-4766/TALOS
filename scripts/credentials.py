#!/usr/bin/env python3
"""Structured credential ledger and anti-lockout guard for TALOS.

CREDENTIALS.md stores references only; the secret value lives in a separate
0600 file under loot/secrets/C-### opened with O_NOFOLLOW. STATE.CREDS is
derived from the number of ledger rows, never from the operator's guess.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_state  # noqa: E402
from campaign_lib import (  # noqa: E402
    CRED_COLUMNS,
    CRED_STATES,
    CRED_TYPES,
    CREDENTIALS_FILENAME,
    TableError,
    norm_header,
    read_state,
    read_table,
    render_table,
    replace_first_table,
    write_text_atomic,
)

VALID_CRED_TYPES = CRED_TYPES
VALID_CRED_STATES = CRED_STATES
SECRETS_DIR_REL = "loot/secrets"
ATTEMPTS_REL = "logs/cred-attempts.json"
ATTEMPTS_LOCK_REL = "logs/cred-attempts.lock"
TABLE_LOCK_REL = "logs/credentials.lock"
MAX_ATTEMPTS = 500
_CRED_ID_RE = re.compile(r"C-\d{3,}", re.ASCII)


class CredentialsError(RuntimeError):
    pass


def _next_cred_id(rows: list[list[str]]) -> str:
    highest = 0
    for row in rows:
        if not row:
            continue
        match = re.fullmatch(r"C-(\d+)", str(row[0]).strip())
        if match:
            highest = max(highest, int(match.group(1)))
    return f"C-{highest + 1:03d}"


def ensure_credentials_file(campaign: Path) -> Path:
    path = Path(campaign) / CREDENTIALS_FILENAME
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(
            path,
            "# CREDENTIALS\n\n"
            "Tabla pública de referencias de credenciales. Nunca contiene secretos "
            "en claro: `secreto_ref` apunta a un archivo local 0600 en loot/secrets.\n\n"
            + render_table(CRED_COLUMNS, [])
            + "\n",
        )
    return path


def _read_rows(campaign: Path, missing_ok: bool = False) -> list[list[str]]:
    path = Path(campaign) / CREDENTIALS_FILENAME
    if not path.exists():
        if missing_ok:
            return []
        raise CredentialsError(f"{CREDENTIALS_FILENAME} no existe")
    header, rows = read_table(path)
    if norm_header(header) != norm_header(CRED_COLUMNS):
        raise CredentialsError(f"{CREDENTIALS_FILENAME}: encabezado inválido")
    return rows


def _write_table(campaign: Path, rows: list[list[str]]) -> None:
    path = Path(campaign) / CREDENTIALS_FILENAME
    replace_first_table(path, CRED_COLUMNS, rows)


@contextlib.contextmanager
def _locked(path: Path, shared: bool = False):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _table_lock(campaign: Path):
    return _locked(Path(campaign) / TABLE_LOCK_REL)


def _secrets_dir(campaign: Path) -> Path:
    secrets_dir = Path(campaign) / SECRETS_DIR_REL
    secrets_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(secrets_dir, 0o700)
    return secrets_dir


def _safe_secret_path(campaign: Path, ref_name: str) -> Path:
    if not isinstance(ref_name, str) or not _CRED_ID_RE.fullmatch(ref_name):
        raise CredentialsError("secreto_ref inválido")
    secrets_dir = _secrets_dir(campaign)
    path = secrets_dir / ref_name
    if path.is_symlink():
        raise CredentialsError("secreto_ref symlink no permitido")
    if path.resolve().parent != secrets_dir.resolve():
        raise CredentialsError("secreto_ref fuera de loot/secrets")
    return path


def _write_secret_file(campaign: Path, cred_id: str, value: str) -> Path:
    path = _safe_secret_path(campaign, cred_id)
    try:
        fd = os.open(
            str(path),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
            0o600,
        )
    except OSError as exc:
        raise CredentialsError(f"no se pudo escribir el secreto de {cred_id}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value + "\n")
    except OSError as exc:
        raise CredentialsError(f"no se pudo escribir el secreto de {cred_id}") from exc
    os.chmod(path, 0o600)
    secrets_dir = (Path(campaign) / SECRETS_DIR_REL).resolve()
    if path.resolve().parent != secrets_dir:
        raise CredentialsError("secreto_ref fuera de loot/secrets")
    return path


def read_secret(campaign: Path, cred_id: str) -> str:
    rows = _read_rows(campaign)
    row = next((item for item in rows if item and item[0].strip() == cred_id), None)
    if row is None:
        raise CredentialsError(f"credencial inexistente {cred_id}")
    if len(row) < len(CRED_COLUMNS):
        raise CredentialsError(f"fila de credencial malformada {cred_id}")
    raw_path = Path(campaign) / row[3].strip()
    secrets_dir = (Path(campaign) / SECRETS_DIR_REL).resolve()
    if raw_path.is_symlink():
        raise CredentialsError("secreto_ref symlink no permitido")
    try:
        resolved = raw_path.resolve(strict=False)
        if not resolved.is_relative_to(secrets_dir):
            raise CredentialsError("secreto_ref fuera de loot/secrets")
    except OSError as exc:
        raise CredentialsError(f"no se pudo resolver el secreto de {cred_id}") from exc
    try:
        fd = os.open(str(raw_path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise CredentialsError(f"no se pudo leer el secreto de {cred_id}") from exc
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            return handle.read().rstrip("\n")
    except OSError as exc:
        raise CredentialsError(f"no se pudo leer el secreto de {cred_id}") from exc


def _sync_creds_state(campaign: Path, count: int) -> None:
    campaign_state.state_set(
        argparse.Namespace(key="CREDS", value=[str(count)]), Path(campaign)
    )


def _split_items(cell: str) -> list[str]:
    text = str(cell or "").strip()
    if text in {"", "—", "-"}:
        return []
    return [item.strip() for item in text.split(",") if item.strip()]


def _join_items(items: list[str]) -> str:
    return ",".join(items) if items else "—"


def add_credential(
    campaign: Path,
    tipo: str,
    principal: str,
    secret_value: str,
    origen: str,
    pendiente: list[str] | None = None,
) -> str:
    campaign = Path(campaign)
    if tipo not in VALID_CRED_TYPES:
        raise CredentialsError(f"tipo de credencial inválido: {tipo}")
    value = str(secret_value if secret_value is not None else "").rstrip("\n")
    if value == "":
        raise CredentialsError("secreto vacío")
    principal_clean = str(principal or "—").strip() or "—"
    origen_clean = str(origen or "").strip()
    if not origen_clean:
        raise CredentialsError("origen vacío")
    if isinstance(pendiente, str):
        pending_items = _split_items(pendiente)
    elif pendiente:
        pending_items = [str(item).strip() for item in pendiente if str(item).strip()]
    else:
        pending_items = []
    with _table_lock(campaign):
        ensure_credentials_file(campaign)
        rows = _read_rows(campaign)
        cred_id = _next_cred_id(rows)
        row = [
            cred_id,
            tipo,
            principal_clean,
            f"{SECRETS_DIR_REL}/{cred_id}",
            origen_clean,
            "—",
            _join_items(pending_items),
            "ACTIVA",
        ]
        secret_path = _write_secret_file(campaign, cred_id, value)
        try:
            _write_table(campaign, rows + [row])
            if (campaign / "STATE.md").exists():
                try:
                    _sync_creds_state(campaign, len(rows) + 1)
                except Exception as exc:
                    _write_table(campaign, rows)
                    secret_path.unlink(missing_ok=True)
                    raise CredentialsError(
                        f"no se pudo sincronizar STATE.CREDS para {cred_id}"
                    ) from exc
        except CredentialsError:
            raise
        except Exception:
            secret_path.unlink(missing_ok=True)
            raise
    return cred_id


def record_result(
    campaign: Path, cred_id: str, service_ref: str, ok: bool, fact_id: str
) -> str:
    campaign = Path(campaign)
    service = str(service_ref or "").strip()
    if not service:
        raise CredentialsError("service_ref vacío")
    if "|" in service:
        raise CredentialsError("service_ref no puede contener '|'")
    fact = str(fact_id or "").strip()
    if not fact:
        raise CredentialsError("fact_id vacío")
    with _table_lock(campaign):
        rows = _read_rows(campaign)
        row = next((item for item in rows if item and item[0].strip() == cred_id), None)
        if row is None:
            raise CredentialsError(f"credencial inexistente {cred_id}")
        if len(row) < len(CRED_COLUMNS):
            raise CredentialsError(f"fila de credencial malformada {cred_id}")
        original_rows = [list(item) for item in rows]
        verif = _split_items(row[5])
        pend = _split_items(row[6])
        if ok:
            pend = [item for item in pend if item != service]
            verif = [item for item in verif if item.rsplit(":", 1)[0] != service]
            entry = f"{service}:{fact}"
            if entry not in verif:
                verif.append(entry)
        else:
            pend = [item for item in pend if item != service]
        current_state = str(row[7]).strip()
        if current_state == "REVOCADA":
            new_state = "REVOCADA"
        elif ok:
            new_state = "ACTIVA"
        elif not verif and not pend:
            new_state = "AGOTADA"
        else:
            new_state = "ACTIVA"
        row[5] = _join_items(verif)
        row[6] = _join_items(pend)
        row[7] = new_state
        _write_table(campaign, rows)
        if (campaign / "STATE.md").exists():
            try:
                _sync_creds_state(campaign, len(rows))
            except Exception as exc:
                _write_table(campaign, original_rows)
                raise CredentialsError(
                    f"no se pudo sincronizar STATE.CREDS para {cred_id}"
                ) from exc
    return cred_id


def ensure_creds_state_synced(campaign: Path) -> int:
    campaign = Path(campaign)
    rows = _read_rows(campaign, missing_ok=True)
    count = len(rows)
    state_path = campaign / "STATE.md"
    if state_path.exists():
        state = read_state(state_path)
        current = str(state.get("CREDS", "") or "").strip()
        if current != str(count):
            _sync_creds_state(campaign, count)
    return count


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _load_attempts(campaign: Path) -> list[dict]:
    path = Path(campaign) / ATTEMPTS_REL
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    attempts = data.get("attempts")
    if not isinstance(attempts, list):
        return []
    return [item for item in attempts if isinstance(item, dict)]


def can_try(
    campaign: Path,
    principal: str,
    service: str,
    cred_id: str | None = None,
    min_interval_s: float | None = None,
    max_consecutive_fails: int | None = None,
    pause_s: float | None = None,
    now_ts: float | None = None,
) -> tuple[bool, str]:
    del cred_id
    campaign = Path(campaign)
    if min_interval_s is None:
        min_interval_s = _env_float("TALOS_CRED_MIN_INTERVAL", 5.0)
    if max_consecutive_fails is None:
        max_consecutive_fails = _env_int("TALOS_CRED_FAIL_PAUSE", 3)
    if pause_s is None:
        pause_s = _env_float("TALOS_CRED_PAUSE_S", 300.0)
    now = time.time() if now_ts is None else float(now_ts)
    principal_key = str(principal or "").strip()
    service_key = str(service or "").strip()
    with _locked(campaign / ATTEMPTS_LOCK_REL, shared=True):
        attempts = _load_attempts(campaign)
    previous = [
        item
        for item in attempts
        if str(item.get("principal", "")).strip() == principal_key
        and str(item.get("service", "")).strip() == service_key
    ]
    previous.sort(key=lambda item: float(item.get("ts", 0) or 0))
    if previous:
        last = previous[-1]
        last_ts = float(last.get("ts", 0) or 0)
        if now - last_ts < float(min_interval_s):
            return (
                False,
                f"intervalo mínimo no cumplido "
                f"({float(min_interval_s):g}s entre intentos en {service_key})",
            )
        consecutive = 0
        for item in reversed(previous):
            if item.get("ok"):
                break
            consecutive += 1
        if max_consecutive_fails > 0 and consecutive >= max_consecutive_fails:
            last_fail_ts = float(previous[-1].get("ts", 0) or 0)
            if now - last_fail_ts < float(pause_s):
                remaining = int(float(pause_s) - (now - last_fail_ts))
                return (
                    False,
                    f"cooldown anti-lockout tras {consecutive} fallos seguidos "
                    f"({remaining}s restantes)",
                )
    return True, ""


def record_attempt(
    campaign: Path,
    principal: str,
    service: str,
    ok: bool,
    cred_id: str = "",
    fact_id: str = "",
    now_ts: float | None = None,
) -> None:
    campaign = Path(campaign)
    path = campaign / ATTEMPTS_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    now = time.time() if now_ts is None else float(now_ts)
    with _locked(campaign / ATTEMPTS_LOCK_REL):
        attempts = _load_attempts(campaign)
        attempts.append(
            {
                "ts": now,
                "cred_id": str(cred_id or ""),
                "principal": str(principal or "").strip(),
                "service": str(service or "").strip(),
                "ok": bool(ok),
                "fact_id": str(fact_id or ""),
            }
        )
        attempts = attempts[-MAX_ATTEMPTS:]
        write_text_atomic(
            path,
            json.dumps(
                {"version": 1, "attempts": attempts},
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
        )
        os.chmod(path, 0o600)
    return None


def list_credentials(campaign: Path, include_refs: bool = True) -> list[dict]:
    rows = _read_rows(Path(campaign), missing_ok=True)
    out: list[dict] = []
    for row in rows:
        cells = (list(row) + [""] * len(CRED_COLUMNS))[: len(CRED_COLUMNS)]
        item = {
            "id": cells[0].strip(),
            "tipo": cells[1].strip(),
            "principal": cells[2].strip(),
            "origen": cells[4].strip(),
            "verificado_en": cells[5].strip(),
            "pendiente": cells[6].strip(),
            "estado": cells[7].strip(),
        }
        if include_refs:
            item["secreto_ref"] = cells[3].strip()
        out.append(item)
    return out


def summary_for_digest(campaign: Path, limit: int = 6) -> list[str]:
    lines: list[str] = []
    for item in list_credentials(campaign, include_refs=False)[:limit]:
        verif_count = len(_split_items(item["verificado_en"]))
        pend_count = len(_split_items(item["pendiente"]))
        lines.append(
            f"- {item['id']} [{item['tipo']}] principal={item['principal']} · "
            f"origen={item['origen']} · estado={item['estado']} · "
            f"verif={verif_count} servicios · pend={pend_count} servicios"
        )
    return lines


def _safe_remove_source(campaign: Path, source: Path) -> bool:
    try:
        if source.is_symlink() or not source.is_file():
            return False
        campaign_real = Path(campaign).resolve()
        resolved = source.resolve()
        if not resolved.is_relative_to(campaign_real):
            return False
        rel = resolved.relative_to(campaign_real).as_posix()
        if not (rel.startswith("notes/") or rel.startswith("loot/")):
            return False
        if rel.startswith("loot/secrets/"):
            return False
        if not source.name.startswith("cred_tmp"):
            return False
        if source.suffix.lower() == ".md":
            return False
        source.unlink()
        return True
    except OSError:
        return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="TALOS credential ledger")
    parser.add_argument("--campaign", default=".")
    top = parser.add_subparsers(dest="area", required=True)

    add_parser = top.add_parser("add")
    add_parser.add_argument("--tipo", required=True)
    add_parser.add_argument("--principal", required=True)
    add_parser.add_argument("--origen", required=True)
    add_parser.add_argument("--pendiente", default="")
    add_parser.add_argument("--remove-source", action="store_true")
    source_group = add_parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--from-file")
    source_group.add_argument("--stdin", action="store_true")

    top.add_parser("list")

    result_parser = top.add_parser("record-result")
    result_parser.add_argument("--id", required=True)
    result_parser.add_argument("--service", required=True)
    result_parser.add_argument("--fact", required=True)
    result_group = result_parser.add_mutually_exclusive_group(required=True)
    result_group.add_argument("--ok", action="store_true")
    result_group.add_argument("--fail", action="store_true")

    can_parser = top.add_parser("can-try")
    can_parser.add_argument("--principal", required=True)
    can_parser.add_argument("--service", required=True)
    can_parser.add_argument("--id", default=None)

    top.add_parser("sync-state")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    campaign = Path(args.campaign).resolve()
    try:
        if args.area == "add":
            if args.stdin:
                secret = sys.stdin.read().rstrip("\n")
            else:
                source = Path(args.from_file)
                try:
                    secret = source.read_text(encoding="utf-8").rstrip("\n")
                except OSError as exc:
                    print(
                        f"ERROR: no se pudo leer {args.from_file}: {exc.strerror or exc}",
                        file=sys.stderr,
                    )
                    return 1
            cred_id = add_credential(
                campaign,
                args.tipo,
                args.principal,
                secret,
                args.origen,
                args.pendiente,
            )
            if args.remove_source and args.from_file:
                _safe_remove_source(campaign, Path(args.from_file))
            print(cred_id)
            return 0
        if args.area == "list":
            for line in summary_for_digest(campaign, limit=200):
                print(line)
            return 0
        if args.area == "record-result":
            ok = bool(args.ok)
            cred_id = record_result(
                campaign, args.id, args.service, ok, args.fact
            )
            item = next(
                (
                    entry
                    for entry in list_credentials(campaign)
                    if entry["id"] == args.id
                ),
                None,
            )
            if item is not None:
                record_attempt(
                    campaign,
                    item["principal"],
                    args.service,
                    ok,
                    cred_id=cred_id,
                    fact_id=args.fact,
                )
            print(cred_id)
            return 0
        if args.area == "can-try":
            allowed, reason = can_try(
                campaign, args.principal, args.service, args.id
            )
            if allowed:
                print("OK")
                return 0
            print(f"PAUSA: {reason}")
            return 3
        if args.area == "sync-state":
            ensure_creds_state_synced(campaign)
            return 0
    except (CredentialsError, TableError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
