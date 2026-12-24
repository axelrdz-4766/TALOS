#!/usr/bin/env python3
"""Campaign-level spend ledger and budget checks for TALOS.

The ledger is append-only JSONL in ``logs/spend.jsonl``. One line represents
one Pi attempt (normally one per iteration; with model failover, one per
profile tried) or one historical raw Pi log imported by ``sync``. Tokens count
input + output + cache read + cache write, matching Pi's ``totalTokens``.

The configured limits live in ``logs/budget.json`` and are written by
``configure`` at the start of every run. ``check`` returns the current verdict
and exit code 0 (OK/OFF), 10 (WARN) or 11 (BLOCK). USD is taken as reported by
Pi; if a provider reports 0, the token budget is the fallback.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path

BUDGET_FILE = "logs/budget.json"
SPEND_FILE = "logs/spend.jsonl"
RAW_RE = re.compile(r"-iter(\d+)(?:-[^/]+)?\.jsonl$")

TOKEN_KEYS = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _finite_nonnegative_number(value, name: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} debe ser numérico: {value!r}") from exc
    if not (number >= 0):
        raise ValueError(f"{name} no puede ser negativo: {value!r}")
    if number != number or number in (float("inf"), float("-inf")):
        raise ValueError(f"{name} debe ser finito: {value!r}")
    return number


def _nonnegative_int(value, name: str) -> int:
    number = _finite_nonnegative_number(value, name)
    if int(number) != number:
        raise ValueError(f"{name} debe ser entero: {value!r}")
    return int(number)


def _warn_pct(value) -> float:
    pct = _finite_nonnegative_number(value, "warn_pct")
    if pct > 100:
        raise ValueError(f"warn_pct debe estar entre 0 y 100: {value!r}")
    return pct


def load_budget(campaign: Path) -> dict:
    path = campaign / BUDGET_FILE
    if not path.exists():
        return {"max_tokens": 0, "max_usd": 0.0, "warn_pct": 80.0, "updated_at": ""}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: se esperaba un objeto JSON")
    return {
        "max_tokens": _nonnegative_int(data.get("max_tokens", 0), "max_tokens"),
        "max_usd": _finite_nonnegative_number(data.get("max_usd", 0), "max_usd"),
        "warn_pct": _warn_pct(data.get("warn_pct", 80)),
        "updated_at": str(data.get("updated_at", "")),
    }


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def write_budget(campaign: Path, max_tokens: int, max_usd: float, warn_pct: float) -> dict:
    data = {
        "version": 1,
        "max_tokens": _nonnegative_int(max_tokens, "max_tokens"),
        "max_usd": _finite_nonnegative_number(max_usd, "max_usd"),
        "warn_pct": _warn_pct(warn_pct),
        "updated_at": _now(),
    }
    _atomic_write(campaign / BUDGET_FILE, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return data


def _read_entries(campaign: Path, filename: str) -> list[dict]:
    path = campaign / filename
    if not path.exists():
        return []
    entries: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            entries.append(data)
    return entries


def read_spend(campaign: Path) -> list[dict]:
    return _read_entries(campaign, SPEND_FILE)


def parse_raw_usage(path: Path) -> dict:
    totals = {
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "cost_usd": 0.0,
    }
    if not path.exists():
        return totals
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict) or event.get("type") != "message_end":
            continue
        message = event.get("message")
        if not isinstance(message, dict) or message.get("role") != "assistant":
            continue
        usage = message.get("usage")
        if not isinstance(usage, dict):
            continue
        totals["input_tokens"] += int(usage.get("input") or 0)
        totals["output_tokens"] += int(usage.get("output") or 0)
        totals["cache_read_tokens"] += int(usage.get("cacheRead") or 0)
        totals["cache_write_tokens"] += int(usage.get("cacheWrite") or 0)
        cost = usage.get("cost")
        if isinstance(cost, dict):
            totals["cost_usd"] += float(cost.get("total") or 0)
        elif isinstance(cost, (int, float)):
            totals["cost_usd"] += float(cost)
    totals["cost_usd"] = round(totals["cost_usd"], 6)
    return totals


def _append_entries(campaign: Path, new_entries: list[dict]) -> int:
    existing_raw = {
        entry.get("raw_file")
        for entry in read_spend(campaign)
        if entry.get("raw_file")
    }
    accepted: list[dict] = []
    for entry in new_entries:
        raw_file = entry.get("raw_file") or ""
        if raw_file and raw_file in existing_raw:
            continue
        if raw_file:
            existing_raw.add(raw_file)
        accepted.append(entry)
    if not accepted:
        return 0
    path = campaign / SPEND_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for entry in accepted:
            handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()
    return len(accepted)


def _raw_entry(path: Path) -> dict:
    usage = parse_raw_usage(path)
    match = RAW_RE.search(path.name)
    iteration = int(match.group(1)) if match else 0
    try:
        timestamp = datetime.fromtimestamp(path.stat().st_mtime).astimezone().isoformat(timespec="seconds")
    except OSError:
        timestamp = _now()
    entry = {
        "ts": timestamp,
        "iter": iteration,
        "provider": "unknown",
        "model": "unknown",
        "rc": 0,
        "rejected": False,
        "timed_out": False,
        "tool_calls": 0,
        "seconds": 0.0,
        "raw_file": path.name,
        "source": "sync",
        **usage,
    }
    if "planner" in path.name:
        entry["role"] = "planner"
    entry["total_tokens"] = sum(entry[key] for key in TOKEN_KEYS)
    return entry


def sync_raw_logs(campaign: Path) -> int:
    """Import raw Pi logs that are not yet in the spend ledger."""
    logs = campaign / "logs"
    if not logs.is_dir():
        return 0
    existing_raw = {
        entry.get("raw_file")
        for entry in read_spend(campaign)
        if entry.get("raw_file")
    }
    new_entries = [
        _raw_entry(path)
        for path in sorted(logs.glob("pi-*.jsonl"))
        if path.name not in existing_raw
    ]
    return _append_entries(campaign, new_entries)


def append_iteration(
    campaign: Path,
    *,
    iteration: int,
    summary: dict,
    rejected: bool,
    provider: str,
    model: str,
    raw_file: str = "",
    attempt: int = 1,
    attempt_total: int = 1,
    failover_reason: str = "",
    role: str = "",
) -> bool:
    input_tokens = int(summary.get("input_tokens") or 0)
    output_tokens = int(summary.get("output_tokens") or 0)
    cache_read = int(summary.get("cache_read_tokens") or 0)
    cache_write = int(summary.get("cache_write_tokens") or 0)
    entry = {
        "ts": _now(),
        "iter": int(iteration),
        "provider": provider,
        "model": model,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read_tokens": cache_read,
        "cache_write_tokens": cache_write,
        "total_tokens": int(
            summary.get("total_tokens")
            or (input_tokens + output_tokens + cache_read + cache_write)
        ),
        "cost_usd": round(float(summary.get("cost_usd") or 0), 6),
        "rc": int(summary.get("rc") or 0),
        "rejected": bool(rejected),
        "timed_out": bool(summary.get("timed_out")),
        "tool_calls": int(summary.get("tool_calls") or 0),
        "seconds": float(summary.get("seconds") or 0),
        "raw_file": Path(raw_file).name if raw_file else "",
        "source": "iteration",
    }
    if attempt_total > 1 or attempt > 1 or failover_reason:
        entry["attempt"] = int(attempt)
        entry["attempt_total"] = int(attempt_total)
        entry["failover_reason"] = failover_reason
    if role:
        entry["role"] = role
    return bool(_append_entries(campaign, [entry]))


def totals(entries: list[dict]) -> dict:
    result = {
        "iterations": len(entries),
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0.0,
    }
    by_role: dict[str, dict] = {}
    for entry in entries:
        result["input_tokens"] += int(entry.get("input_tokens") or 0)
        result["output_tokens"] += int(entry.get("output_tokens") or 0)
        result["cache_read_tokens"] += int(entry.get("cache_read_tokens") or 0)
        result["cache_write_tokens"] += int(entry.get("cache_write_tokens") or 0)
        entry_tokens = (
            int(entry.get("total_tokens") or 0)
            if entry.get("total_tokens")
            else sum(int(entry.get(key) or 0) for key in TOKEN_KEYS)
        )
        entry_cost = float(entry.get("cost_usd") or 0)
        result["total_tokens"] += entry_tokens
        result["cost_usd"] += entry_cost
        role = str(entry.get("role") or "sin_rol")
        item = by_role.setdefault(
            role, {"attempts": 0, "total_tokens": 0, "cost_usd": 0.0}
        )
        item["attempts"] += 1
        item["total_tokens"] += entry_tokens
        item["cost_usd"] += entry_cost
    result["cost_usd"] = round(result["cost_usd"], 6)
    result["by_role"] = {
        role: {**values, "cost_usd": round(values["cost_usd"], 6)}
        for role, values in sorted(by_role.items())
    }
    return result


def assess(totals_data: dict, budget: dict) -> dict:
    max_tokens = int(budget.get("max_tokens") or 0)
    max_usd = float(budget.get("max_usd") or 0)
    warn_pct = float(budget.get("warn_pct") or 0)
    tokens = int(totals_data.get("total_tokens") or 0)
    usd = float(totals_data.get("cost_usd") or 0)
    tokens_pct = (tokens / max_tokens * 100) if max_tokens else None
    usd_pct = (usd / max_usd * 100) if max_usd else None
    configured = bool(max_tokens or max_usd)
    verdict = "OFF" if not configured else "OK"
    if configured:
        if (max_tokens and tokens >= max_tokens) or (max_usd and usd >= max_usd - 1e-9):
            verdict = "BLOCK"
        elif warn_pct > 0 and (
            (tokens_pct is not None and tokens_pct >= warn_pct)
            or (usd_pct is not None and usd_pct >= warn_pct)
        ):
            verdict = "WARN"
    return {
        "tokens_total": tokens,
        "usd_total": usd,
        "max_tokens": max_tokens,
        "max_usd": max_usd,
        "warn_pct": warn_pct,
        "tokens_pct": tokens_pct,
        "usd_pct": usd_pct,
        "configured": configured,
        "verdict": verdict,
    }


def _money(value: float) -> str:
    return f"${value:.4f}"


def format_line(totals_data: dict, assessment: dict) -> str:
    max_tokens = assessment["max_tokens"]
    max_usd = assessment["max_usd"]
    token_part = f"tokens {totals_data['total_tokens']}"
    if max_tokens:
        token_part += f"/{max_tokens} ({assessment['tokens_pct']:.1f}%)"
    else:
        token_part += " (sin límite)"
    usd_part = f"USD {_money(totals_data['cost_usd'])}"
    if max_usd:
        usd_part += f"/{max_usd:.4f} ({assessment['usd_pct']:.1f}%)"
    else:
        usd_part += " (sin límite)"
    return (
        f"{token_part} · {usd_part} · aviso {assessment['warn_pct']:g}% · "
        f"{assessment['verdict']}"
    )


def status(campaign: Path) -> dict:
    budget_path = campaign / BUDGET_FILE
    spend_path = campaign / SPEND_FILE
    available = budget_path.exists() or spend_path.exists()
    budget = load_budget(campaign)
    entries = read_spend(campaign)
    totals_data = totals(entries)
    assessment = assess(totals_data, budget)
    return {
        "available": available,
        "budget": budget,
        "totals": totals_data,
        "assessment": assessment,
        "line": format_line(totals_data, assessment),
    }


def _load_summary(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"no se pudo leer el resumen {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"resumen JSON inválido {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: se esperaba un objeto JSON")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    cfg = sub.add_parser("configure", help="escribir la configuración de presupuesto")
    cfg.add_argument("campaign")
    cfg.add_argument("--max-tokens", default="0")
    cfg.add_argument("--max-usd", default="0")
    cfg.add_argument("--warn-pct", default="80")

    append = sub.add_parser("append", help="registrar el gasto de una iteración")
    append.add_argument("campaign")
    append.add_argument("--iter", dest="iteration", required=True, type=int)
    append.add_argument("--summary", required=True)
    append.add_argument("--rejected", default="0")
    append.add_argument("--provider", default="unknown")
    append.add_argument("--model", default="unknown")
    append.add_argument("--raw-file", default="")
    append.add_argument("--attempt", type=int, default=1)
    append.add_argument("--attempt-total", type=int, default=1)
    append.add_argument("--failover-reason", default="")
    append.add_argument("--role", default="")

    check = sub.add_parser("check", help="evaluar presupuesto y devolver 0/10/11")
    check.add_argument("campaign")

    status_parser = sub.add_parser("status", help="mostrar gasto y presupuesto")
    status_parser.add_argument("campaign")

    sync = sub.add_parser("sync", help="importar logs Pi crudos al ledger")
    sync.add_argument("campaign")

    args = parser.parse_args(argv)
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe la campaña: {campaign}", file=sys.stderr)
        return 2
    try:
        if args.command == "configure":
            data = write_budget(
                campaign,
                _nonnegative_int(args.max_tokens, "max_tokens"),
                _finite_nonnegative_number(args.max_usd, "max_usd"),
                _warn_pct(args.warn_pct),
            )
            imported = sync_raw_logs(campaign)
            print(
                f"presupuesto configurado: tokens={data['max_tokens']} "
                f"usd={data['max_usd']:.4f} aviso={data['warn_pct']:g}% "
                f"ledger_importado={imported}"
            )
            return 0
        if args.command == "append":
            summary = _load_summary(Path(args.summary))
            rejected = str(args.rejected).strip().lower() in {"1", "true", "yes", "si", "sí"}
            added = append_iteration(
                campaign,
                iteration=args.iteration,
                summary=summary,
                rejected=rejected,
                provider=args.provider,
                model=args.model,
                raw_file=args.raw_file,
                attempt=args.attempt,
                attempt_total=args.attempt_total,
                failover_reason=args.failover_reason,
                role=args.role,
            )
            if added:
                data = status(campaign)
                print(f"gasto iter={args.iteration}: {data['line']}")
            else:
                print(f"gasto iter={args.iteration}: ya estaba en el ledger")
            return 0
        if args.command == "sync":
            imported = sync_raw_logs(campaign)
            print(f"ledger: {imported} iteración(es) importada(s)")
            return 0
        if args.command in {"check", "status"}:
            data = status(campaign)
            if args.command == "check":
                sync_raw_logs(campaign)
                data = status(campaign)
            print(data["line"])
            if args.command == "status":
                return 0 if data["assessment"]["verdict"] in {"OFF", "OK"} else (
                    11 if data["assessment"]["verdict"] == "BLOCK" else 10
                )
            return {"OFF": 0, "OK": 0, "WARN": 10, "BLOCK": 11}[data["assessment"]["verdict"]]
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
