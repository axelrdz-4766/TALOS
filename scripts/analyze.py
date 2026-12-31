#!/usr/bin/env python3
"""Build ANALYSIS.md (and a POSTMORTEM.md skeleton) for a campaign.

Usage:
    analyze.py <campaign-dir>

Reads the campaign records, metrics, loop logs and the raw Pi JSONL streams
(logs/pi-*.jsonl) to show where time went, which tools were expensive, which
iterations produced no new facts, and which vectors dead-ended. It never
overwrites an existing POSTMORTEM.md: the skeleton is only created if missing.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from statistics import mean, median

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_budget import status as budget_status  # noqa: E402
from campaign_lib import (  # noqa: E402
    HINT_COLUMNS,
    is_state_only_bash,
    is_tool_guard_block,
    read_table,
)
import metrics_close  # noqa: E402
from validate import load, stats  # noqa: E402

METRIC_COLUMNS = [
    "iter",
    "fase",
    "intents_abiertas",
    "intents_dropped",
    "hechos_VERIFIED",
    "llamadas",
    "rechazos",
    "seg",
]


def as_number(value: str) -> float | None:
    text = str(value).strip().replace("~", "").replace("s", "").strip()
    if not text or text in {"—", "-"}:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def phase_key(value: str) -> str:
    m = re.search(r"F\d+(?:\.\d+)?", value or "")
    return m.group(0) if m else (value.strip() or "—")


def format_duration(seconds: float) -> str:
    total = int(round(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h{minutes:02d}m{secs:02d}s"
    if minutes:
        return f"{minutes}m{secs:02d}s"
    return f"{secs}s"


def is_rejected(row: dict) -> bool:
    value = as_number(row.get("rechazos", ""))
    return bool(value and value > 0)


def read_metrics(campaign: Path) -> list[dict]:
    path = campaign / "metrics.md"
    if not path.exists():
        return []
    try:
        header, rows = read_table(path)
    except Exception:
        return []
    if [c.lower() for c in header] != [c.lower() for c in METRIC_COLUMNS]:
        return []
    out = []
    for row in rows:
        if len(row) < len(METRIC_COLUMNS):
            row = row + ["—"] * (len(METRIC_COLUMNS) - len(row))
        out.append({k: row[i] for i, k in enumerate(METRIC_COLUMNS)})
    return out


def _new_tool_stats() -> dict:
    return {
        "calls": 0,
        "starts": 0,
        "blocked": 0,
        "state_only": 0,
        "seconds": 0.0,
        "errors": 0,
        "max": 0.0,
    }


# Reference scenario for archived Pi streams only. Never used for spending limits.
# Pi's input already excludes cache reads and writes; output includes reasoning.
TOKEN_RATES = (
    ("input", "input", "Entrada sin caché", Decimal("0.075")),
    ("output", "output", "Salida", Decimal("0.300")),
    ("cacheRead", "cache_read", "Lectura de caché", Decimal("0.0037")),
    ("cacheWrite", "cache_write", "Escritura de caché", None),
)


def _reported_cost(usage: dict) -> Decimal | None:
    cost = usage.get("cost")
    if isinstance(cost, dict):
        cost = cost.get("total")
    try:
        value = Decimal(str(cost))
    except InvalidOperation:
        return None
    return value if value.is_finite() and value >= 0 else None


def _usd(value: Decimal, min_places: int = 2) -> str:
    # A single cached token costs less than a millionth of a dollar.
    integer, fraction = f"{value:.10f}".split(".")
    return f"${integer}.{fraction.rstrip('0').ljust(min_places, '0')}"


def _token_report(tok: dict) -> list[str]:
    lines = ["## Tokens y costo de los registros Pi", ""]
    if not any(tok["samples"].values()):
        lines.append("- Streams sin datos de tokens.")
    else:
        lines += [
            "| Concepto | Tokens | USD por millón | Estimación |",
            "| --- | ---: | ---: | ---: |",
        ]
        estimated = Decimal(0)
        priced = False
        partial = bool(tok["cache_write"] or tok["unreadable"])
        for _, key, label, rate in TOKEN_RATES:
            samples = tok["samples"].get(key, 0)
            count = tok[key]
            amount = "—"
            if rate is not None and samples:
                priced = True
                subtotal = count * rate / 1_000_000
                amount = _usd(subtotal, min_places=3)
                estimated += subtotal
            quantity = str(count) if samples else "sin dato"
            if samples < tok["messages"]:
                partial = True
                if samples:
                    quantity += " (parcial)"
            lines.append(f"| {label} | {quantity} | {rate or 'sin tarifa'} | {amount} |")
        lines += ["", f"- Tokens contabilizados: {tok['total']} (sin duplicar caché ni razonamiento)."]
        if priced:
            label = "parcial" if partial else "de referencia"
            lines.append(
                f"- Estimación {label}: {_usd(estimated)} USD "
                "a las tarifas de la tabla para todos los modelos. Se excluyen las escrituras de caché."
            )
        else:
            lines.append("- Estimación no disponible. Faltan conteos con tarifa conocida.")
    reported = "sin dato"
    if tok["cost_samples"]:
        reported = _usd(Decimal(str(tok["cost"])))
        if tok["cost_samples"] < tok["messages"] or tok["unreadable"]:
            reported += f" (parcial, {tok['cost_samples']}/{tok['messages']} mensajes)"
    lines.append(f"- Reportado por Pi: {reported}.")
    if tok["unreadable"]:
        lines.append(f"- Archivos o líneas ilegibles omitidos: {tok['unreadable']}.")
    return lines


def scan_raw(campaign: Path) -> dict:
    tools: dict[str, dict] = defaultdict(_new_tool_stats)
    tokens = {key: 0 for _, key, _, _ in TOKEN_RATES}
    tokens.update(messages=0, samples=Counter(), cost_samples=0, unreadable=0)
    reported = Decimal(0)
    errors: list[str] = []
    files = sorted((campaign / "logs").glob("pi-*.jsonl"))
    slowest = ("—", 0.0, "")
    per_iteration: list[dict] = []
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            tokens["unreadable"] += 1
            continue
        events: list[dict] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                tokens["unreadable"] += 1
                continue
            if isinstance(ev, dict):
                events.append(ev)
        starts: list[tuple[str | None, str, str]] = []
        ends: dict[str, dict] = {}
        for ev in events:
            etype = ev.get("type")
            if etype == "tool_execution_start":
                cid = ev.get("toolCallId")
                cid_key = cid if isinstance(cid, str) and cid else None
                name = str(ev.get("toolName", "?"))
                args = ev.get("args")
                command = str(args.get("command") or "") if isinstance(args, dict) else ""
                starts.append((cid_key, name, command))
            elif etype == "tool_execution_end":
                cid = ev.get("toolCallId")
                if isinstance(cid, str) and cid:
                    ends[cid] = ev
            elif etype == "message_end":
                msg = ev.get("message") or {}
                if isinstance(msg, dict) and msg.get("role") == "assistant":
                    if msg.get("stopReason") == "error" or msg.get("errorMessage"):
                        errors.append(str(msg.get("errorMessage") or "stopReason=error"))
                    tokens["messages"] += 1
                    usage = msg.get("usage")
                    if not isinstance(usage, dict):
                        continue
                    for field, key, _, _ in TOKEN_RATES:
                        value = usage.get(field)
                        if isinstance(value, str) and value.isdecimal() and len(value) <= 20:
                            value = int(value)
                        if type(value) is int and value >= 0:
                            tokens[key] += value
                            tokens["samples"][key] += 1
                    cost = _reported_cost(usage)
                    if cost is not None:
                        reported += cost
                        tokens["cost_samples"] += 1
        file_starts = 0
        file_blocked = 0
        file_actions = 0
        file_state_only = 0
        for cid_key, name, command in starts:
            file_starts += 1
            item = tools[name]
            item["starts"] += 1
            end = ends.get(cid_key) if cid_key else None
            if end is not None and is_tool_guard_block(name, end):
                item["blocked"] += 1
                file_blocked += 1
                continue
            is_state = False
            if name == "bash":
                is_state = is_state_only_bash(command)
                if is_state:
                    item["state_only"] += 1
                    file_state_only += 1
            if name == "bash" and not is_state:
                file_actions += 1
            elif name == "read":
                file_actions += 1
            if end is not None:
                dur = end.get("durationMs")
                sec = float(dur) / 1000.0 if isinstance(dur, (int, float)) else 0.0
                item["seconds"] += sec
                item["max"] = max(item["max"], sec)
                if sec > slowest[1]:
                    slowest = (name, sec, path.name)
                if end.get("isError"):
                    item["errors"] += 1
        per_iteration.append(
            {
                "file": path.name,
                "calls": file_starts - file_blocked,
                "action_calls": file_actions,
                "effective_action_calls": file_actions,
                "blocked_calls": file_blocked,
                "state_only_calls": file_state_only,
            }
        )
    for item in tools.values():
        item["calls"] = int(item["starts"]) - int(item["blocked"])
    tokens["cost"] = float(reported) if tokens["cost_samples"] else None
    tokens["samples"] = dict(tokens["samples"])
    tokens["total"] = sum(tokens[key] for _, key, _, _ in TOKEN_RATES)
    return {"files": [p.name for p in files], "tools": dict(tools), "tokens": tokens,
            "errors": errors, "slowest": slowest, "per_iteration": per_iteration}


def scan_loop_logs(campaign: Path) -> dict:
    rejections = 0
    gate_lines: list[str] = []
    stop_lines: list[str] = []
    for path in sorted((campaign / "logs").glob("loop-*.log")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if "RECHAZO DE VALIDACIÓN" in line:
                rejections += 1
            elif "GATE PENDIENTE" in line:
                gate_lines.append(line.strip())
            elif line.startswith("STOP:"):
                stop_lines.append(line.strip())
    timeouts = sum(1 for line in stop_lines if "TIMEOUT" in line)
    return {"rejections": rejections, "gates": gate_lines, "stops": stop_lines, "timeouts": timeouts}


def _append_run(runs: list[tuple[datetime, datetime]], start: datetime, end: datetime) -> None:
    if start.tzinfo is None and end.tzinfo is not None:
        start = start.astimezone()
    elif start.tzinfo is not None and end.tzinfo is None:
        end = end.astimezone()
    try:
        if (end - start).total_seconds() >= 0:
            runs.append((start, end))
    except TypeError:
        return


def _aware(dt: datetime) -> datetime:
    return dt.astimezone() if dt.tzinfo is None else dt


def scan_run_windows(campaign: Path, now: datetime | None = None) -> dict:
    """Active time from loop-log run windows; open windows close at ``now``.

    Open windows never extend past a later run start in another log file, and
    pre-loop startups aborted before ``=== ITER`` do not count as active runs.
    Overlapping intervals are unioned so ``active_seconds <= wall_seconds``.
    """
    runs: list[tuple[datetime, datetime]] = []
    open_eof: list[tuple[datetime, bool]] = []
    all_starts: list[datetime] = []
    effective_now = _aware(now if now is not None else datetime.now().astimezone())
    for path in sorted((campaign / "logs").glob("loop-*.log")):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except (OSError, UnicodeError):
            continue
        start: datetime | None = None
        saw_iter = False
        for line in lines:
            match = re.match(r"^=== run (\S+)", line)
            if match:
                try:
                    new_start = _aware(datetime.fromisoformat(match.group(1)))
                except ValueError:
                    continue
                if start is not None:
                    _append_run(runs, start, new_start)
                start = new_start
                saw_iter = False
                all_starts.append(new_start)
                continue
            if start is not None and line.startswith("=== ITER"):
                saw_iter = True
                continue
            match = re.match(r"^=== fin (\S+)", line)
            if match:
                try:
                    end = _aware(datetime.fromisoformat(match.group(1)))
                except ValueError:
                    continue
                if start is not None:
                    _append_run(runs, start, end)
                    start = None
                    saw_iter = False
        if start is not None:
            open_eof.append((start, saw_iter))

    for start, saw_iter in open_eof:
        later = [c for c in all_starts if c.timestamp() > start.timestamp()]
        next_start = min(later) if later else None
        if next_start is not None and not saw_iter:
            # Startup abortado antes de la primera iteración (p. ej. preflight).
            continue
        end = effective_now if next_start is None else min(next_start, effective_now)
        _append_run(runs, start, end)

    if not runs:
        return {"runs": 0, "active_seconds": 0.0, "wall_seconds": 0.0, "paused_seconds": 0.0}
    merged: list[list[datetime]] = []
    for seg_start, seg_end in sorted(runs, key=lambda item: item[0].timestamp()):
        if merged and seg_start.timestamp() <= merged[-1][1].timestamp():
            if seg_end.timestamp() > merged[-1][1].timestamp():
                merged[-1][1] = seg_end
        else:
            merged.append([seg_start, seg_end])
    active = sum((seg_end - seg_start).total_seconds() for seg_start, seg_end in merged)
    wall = (max(end for _, end in runs) - min(start for start, _ in runs)).total_seconds()
    return {
        "runs": len(runs),
        "active_seconds": active,
        "wall_seconds": wall,
        "paused_seconds": max(0.0, wall - active),
    }


def read_hints(campaign: Path) -> list[dict]:
    path = campaign / "HINTS.md"
    if not path.exists():
        return []
    try:
        header, rows = read_table(path)
    except Exception:
        return []
    if [c.lower() for c in header] != [c.lower() for c in HINT_COLUMNS]:
        return []
    keys = [c.lower() for c in header]
    return [dict(zip(keys, row + ["—"] * (len(header) - len(row)))) for row in rows]


def read_deadends(campaign: Path) -> list[dict]:
    path = campaign / "DEADENDS.md"
    if not path.exists():
        return []
    try:
        header, rows = read_table(path)
    except Exception:
        return []
    keys = [c.lower() for c in header]
    out = []
    for row in rows:
        if len(row) < len(header):
            row = row + ["—"] * (len(header) - len(row))
        out.append(dict(zip(keys, row)))
    return out


def read_family_progress(campaign: Path) -> dict[str, dict]:
    path = campaign / "logs" / "family-progress.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    families = data.get("families", {}) if isinstance(data, dict) else {}
    return {
        str(name): value
        for name, value in families.items()
        if isinstance(value, dict)
    }


def recon_metrics(campaign: Path, result: dict, deadends: list[dict], phases: dict, budget: dict) -> dict:
    """Coverage and recon-quality metrics derived from the campaign files."""
    assets = result.get("assets", {})
    hypotheses = result.get("hypotheses", {})
    facts = result.get("facts", {})
    intents = result.get("intents", {})

    by_type: dict[str, dict[str, int]] = {}
    for asset in assets.values():
        bucket = by_type.setdefault(asset["tipo"], {})
        bucket[asset["cobertura"]] = bucket.get(asset["cobertura"], 0) + 1

    def phase_total(phase: str) -> tuple[int, float]:
        item = phases.get(phase, {})
        return int(item.get("iters", 0) or 0), float(item.get("seg", 0.0) or 0.0)

    have_hypotheses_file = (campaign / "HYPOTHESES.md").exists()
    family_details: dict[str, dict] = {}
    sweeps_without: list[str] = []
    for intent in intents.values():
        if phase_key(intent.get("alineacion", "")) not in {"F1", "F2"}:
            continue
        if intent.get("estado") not in {"DONE", "DROPPED"}:
            continue
        family = str(intent.get("familia", "") or "—")
        detail = family_details.setdefault(
            family, {"intents": 0, "facts": set(), "assets": set(), "hypotheses": 0}
        )
        detail["intents"] += 1
        detail["facts"].update(
            fid for fid, fact in facts.items() if fact.get("padre") == intent["id"]
        )
    for family, detail in family_details.items():
        produced = detail["facts"]
        linked_assets = {
            aid
            for aid, asset in assets.items()
            if set(asset.get("hechos", [])) & produced
        }
        linked_hypotheses = [
            hypothesis
            for hypothesis in hypotheses.values()
            if set(hypothesis.get("fuentes", [])) & produced
            or set(hypothesis.get("activos", [])) & linked_assets
        ]
        detail["assets"] = linked_assets
        detail["hypotheses"] = len(linked_hypotheses)
        if have_hypotheses_file and family not in {"—", "-", ""} and not linked_hypotheses:
            sweeps_without.append(family)

    try:
        threshold = int(os.environ.get("TALOS_FAMILY_FAILS", "5") or "5")
    except ValueError:
        threshold = 5
    exhausted: set[str] = set()
    for family, value in read_family_progress(campaign).items():
        try:
            fails = int(value.get("fails", 0) or 0)
        except (TypeError, ValueError):
            fails = 0
        if threshold > 0 and fails >= threshold:
            exhausted.add(family)
    deadend_families: dict[str, int] = {}
    for row in deadends:
        if phase_key(row.get("fase", "")) in {"F1", "F2"}:
            family = str(row.get("familia", "") or "—")
            deadend_families[family] = deadend_families.get(family, 0) + 1
    if threshold > 0:
        exhausted.update(
            family
            for family, count in deadend_families.items()
            if family not in {"—", "-", ""} and count >= threshold
        )

    f1_iters, f1_seconds = phase_total("F1")
    f2_iters, f2_seconds = phase_total("F2")
    cost_per_asset = tokens_per_asset = None
    if budget.get("available") and assets:
        cost_per_asset = float(budget["totals"].get("cost_usd") or 0) / len(assets)
        tokens_per_asset = int(budget["totals"].get("total_tokens") or 0) / len(assets)

    return {
        "by_type": {name: dict(sorted(values.items())) for name, values in sorted(by_type.items())},
        "f1_iters": f1_iters,
        "f1_seconds": f1_seconds,
        "f2_iters": f2_iters,
        "f2_seconds": f2_seconds,
        "sweeps_without_hypothesis": sorted(sweeps_without),
        "exhausted_families": sorted(exhausted),
        "family_details": {
            name: {
                "intents": detail["intents"],
                "facts": len(detail["facts"]),
                "assets": len(detail["assets"]),
                "hypotheses": detail["hypotheses"],
            }
            for name, detail in sorted(family_details.items())
        },
        "cost_per_asset": cost_per_asset,
        "tokens_per_asset": tokens_per_asset,
        "have_hypotheses_file": have_hypotheses_file,
        "threshold": threshold,
    }


def build_analysis(campaign: Path) -> tuple[str, dict]:
    result = load(campaign)
    st = stats(result)
    metrics = read_metrics(campaign)
    raw = scan_raw(campaign)
    loops = scan_loop_logs(campaign)
    deadends = read_deadends(campaign)
    hints = read_hints(campaign)
    state = result["state"]
    assets = result.get("assets", {})
    hypotheses = result.get("hypotheses", {})
    asset_coverage = Counter(asset["cobertura"] for asset in assets.values())
    pending_assets = [
        asset for asset in assets.values()
        if asset["cobertura"] in {"SIN_PROBAR", "EN_CURSO"}
    ]
    pending_hypotheses = [
        hypothesis for hypothesis in hypotheses.values()
        if hypothesis["estado"] in {"NUEVA", "EN_PRUEBA"}
    ]
    runs = scan_run_windows(campaign)
    executed_rows = [row for row in metrics if not is_rejected(row)]
    rejected_rows = [row for row in metrics if is_rejected(row)]

    phases: dict[str, dict] = {}
    total_sec = 0.0
    total_calls = 0.0
    total_rejects = 0.0
    for row in metrics:
        key = phase_key(row["fase"])
        item = phases.setdefault(key, {"iters": 0, "seg": 0.0, "verified": 0.0, "calls": 0.0, "rejects": 0.0})
        item["iters"] += 1
        seg = as_number(row["seg"])
        verified = as_number(row["hechos_VERIFIED"])
        calls = as_number(row["llamadas"])
        rejects = as_number(row["rechazos"])
        if seg is not None:
            item["seg"] += seg
            total_sec += seg
        if verified is not None:
            item["verified"] += verified
        if calls is not None:
            item["calls"] += calls
            total_calls += calls
        if rejects is not None:
            item["rejects"] += rejects
            total_rejects += rejects

    # La racha de no-progreso ignora las iteraciones de rechazo de validación.
    zero_streak = best_streak = 0
    zero_iters: list[str] = []
    zero_sec = 0.0
    executed_sec = 0.0
    for row in executed_rows:
        seg_value = as_number(row["seg"])
        seg = seg_value if seg_value is not None else 0.0
        executed_sec += seg
        verified = as_number(row["hechos_VERIFIED"])
        if verified == 0:
            zero_sec += seg
            zero_streak += 1
            best_streak = max(best_streak, zero_streak)
            if str(row["iter"]).strip() not in {"—", "fin", ""}:
                zero_iters.append(str(row["iter"]))
        elif verified is not None:
            zero_streak = 0
    rejected_sec = sum(as_number(row["seg"]) or 0.0 for row in rejected_rows)
    zero_pct = (zero_sec / executed_sec * 100.0) if executed_sec else 0.0
    rejected_pct = (len(rejected_rows) / len(metrics) * 100.0) if metrics else 0.0

    action_counts = [
        int(item.get("effective_action_calls", 0))
        for item in raw.get("per_iteration", [])
    ]
    call_stats = {
        "iterations": len(action_counts),
        "mean": mean(action_counts) if action_counts else 0.0,
        "median": median(action_counts) if action_counts else 0.0,
        "max": max(action_counts) if action_counts else 0,
        "over_12": sum(1 for count in action_counts if count > 12),
        "over_16": sum(1 for count in action_counts if count > 16),
    }

    dead_by_phase = defaultdict(int)
    for row in deadends:
        dead_by_phase[phase_key(row.get("fase", "—"))] += 1
    dropped_by_phase = defaultdict(int)
    for it in result["intents"].values():
        if it["estado"] == "DROPPED":
            dropped_by_phase[phase_key(it["alineacion"])] += 1

    try:
        budget = budget_status(campaign)
    except Exception:
        budget = {"available": False}
    recon = recon_metrics(campaign, result, deadends, phases, budget)
    dropped_intents, dropped_classes = metrics_close.dropped_class_counts(campaign)
    dropped_class_text = metrics_close.format_dropped_classes(
        dropped_intents, dropped_classes
    )
    root_time = metrics_close.root_time_details(campaign)

    root_parts: list[str] = []
    if root_time["fact_id"] and root_time["fact"] != "—":
        root_parts.append(
            f"hecho {root_time['fact_id']} ({root_time['fact']})"
        )
    if root_time["artifact"] != "—":
        root_parts.append(
            f"artefacto {root_time['artifact_source']} ({root_time['artifact']})"
        )
    root_summary = " · ".join(root_parts) if root_parts else "no obtenido"

    lines = [
        f"# ANALYSIS — {campaign.name}",
        "",
        f"Generado: {datetime.now().astimezone().isoformat(timespec='seconds')} (automático, no editar a mano; regenerar con analyze.py)",
        "",
        "## Resumen",
        "",
        f"- Estado: **{st['status'] or '—'}** · Fase: {st['phase'] or '—'}",
        f"- Hechos: {st['facts_non_gate']} sin gates · {st['facts_verified']} VERIFIED · "
        f"{st['facts_failed']} FAILED · {st['facts_provisional']} PROVISIONAL · "
        f"{st['facts_gate']} gates ({st['facts_gate_approved']} APROBADO, "
        f"{st['facts_gate_pending']} PENDIENTE)",
        f"- Intenciones: {st['intents_total']} · {st['intents_done']} DONE · "
        f"{st['intents_dropped']} DROPPED · {st['intents_open']} OPEN",
        f"- DROPPED por clase de fallo: {dropped_class_text}",
        f"- Activos: {len(assets)} · " + " · ".join(
            f"{name}={asset_coverage.get(name, 0)}"
            for name in ("SIN_PROBAR", "EN_CURSO", "CUBIERTO", "DESCARTADO")
        ) + f" · Hipótesis pendientes: {len(pending_hypotheses)}",
        f"- Tiempo activo (ventanas de run): {format_duration(runs['active_seconds'])} · "
        f"pausas: {format_duration(runs['paused_seconds'])} · reloj total: {format_duration(runs['wall_seconds'])}"
        + (f" · {runs['runs']} run(s)" if runs["runs"] else ""),
        f"- Tiempo a root: {root_summary}",
        f"- Suma de segundos por iteración (metrics): {total_sec:.0f}s"
        + (f" · llamadas registradas: {total_calls:.0f}" if total_calls else ""),
        f"- Iteraciones ejecutadas: {len(executed_rows)} · con rechazo de validación: {len(rejected_rows)} "
        f"({rejected_pct:.0f}% de las filas; {loops['rejections']} en logs) · tiempo en rechazos: {rejected_sec:.0f}s",
        f"- Iteraciones ejecutadas sin VERIFIED: {len(zero_iters)} · tiempo: {zero_sec:.0f}s "
        f"({zero_pct:.0f}% del tiempo ejecutado) · racha máxima: {best_streak}",
        f"- Pistas humanas registradas: {len(hints)}",
        f"- Timeouts de iteración: {loops['timeouts']} · gates pendientes vistos: {len(loops['gates'])}",
        f"- Raw Pi logs: {len(raw['files'])} archivo(s)",
        "",
    ]

    if raw["files"]:
        lines += _token_report(raw["tokens"])
        lines += [
            f"- Errores de modelo en streams: {len(raw['errors'])}",
            "",
        ]

    if budget.get("available"):
        verified = int(st.get("facts_verified") or 0)
        total_tokens = int(budget["totals"].get("total_tokens") or 0)
        total_cost = float(budget["totals"].get("cost_usd") or 0)
        tokens_per = f"{total_tokens / verified:.0f}" if verified else "—"
        cost_per = f"${total_cost / verified:.4f}" if verified else "—"
        lines += [
            "## Presupuesto de campaña",
            "",
            f"- {budget['line']}",
            f"- Costo reportado por Pi por hecho VERIFIED: {cost_per} · tokens por hecho VERIFIED: {tokens_per}",
        ]
        roles = budget["totals"].get("by_role", {})
        role_parts = []
        ordered_roles = [
            role for role in ("planner", "worker") if role in roles
        ] + sorted(role for role in roles if role not in ("planner", "worker"))
        for role in ordered_roles:
            values = roles.get(role)
            if values:
                role_parts.append(
                    f"{role}={values['attempts']} intento(s), "
                    f"{values['total_tokens']} tokens, ${values['cost_usd']:.4f}"
                )
        if role_parts:
            lines.append("- Gasto por rol: " + " · ".join(role_parts))
        lines.append("")

    if (campaign / "ASSETS.md").exists():
        lines += [
            "## Cobertura de activos",
            "",
            f"- Activos: {len(assets)} · "
            + " · ".join(
                f"{name}={asset_coverage.get(name, 0)}"
                for name in ("SIN_PROBAR", "EN_CURSO", "CUBIERTO", "DESCARTADO")
            ),
        ]
        if pending_assets:
            lines.append("- Pendientes:")
            for asset in sorted(pending_assets, key=lambda item: item["id"])[:15]:
                lines.append(
                    f"  - {asset['id']} [{asset['tipo']}] {asset['valor']} · "
                    f"cobertura={asset['cobertura']} · padre={asset['padre']} · "
                    f"hechos={','.join(asset['hechos'])} · motivo={asset.get('motivo', '—')}"
                )
            if len(pending_assets) > 15:
                lines.append(f"  - … y {len(pending_assets) - 15} activo(s) más.")
        else:
            lines.append("- Sin activos pendientes.")
        if budget.get("available") and assets:
            total_cost = float(budget["totals"].get("cost_usd") or 0)
            total_tokens = int(budget["totals"].get("total_tokens") or 0)
            lines.append(
                f"- Costo reportado por Pi por activo: ${total_cost / len(assets):.4f} · "
                f"tokens por activo: {total_tokens / len(assets):.0f}"
            )
        lines += [
            f"- Hipótesis: {len(hypotheses)} · pendientes: {len(pending_hypotheses)}",
            "",
        ]
        if pending_hypotheses:
            def hypothesis_priority(item: dict) -> int:
                try:
                    return int(item["prioridad"])
                except (TypeError, ValueError):
                    return 9999

            lines.append("- Hipótesis abiertas:")
            for hypothesis in sorted(
                pending_hypotheses,
                key=lambda item: (hypothesis_priority(item), item["id"]),
            )[:10]:
                lines.append(
                    f"  - {hypothesis['id']} · prioridad={hypothesis['prioridad']} · "
                    f"estado={hypothesis['estado']} · activos={','.join(hypothesis['activos'])} · "
                    f"{hypothesis['hipotesis']}"
                )
            if len(pending_hypotheses) > 10:
                lines.append(f"  - … y {len(pending_hypotheses) - 10} hipótesis más.")
            lines.append("")

    lines += ["## Recon", ""]
    lines += [
        f"- Tiempo F1: {format_duration(recon['f1_seconds'])} ({recon['f1_iters']} iter) · "
        f"F2: {format_duration(recon['f2_seconds'])} ({recon['f2_iters']} iter)",
    ]
    if recon["by_type"]:
        lines += [
            "",
            "| tipo | total | SIN_PROBAR | EN_CURSO | CUBIERTO | DESCARTADO |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for name, values in recon["by_type"].items():
            total = sum(values.values())
            lines.append(
                f"| {name} | {total} | {values.get('SIN_PROBAR', 0)} | "
                f"{values.get('EN_CURSO', 0)} | {values.get('CUBIERTO', 0)} | "
                f"{values.get('DESCARTADO', 0)} |"
            )
    else:
        lines.append("- Sin activos en `ASSETS.md` (vacío, campaña legacy o recon no iniciado).")
    if budget.get("available"):
        tokens = int(budget["totals"].get("total_tokens") or 0)
        cost = float(budget["totals"].get("cost_usd") or 0)
        per_cost = (
            f"${recon['cost_per_asset']:.4f}" if recon["cost_per_asset"] is not None else "—"
        )
        per_tokens = (
            f"{recon['tokens_per_asset']:.0f}" if recon["tokens_per_asset"] is not None else "—"
        )
        lines.append(
            f"- Gasto: tokens {tokens} · costo reportado por Pi ${cost:.4f} · "
            f"costo por activo {per_cost} · tokens por activo {per_tokens}"
        )
    if recon["have_hypotheses_file"]:
        sweeps = ", ".join(recon["sweeps_without_hypothesis"]) or "ninguno"
        exhausted = ", ".join(recon["exhausted_families"]) or "ninguna"
        lines.append(f"- **Barridos sin hipótesis:** {sweeps}")
        lines.append(
            f"- **Familias de recon agotadas** (>= {recon['threshold']} fallos/DEADENDS): {exhausted}"
        )
    else:
        lines.append("- **Barridos sin hipótesis:** no evaluables (sin HYPOTHESES.md legacy).")
        lines.append(
            f"- **Familias de recon agotadas** (>= {recon['threshold']} fallos/DEADENDS): "
            + (", ".join(recon["exhausted_families"]) or "ninguna")
        )
    lines.append("")

    lines += ["## Iteraciones por fase", ""]
    if phases:
        lines += ["| fase | iteraciones | seg | hechos VERIFIED | llamadas | rechazos |", "| --- | --- | --- | --- | --- | --- |"]
        for phase in sorted(phases):
            p = phases[phase]
            lines.append(
                f"| {phase} | {p['iters']} | {p['seg']:.0f} | {p['verified']:.0f} | "
                f"{p['calls']:.0f} | {p['rejects']:.0f} |"
            )
    else:
        lines.append("Sin filas de metrics legibles.")
    lines.append("")

    lines += ["## Herramientas (desde logs/pi-*.jsonl)", ""]
    if raw["tools"]:
        lines += ["| tool | llamadas | seg totales | max s | errores |", "| --- | --- | --- | --- | --- |"]
        for name, t in sorted(raw["tools"].items(), key=lambda kv: kv[1]["seconds"], reverse=True):
            lines.append(
                f"| {name} | {t['calls']} | {t['seconds']:.1f} | {t['max']:.1f} | {t['errors']} |"
            )
        total_blocked = sum(int(t.get("blocked", 0)) for t in raw["tools"].values())
        blocked_breakdown = ", ".join(
            f"{name}={int(t.get('blocked', 0))}"
            for name, t in sorted(raw["tools"].items())
            if int(t.get("blocked", 0)) > 0
        )
        blocked_line = (
            f"- Llamadas bloqueadas por el guard (no ejecutadas): {total_blocked}"
        )
        if blocked_breakdown:
            blocked_line += f" ({blocked_breakdown})"
        lines.append(blocked_line)
        state_only_total = sum(
            int(t.get("state_only", 0)) for t in raw["tools"].values()
        )
        lines.append(
            "- Bash de estado exentas ejecutadas (no consumen cupo de acción): "
            f"{state_only_total}"
        )
        lines.append(
            "Nota: la columna 'llamadas' de metrics.md proviene del summary de pi_runner "
            "(incluye intentos bloqueados); las cifras de arriba ya descuentan bloqueos "
            "del guard y exentas."
        )
        name, sec, fname = raw["slowest"]
        lines += ["", f"Tool individual más lenta: **{name}** {sec:.1f}s ({fname})"]
        if call_stats["iterations"]:
            lines.append(
                f"Llamadas de acción efectivas (bash/read ejecutadas, sin exentas de estado) "
                f"por iteración: media {call_stats['mean']:.1f} · "
                f"mediana {call_stats['median']:.0f} · máximo {call_stats['max']} · "
                f">12: {call_stats['over_12']} · >16: {call_stats['over_16']}"
            )
        lines.append("")
    else:
        lines.append(
            "Sin streams `logs/pi-*.jsonl` (campaña anterior al guardado de raw o aún no ejecutada "
            "con el runner nuevo). Ejecutá `analyze.py` de nuevo después de la próxima campaña."
        )
        lines.append("")

    lines += ["## Señales de atasco (heurística)", ""]
    if zero_iters:
        lines.append(f"- Iteraciones ejecutadas sin hechos VERIFIED nuevos: {', '.join(zero_iters)}")
        lines.append(f"- Tiempo en iteraciones sin VERIFIED: {zero_sec:.0f}s ({zero_pct:.0f}% del tiempo ejecutado)")
        lines.append(f"- Racha máxima sin hechos nuevos (excluye rechazos): {best_streak}")
    elif metrics:
        lines.append("- Sin iteraciones ejecutadas con delta 0 registrado (o métricas incompletas).")
    if raw["tools"]:
        top_seconds = max(raw["tools"].items(), key=lambda kv: kv[1]["seconds"])
        top_calls = max(raw["tools"].items(), key=lambda kv: kv[1]["calls"])
        lines.append(f"- Herramienta con más tiempo: {top_seconds[0]} ({top_seconds[1]['seconds']:.1f}s)")
        lines.append(f"- Herramienta más invocada: {top_calls[0]} ({top_calls[1]['calls']} llamadas)")
    if dead_by_phase:
        lines.append("- DEADENDS por fase: " + ", ".join(f"{k}:{v}" for k, v in sorted(dead_by_phase.items())))
    if raw["errors"]:
        lines.append(f"- Último error de modelo: {raw['errors'][-1][:300]}")
    for stop in loops["stops"][-2:]:
        lines.append(f"- {stop}")
    if state.get("BLOCKERS"):
        lines.append(f"- BLOCKERS: {state.get('BLOCKERS')}")
    if state.get("NEXT"):
        lines.append(f"- NEXT: {state.get('NEXT')}")
    lines.append("")

    lines += ["## DEADENDS", ""]
    if deadends:
        lines += ["| primitiva | motivo | fase | cambio |", "| --- | --- | --- | --- |"]
        for row in deadends:
            lines.append(
                f"| {row.get('primitiva', '—')} | {row.get('motivo', '—')} | "
                f"{row.get('fase', '—')} | {row.get('cambio', '—')} |"
            )
    else:
        lines.append("Sin DEADENDS registrados.")
    lines.append("")

    lines += ["## Rechazos y gates", ""]
    if loops["rejections"] or loops["gates"] or loops["stops"]:
        if loops["rejections"]:
            lines.append(f"- Rechazos de validación detectados en log: {loops['rejections']}")
        for g in loops["gates"][-5:]:
            lines.append(f"- {g}")
        for s in loops["stops"][-5:]:
            lines.append(f"- {s}")
    else:
        lines.append("Sin rechazos/gates/STOP detectados en los logs.")
    lines.append("")

    lines += [
        "## Lectura rápida",
        "",
        "1. Mirá tiempo activo vs pausas, la fase con más segundos y la tool con más tiempo: ahí suele estar el cuello.",
        "2. Mirá iteraciones ejecutadas sin VERIFIED y DEADENDS: son intentos que no movieron el grafo.",
        "3. Mirá las llamadas de acción por iteración (>12/>16) y los rechazos: son coste de proceso, no del target.",
        "4. Escribí en `POSTMORTEM.md` qué cambiarías del protocolo/playbook/prompt antes de la próxima caja.",
        "",
    ]
    return "\n".join(lines), {
        "state": state,
        "stats": st,
        "phases": phases,
        "raw": raw,
        "loops": loops,
        "deadends": deadends,
        "hints": hints,
        "budget": budget,
        "recon": recon,
        "assets": assets,
        "hypotheses": hypotheses,
        "zero_streak": best_streak,
        "runs": runs,
        "executed_iters": len(executed_rows),
        "rejected_iters": len(rejected_rows),
        "executed_seconds": executed_sec,
        "rejected_seconds": rejected_sec,
        "zero_verified_seconds": zero_sec,
        "zero_verified_pct": zero_pct,
        "timeouts": loops["timeouts"],
        "call_stats": call_stats,
    }


def write_postmortem(campaign: Path, analysis: str, data: dict) -> bool:
    path = campaign / "POSTMORTEM.md"
    if path.exists():
        return False
    state = data["state"]
    st = data["stats"]
    raw = data["raw"]
    lines = [
        f"# POSTMORTEM — {campaign.name}",
        "",
        f"Generado: {datetime.now().astimezone().isoformat(timespec='seconds')} (esqueleto automático; completar editar).",
        "",
        "## 1. Resultado",
        f"- Estado: {st['status'] or '—'} · Fase: {st['phase'] or '—'}",
        f"- Hechos: {st['facts_verified']} VERIFIED / {st['facts_non_gate']} sin gates · "
        f"{st['facts_gate']} gates · "
        f"Intenciones: {st['intents_done']} DONE / {st['intents_total']} · {st['intents_dropped']} DROPPED",
        f"- Tiempo activo (ventanas de run): {format_duration(data['runs']['active_seconds'])} · "
        f"pausas: {format_duration(data['runs']['paused_seconds'])} · reloj total: "
        f"{format_duration(data['runs']['wall_seconds'])}",
        f"- Tiempo registrado en metrics: {sum(p['seg'] for p in data['phases'].values()):.0f}s · "
        f"iteraciones ejecutadas: {data['executed_iters']} · rechazos: {data['rejected_iters']}",
        f"- Tiempo en iteraciones sin VERIFIED: {data['zero_verified_seconds']:.0f}s "
        f"({data['zero_verified_pct']:.0f}% del tiempo ejecutado)",
        f"- Pistas humanas registradas: {len(data['hints'])}",
        "",
        "## 2. Dónde se atoró",
        "- (completar: fase, intento, señal que faltó)",
    ]
    if state.get("BLOCKERS"):
        lines.append(f"- BLOCKERS: {state.get('BLOCKERS')}")
    if data["zero_streak"]:
        lines.append(f"- Racha máxima sin hechos nuevos (excluye rechazos): {data['zero_streak']} iteraciones")
    lines += [
        "",
        "## 3. Qué costó más",
        "- (completar: tiempo de tool, esperas, reintentos)",
    ]
    if raw["tools"]:
        for name, t in sorted(raw["tools"].items(), key=lambda kv: kv[1]["seconds"], reverse=True)[:5]:
            lines.append(f"- {name}: {t['seconds']:.1f}s en {t['calls']} llamadas, {t['errors']} errores")
    lines += [
        "",
        "## 4. Vectores descartados (DEADENDS)",
    ]
    if data["deadends"]:
        for row in data["deadends"]:
            lines.append(f"- {row.get('primitiva', '—')}: {row.get('motivo', '—')} (fase {row.get('fase', '—')})")
    else:
        lines.append("- (ninguno registrado)")
    lines += [
        "",
        "## 5. Cambios propuestos",
        "- Protocolo:",
        "- Playbooks:",
        "- Herramientas:",
        "- Prompt/modelo:",
        "",
        "## 6. Próxima caja / experimento",
        "- Hipótesis a probar:",
        "- Métrica que debería mejorar: (tiempo a foothold, llamadas/hecho, DROPPED, etc.)",
        "",
        "## Referencia",
        "- Ver `ANALYSIS.md` (generado automáticamente) y `metrics.md`.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("campaign")
    ap.add_argument("--no-postmortem", action="store_true")
    args = ap.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 1
    analysis, data = build_analysis(campaign)
    (campaign / "ANALYSIS.md").write_text(analysis + "\n", encoding="utf-8")
    try:
        metrics_close.write_close_table(campaign)
    except Exception as exc:
        print(f"AVISO metrics_close: {exc}", file=sys.stderr)
    created = False
    if not args.no_postmortem:
        created = write_postmortem(campaign, analysis, data)
    print(f"ANALYSIS.md actualizado: {campaign / 'ANALYSIS.md'}")
    if created:
        print(f"POSTMORTEM.md creado (esqueleto): {campaign / 'POSTMORTEM.md'}")
    elif not args.no_postmortem:
        print(f"POSTMORTEM.md existente (no se toca): {campaign / 'POSTMORTEM.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
