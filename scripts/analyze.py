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
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import read_table  # noqa: E402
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


def scan_raw(campaign: Path) -> dict:
    tools: dict[str, dict] = defaultdict(lambda: {"calls": 0, "seconds": 0.0, "errors": 0, "max": 0.0})
    tokens = {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "cost": 0.0}
    errors: list[str] = []
    files = sorted((campaign / "logs").glob("pi-*.jsonl"))
    slowest = ("—", 0.0, "")
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            etype = ev.get("type")
            if etype == "tool_execution_start":
                name = str(ev.get("toolName", "?"))
                tools[name]["calls"] += 1
            elif etype == "tool_execution_end":
                name = str(ev.get("toolName", "?"))
                dur = ev.get("durationMs")
                sec = float(dur) / 1000.0 if isinstance(dur, (int, float)) else 0.0
                item = tools[name]
                item["seconds"] += sec
                item["max"] = max(item["max"], sec)
                if sec > slowest[1]:
                    slowest = (name, sec, path.name)
                if ev.get("isError"):
                    item["errors"] += 1
            elif etype == "message_end":
                msg = ev.get("message") or {}
                if msg.get("role") == "assistant":
                    if msg.get("stopReason") == "error" or msg.get("errorMessage"):
                        errors.append(str(msg.get("errorMessage") or "stopReason=error"))
                    usage = msg.get("usage") or {}
                    for key in ("input", "output"):
                        tokens[key] += int(usage.get(key) or 0)
                    tokens["cache_read"] += int(usage.get("cacheRead") or 0)
                    tokens["cache_write"] += int(usage.get("cacheWrite") or 0)
                    cost = usage.get("cost")
                    if isinstance(cost, dict):
                        tokens["cost"] += float(cost.get("total") or 0)
    return {"files": [p.name for p in files], "tools": dict(tools), "tokens": tokens,
            "errors": errors, "slowest": slowest}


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
    return {"rejections": rejections, "gates": gate_lines, "stops": stop_lines}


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


def build_analysis(campaign: Path) -> tuple[str, dict]:
    result = load(campaign)
    st = stats(result)
    metrics = read_metrics(campaign)
    raw = scan_raw(campaign)
    loops = scan_loop_logs(campaign)
    deadends = read_deadends(campaign)
    state = result["state"]

    phases: dict[str, dict] = {}
    zero_iters: list[str] = []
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
            if verified == 0 and str(row["iter"]).strip() not in {"—", "fin", ""}:
                zero_iters.append(str(row["iter"]))
        if calls is not None:
            item["calls"] += calls
            total_calls += calls
        if rejects is not None:
            item["rejects"] += rejects
            total_rejects += rejects

    zero_streak = best_streak = 0
    for row in metrics:
        verified = as_number(row["hechos_VERIFIED"])
        if verified == 0:
            zero_streak += 1
            best_streak = max(best_streak, zero_streak)
        elif verified is not None:
            zero_streak = 0

    dead_by_phase = defaultdict(int)
    for row in deadends:
        dead_by_phase[phase_key(row.get("fase", "—"))] += 1
    dropped_by_phase = defaultdict(int)
    for it in result["intents"].values():
        if it["estado"] == "DROPPED":
            dropped_by_phase[phase_key(it["alineacion"])] += 1

    lines = [
        f"# ANALYSIS — {campaign.name}",
        "",
        f"Generado: {datetime.now().astimezone().isoformat(timespec='seconds')} (automático, no editar a mano; regenerar con analyze.py)",
        "",
        "## Resumen",
        "",
        f"- Estado: **{st['status'] or '—'}** · Fase: {st['phase'] or '—'}",
        f"- Hechos: {st['facts_total']} totales · {st['facts_verified']} VERIFIED · "
        f"{st['facts_failed']} FAILED · {st['facts_provisional']} PROVISIONAL",
        f"- Intenciones: {st['intents_total']} · {st['intents_done']} DONE · "
        f"{st['intents_dropped']} DROPPED · {st['intents_open']} OPEN",
        f"- Suma de segundos registrados en metrics: {total_sec:.0f}s"
        + (f" · llamadas registradas: {total_calls:.0f}" if total_calls else ""),
        f"- Rechazos de validación (logs): {loops['rejections']} · filas con rechazo en metrics: {total_rejects:.0f}",
        f"- Gates pendientes vistos en logs: {len(loops['gates'])}",
        f"- Raw Pi logs: {len(raw['files'])} archivo(s)",
        "",
    ]

    if raw["files"]:
        tok = raw["tokens"]
        lines += [
            f"- Tokens en streams Pi: entrada {tok['input']} · salida {tok['output']} · "
            f"cache read {tok['cache_read']} · coste ${tok['cost']:.4f}",
            f"- Errores de modelo en streams: {len(raw['errors'])}",
            "",
        ]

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
        name, sec, fname = raw["slowest"]
        lines += ["", f"Tool individual más lenta: **{name}** {sec:.1f}s ({fname})", ""]
    else:
        lines.append(
            "Sin streams `logs/pi-*.jsonl` (campaña anterior al guardado de raw o aún no ejecutada "
            "con el runner nuevo). Ejecutá `analyze.py` de nuevo después de la próxima campaña."
        )
        lines.append("")

    lines += ["## Señales de atasco (heurística)", ""]
    if zero_iters:
        lines.append(f"- Iteraciones sin hechos VERIFIED nuevos: {', '.join(zero_iters)}")
        lines.append(f"- Racha máxima sin hechos nuevos: {best_streak}")
    elif metrics:
        lines.append("- Sin iteraciones con delta 0 registrado (o métricas incompletas).")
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
        "1. Mirá la fase con más segundos y la tool con más tiempo: ahí suele estar el cuello.",
        "2. Mirá iteraciones con delta 0 y DEADENDS: son intentos que no movieron el grafo.",
        "3. Compará llamadas por hecho VERIFIED contra el umbral de la metodología (≤4).",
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
        "zero_streak": best_streak,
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
        f"- Hechos: {st['facts_verified']} VERIFIED / {st['facts_total']} · "
        f"Intenciones: {st['intents_done']} DONE / {st['intents_total']} · {st['intents_dropped']} DROPPED",
        f"- Tiempo registrado en metrics: {sum(p['seg'] for p in data['phases'].values()):.0f}s",
        "",
        "## 2. Dónde se atoró",
        "- (completar: fase, intento, señal que faltó)",
    ]
    if state.get("BLOCKERS"):
        lines.append(f"- BLOCKERS: {state.get('BLOCKERS')}")
    if data["zero_streak"]:
        lines.append(f"- Racha máxima sin hechos nuevos: {data['zero_streak']} iteraciones")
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
