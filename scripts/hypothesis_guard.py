#!/usr/bin/env python3
"""Mandatory review for priority-1 hypotheses left NUEVA for too many iterations.

Usage:
    hypothesis_guard.py <campaign> [--write-review]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import TableError, read_state, read_table  # noqa: E402
from campaign_lib import write_text_atomic  # noqa: E402
from validate import parse_sources  # noqa: E402

GUARD_FILE = Path("logs/hypothesis-guard.json")
REVIEW_FILE = Path("logs/HYPOTHESIS_REVIEW.md")

HYP_ID = 0
HYP_ACTIVOS = 1
HYP_FUENTES = 2
HYP_HIPOTESIS = 3
HYP_PREDICCION = 4
HYP_PRIORIDAD = 5
HYP_ESTADO = 6


def hypothesis_age_iters(
    hypothesis_row: list[str],
    fact_rows: list[list[str]],
    intent_rows: list[list[str]],
    now: datetime,
) -> int:
    """Iterations since the newest source fact of a hypothesis was recorded."""
    if len(hypothesis_row) <= HYP_FUENTES:
        return 0
    fuentes = parse_sources(hypothesis_row[HYP_FUENTES])
    facts_by_id = {row[0]: row for row in fact_rows if row}
    cutoff = now.timestamp() + 3600
    epochs: list[float] = []
    for fid in fuentes:
        fact = facts_by_id.get(fid)
        if fact is None or len(fact) <= 5:
            continue
        try:
            ts = datetime.fromisoformat(fact[5]).timestamp()
        except (ValueError, TypeError):
            continue
        if ts > cutoff:
            continue
        epochs.append(ts)
    if not epochs:
        return 0
    ready_epoch = max(epochs)
    count = 0
    for row in intent_rows:
        if len(row) <= 8:
            continue
        try:
            created = datetime.fromisoformat(row[8]).timestamp()
        except (ValueError, TypeError):
            continue
        if created > ready_epoch:
            count += 1
    return max(0, count)


def _load_notified(campaign: Path) -> dict[str, int]:
    path = campaign / GUARD_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    notified = data.get("notified")
    return notified if isinstance(notified, dict) else {}


def _as_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def evaluate(campaign: Path) -> dict:
    try:
        max_age = int(os.environ.get("TALOS_HYPOTHESIS_MAX_AGE", "0") or "0")
    except ValueError:
        max_age = 0
    if max_age < 0:
        max_age = 0
    base = {"active": False, "max_age": max_age, "due": [], "checked": 0}
    hyp_path = campaign / "HYPOTHESES.md"
    if max_age <= 0 or not hyp_path.exists():
        return base
    try:
        state = read_state(campaign / "STATE.md")
        if str(state.get("STATUS", "")).upper().startswith(("DONE", "BLOCKED")):
            return {"active": True, "max_age": max_age, "due": [], "checked": 0}
    except OSError:
        return {"active": True, "max_age": max_age, "due": [], "checked": 0}
    try:
        _hyp_header, hyp_rows = read_table(hyp_path)
    except (OSError, TableError) as exc:
        print(f"AVISO hypotheses: {exc}", file=sys.stderr)
        return {"active": True, "max_age": max_age, "due": [], "checked": 0}
    try:
        _fact_header, fact_rows = read_table(campaign / "FACTS.md")
        _intent_header, intent_rows = read_table(campaign / "INTENTS.md")
    except (OSError, TableError):
        return {"active": True, "max_age": max_age, "due": [], "checked": 0}
    notified = _load_notified(campaign)
    now = datetime.now(timezone.utc)
    due: list[dict] = []
    checked = 0
    for row in hyp_rows:
        if len(row) <= HYP_ESTADO:
            continue
        if row[HYP_ESTADO].strip() != "NUEVA":
            continue
        try:
            priority = int(row[HYP_PRIORIDAD])
        except (TypeError, ValueError):
            priority = 9999
        if priority != 1:
            continue
        checked += 1
        age = hypothesis_age_iters(row, fact_rows, intent_rows, now)
        if age < max_age:
            continue
        hid = row[HYP_ID]
        if hid in notified and age - _as_int(notified.get(hid, 0)) < max(1, max_age):
            continue
        due.append(
            {
                "id": hid,
                "priority": priority,
                "age_iters": age,
                "fuentes": parse_sources(row[HYP_FUENTES]),
                "activos": row[HYP_ACTIVOS],
                "hipotesis": row[HYP_HIPOTESIS],
                "prediccion": row[HYP_PREDICCION],
            }
        )
    return {"active": True, "max_age": max_age, "due": due, "checked": checked}


def _review_text(data: dict) -> str:
    lines = ["# HIPÓTESIS PRIORITARIA SIN PROBAR (revisión obligatoria)", ""]
    for item in data.get("due", []):
        fuentes = ", ".join(item.get("fuentes", [])) or "—"
        lines += [
            f"## {item['id']} (prioridad {item['priority']} · esperando "
            f"{item['age_iters']} iteraciones desde sus fuentes)",
            f"- Fuentes: {fuentes}",
            f"- Activos: {item['activos']}",
            f"- Hipótesis: {item['hipotesis']}",
            f"- Predicción: {item['prediccion']}",
            "",
        ]
    lines += [
        "## Requisito para la próxima iteración",
        "",
        "- Vía A (promover): creá una intención OPEN para probar la hipótesis "
        "(en una familia de esa primitiva) y marcala con "
        "`recon_state.py hyp set <ID> --estado PROMOVIDA:I-###` después de crear la intención.",
        "- Vía B (cerrar prerequisito verificable): si aún no es falsable porque falta "
        "una precondición concreta (p. ej. un input válido aceptado por el parser/endpoint), "
        "citá en `sources`/`accion` del nuevo intent la fuente `F-###` existente y enunciá "
        "en `effect` el predicado exacto del prerequisito que falta. Queda prohibido abrir "
        "en su lugar un barrido lateral de rutas/vhosts/diccionarios sin relación con ese prerequisito.",
        "- Regla de ejecución: corré la batería de payloads de la hipótesis como matriz "
        "dentro de un solo script (con salida resumida por caso) en vez de N llamadas bash "
        "del modelo.",
        "",
    ]
    return "\n".join(lines)


def write_review(campaign: Path, data: dict) -> Path | None:
    review_path = campaign / REVIEW_FILE
    due = data.get("due") or []
    if not due:
        review_path.unlink(missing_ok=True)
        return None
    review_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(review_path, _review_text(data))
    notified = _load_notified(campaign)
    for item in due:
        notified[item["id"]] = int(item["age_iters"])
    guard_path = campaign / GUARD_FILE
    guard_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(
        guard_path,
        json.dumps({"notified": notified}, ensure_ascii=False, indent=2) + "\n",
    )
    return review_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Revisión de hipótesis prioritarias P1")
    parser.add_argument("campaign")
    parser.add_argument("--write-review", action="store_true")
    args = parser.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    try:
        data = evaluate(campaign)
        if args.write_review:
            write_review(campaign, data)
    except (OSError, TableError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if data.get("due"):
        print("DUE " + " ".join(str(item["id"]) for item in data["due"]))
        return 10
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
