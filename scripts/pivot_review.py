#!/usr/bin/env python3
"""Write the mandatory pivot review and enforce a consecutive-pivot budget.

Usage:
    pivot_review.py <campaign> --kind family|noprogress --subject X --detail TEXT
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import TableError, read_table, write_text_atomic  # noqa: E402

STATE_FILE = Path("logs/pivot-state.json")
REVIEW_FILE = Path("logs/PIVOT_REVIEW.md")


def _verified_count(campaign: Path) -> int:
    try:
        _header, rows = read_table(campaign / "FACTS.md")
    except (OSError, TableError):
        return 0
    return sum(1 for row in rows if len(row) > 1 and row[1] == "VERIFIED")


def _load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _as_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _review_text(kind: str, subject: str, detail: str) -> str:
    if kind == "family":
        reason = (
            f"La familia `{subject}` agotó su presupuesto de fallos ({detail}). "
            "El harness cerró DROPPED la intención OPEN de esa familia si la había."
        )
        rule1 = (
            f"Está prohibido abrir una intención de la familia `{subject}`. "
            "Si queda una intención OPEN vieja en `INTENTS.md`, verificá antes de crear "
            "otra que no quedan dos OPEN: el runner ya dropeó la de la familia; si "
            "quedara otra, cerrala con `campaign_state.py intent drop/done` primero."
        )
    else:
        reason = (
            f"Racha de {detail} sin progreso en la fase `{subject}`. "
            "El harness reemplazó el bloqueo por un pivot obligatorio."
        )
        rule1 = (
            "Está prohibido continuar la misma primitiva de los últimos "
            "DEADENDS/intentos sin un VERIFIED nuevo. Si hay una intención OPEN "
            "vieja en `INTENTS.md`, verifica antes de crear otra que no quedan dos "
            "OPEN (cerrala con `campaign_state.py intent drop/done` primero)."
        )
    return "\n".join(
        [
            "# PIVOT OBLIGATORIO DEL HARNESS",
            "",
            f"Motivo: {reason}",
            "",
            "## Reglas de la próxima iteración",
            "",
            f"1. {rule1}",
            "2. Enumerá 3 candidatas de familias distintas colgadas de hechos `F-###` "
            "existentes, priorizando hipótesis pendientes de `HYPOTHESES.md` (menor valor "
            "de `prioridad` primero) y sin repetir familias de los últimos `DEADENDS.md` "
            "(cuyo último `MAX_DEADENDS` lista el digest; consultá `trace-search` si hace falta).",
            "3. Promové o creá exactamente una intención OPEN de una de esas familias "
            "nuevas y ejecutala como matriz en un solo script cuando haya varios payloads.",
            "",
        ]
    )


def register_pivot(
    campaign: Path, kind: str, subject: str, detail: str, max_pivots: int
) -> tuple[bool, str]:
    if kind not in {"family", "noprogress"}:
        raise ValueError("kind debe ser family o noprogress")
    if max_pivots < 1:
        raise ValueError("max_pivots debe ser >= 1")
    verified_now = _verified_count(campaign)
    state_path = campaign / STATE_FILE
    prev = _load_state(state_path)
    prev_consec = _as_int(prev.get("consecutive_pivots", 0))
    last_seen = _as_int(prev.get("last_verified_seen", 0))
    if "last_verified_seen" in prev and verified_now > last_seen:
        consecutive = 1
    else:
        consecutive = prev_consec + 1
    new_state = {
        "consecutive_pivots": consecutive,
        "last_family": subject if kind == "family" else str(prev.get("last_family") or "—"),
        "last_verified_seen": verified_now,
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    state_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(state_path, json.dumps(new_state, ensure_ascii=False, indent=2) + "\n")
    review_path = campaign / REVIEW_FILE
    if consecutive > max_pivots:
        review_path.unlink(missing_ok=True)
        return (
            False,
            f"PIVOT_BUDGET_EXHAUSTED: {consecutive} pivotes consecutivos sin VERIFIED nuevo "
            f"(tope {max_pivots})",
        )
    review_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(review_path, _review_text(kind, subject, detail))
    return True, f"consecutive_pivots={consecutive}/{max_pivots}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Revisión y presupuesto de pivotes de TALOS")
    parser.add_argument("campaign")
    parser.add_argument("--kind", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--detail", required=True)
    args = parser.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    raw_max = os.environ.get("TALOS_PIVOT_MAX", "3")
    try:
        max_pivots = int(raw_max)
    except ValueError:
        max_pivots = 3
    if max_pivots < 1:
        max_pivots = 3
    try:
        ok, message = register_pivot(
            campaign, args.kind, args.subject, args.detail, max_pivots
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if ok:
        print(f"PIVOT_OK {message}")
        return 0
    print(message)
    return 10


if __name__ == "__main__":
    sys.exit(main())
