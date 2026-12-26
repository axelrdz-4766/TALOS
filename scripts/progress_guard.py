#!/usr/bin/env python3
"""No-progress circuit breaker for the TALOS loop.

Usage:
    progress_guard.py --start <campaign>
    progress_guard.py <campaign> <before-stats-json> <after-stats-json> <rejected>

The runner calls the update form after every successful Pi iteration (and skips
it on API/timeout errors). The counter increments when an accepted iteration
does not increase the number of VERIFIED facts. It resets on a new VERIFIED
fact or a phase change; validation-rejection iterations are ignored.

Verdicts printed to stdout:
    OK|WARN|BLOCK <streak> <phase>   or   SKIP / RESET / NOOP

At the soft threshold the script writes logs/STUCK_REVIEW.md; the next accepted
iteration prepends it to the prompt. At the hard threshold the runner sets
STATUS=BLOCKED and stops. After a hard block, the next run start resets the
counter (the human had to intervene to resume).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

PROGRESS_FILE = Path("logs/progress.json")
STUCK_FILE = Path("logs/STUCK_REVIEW.md")


def env_limit(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= 0 else default


def load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def remove_warning(campaign: Path) -> None:
    try:
        (campaign / STUCK_FILE).unlink()
    except FileNotFoundError:
        pass


def warning_text(streak: int, phase: str) -> str:
    return f"""# Revisión obligatoria por no-progreso

TALOS detectó {streak} iteraciones consecutivas sin un hecho VERIFIED nuevo
(fase {phase or "—"}). No ejecutes otro lote, rango de puertos o vhost del mismo
barrido: es la misma primitiva.

Antes de crear la próxima intención:
1. Revisá la checklist de cobertura de la fase: `_playbooks/edge-control-plane.md`
   y, si corresponde, el tablero F6.
2. Enumerá las fuentes autoritativas o endpoints de control-plane que quedan
   sin consultar.
3. Proponé una primitiva distinta o dejá `STATUS: BLOCKED` con la pregunta
   concreta y la superficie no probada.
"""


def parse_stats(raw: str | None) -> dict:
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def reset(campaign: Path) -> str:
    """Start a new no-progress epoch (human hint or explicit reset)."""
    path = campaign / PROGRESS_FILE
    state = load_state(path)
    state.update({"streak": 0, "warned": False, "blocked": False})
    save_state(path, state)
    remove_warning(campaign)
    return "RESET"


def reset_if_blocked(campaign: Path) -> str:
    path = campaign / PROGRESS_FILE
    state = load_state(path)
    if not state.get("blocked"):
        return "NOOP"
    return reset(campaign)


def update(campaign: Path, before_raw: str, after_raw: str, rejected: bool) -> str:
    before = parse_stats(before_raw)
    after = parse_stats(after_raw)
    phase = str(after.get("phase", "") or "")
    status = str(after.get("status", "") or "").upper()

    if status.startswith("DONE") or status.startswith("BLOCKED"):
        return "SKIP"

    warn_at = env_limit("TALOS_NO_PROGRESS_WARN", 4)
    block_at = env_limit("TALOS_NO_PROGRESS_BLOCK", 8)
    exhaust_action = os.environ.get(
        "TALOS_NOPROG_EXHAUST_ACTION", "block"
    ).strip().lower()
    path = campaign / PROGRESS_FILE
    state = load_state(path)

    if rejected:
        return f"OK {int(state.get('streak', 0) or 0)} {phase}".rstrip()

    def as_int(data: dict, key: str) -> int:
        try:
            return int(data.get(key, 0) or 0)
        except (TypeError, ValueError):
            return 0

    verified_delta = as_int(after, "facts_verified") - as_int(before, "facts_verified")
    previous_phase = str(state.get("phase", "") or "")

    if verified_delta > 0:
        streak = 0
    elif previous_phase and previous_phase != phase:
        streak = 0
    else:
        streak = int(state.get("streak", 0) or 0) + 1

    warned = bool(state.get("warned")) and not (streak == 0)
    blocked = False
    verdict = "OK"
    streak_for_state = streak
    verdict_streak = streak

    if streak == 0:
        remove_warning(campaign)
    elif block_at > 0 and streak >= block_at:
        if exhaust_action == "pivot":
            verdict = "PIVOT"
            blocked = False
            streak_for_state = 0
            warned = False
            verdict_streak = streak
        else:
            verdict = "BLOCK"
            blocked = True
        remove_warning(campaign)
    elif warn_at > 0 and streak >= warn_at and not warned:
        (campaign / STUCK_FILE).parent.mkdir(parents=True, exist_ok=True)
        (campaign / STUCK_FILE).write_text(
            warning_text(streak, phase), encoding="utf-8"
        )
        warned = True
        verdict = "WARN"

    state.update(
        {
            "streak": streak_for_state,
            "phase": phase,
            "warned": warned,
            "blocked": blocked,
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
    )
    save_state(path, state)
    return f"{verdict} {verdict_streak} {phase}".rstrip()


def main() -> int:
    ap = argparse.ArgumentParser(description="TALOS no-progress guard")
    ap.add_argument("campaign")
    ap.add_argument("before", nargs="?")
    ap.add_argument("after", nargs="?")
    ap.add_argument("rejected", nargs="?")
    ap.add_argument("--start", action="store_true", help="reset if last guard blocked the run")
    ap.add_argument("--reset", action="store_true", help="reset the no-progress streak unconditionally")
    args = ap.parse_args()

    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2

    if args.reset:
        print(reset(campaign))
        return 0
    if args.start:
        print(reset_if_blocked(campaign))
        return 0
    if args.before is None or args.after is None or args.rejected is None:
        print(
            "uso: progress_guard.py <campaña> <before-json> <after-json> <0|1>\n"
            "     progress_guard.py --start <campaña>",
            file=sys.stderr,
        )
        return 2
    print(update(campaign, args.before, args.after, args.rejected not in {"0", "false", "False"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
