#!/usr/bin/env python3
"""Record a human hint and resume a blocked campaign.

Usage:
    hint.py <campaign-dir> <hint text>

Appends the hint to HINTS.md, sets STATE.NEXT to the hint, clears BLOCKERS and
sets STATUS=RUNNING. A hint is a new human-driven epoch: the no-progress and
per-family guards are reset. The command does not run Pi.
"""
from __future__ import annotations

import shutil
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    HINT_COLUMNS,
    TableError,
    norm_header,
    read_state,
    read_table,
    replace_first_table,
    render_table,
    write_text_atomic,
)
from family_guard import reset as reset_family  # noqa: E402
from progress_guard import reset as reset_progress  # noqa: E402
from state_set import set_field  # noqa: E402
from validate import load as load_campaign  # noqa: E402


def backup(campaign: Path, paths: list[Path]) -> None:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target_dir = campaign / "logs" / "state-backup" / f"{stamp}-hint"
    target_dir.mkdir(parents=True, exist_ok=True)
    for path in paths:
        if path.exists():
            shutil.copy2(path, target_dir / path.name)


def append_hint(campaign: Path, timestamp: str, phase: str, text: str) -> None:
    path = campaign / "HINTS.md"
    if not path.exists():
        write_text_atomic(
            path,
            "# HINTS\n\n" + render_table(HINT_COLUMNS, [[timestamp, phase, text]]) + "\n",
        )
        return
    header, rows = read_table(path)
    if norm_header(header) != norm_header(HINT_COLUMNS):
        raise TableError(f"HINTS.md: encabezado inesperado {header}")
    rows.append([timestamp, phase, text])
    replace_first_table(path, header, rows)


def main() -> int:
    if len(sys.argv) < 3:
        print("uso: hint.py <campaña> <texto de la pista>", file=sys.stderr)
        return 2
    campaign = Path(sys.argv[1]).resolve()
    text = " ".join(sys.argv[2:]).strip()
    if not text:
        print("ERROR: la pista está vacía", file=sys.stderr)
        return 2
    if not campaign.is_dir():
        print(f"ERROR: no existe la carpeta {campaign}", file=sys.stderr)
        return 2
    state_path = campaign / "STATE.md"
    if not state_path.exists():
        print(f"ERROR: no existe {state_path}", file=sys.stderr)
        return 1

    state = read_state(state_path)
    status = str(state.get("STATUS", "")).upper()
    if status.startswith("DONE"):
        print("ERROR: la campaña está DONE; una caja cerrada se reexplota en una carpeta nueva.", file=sys.stderr)
        return 1

    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    phase = state.get("PHASE") or "—"
    one_line = " ".join(text.split())
    hints_path = campaign / "HINTS.md"
    backup(campaign, [state_path, hints_path])
    try:
        append_hint(campaign, timestamp, phase, text)
    except TableError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    set_field(state_path, "NEXT", f"PISTA DEL HUMANO ({timestamp}): {one_line}")
    set_field(state_path, "BLOCKERS", "ninguno")
    set_field(state_path, "STATUS", "RUNNING")
    try:
        reset_progress(campaign)
        reset_family(campaign)
    except OSError as exc:
        print(f"AVISO: no se pudieron reiniciar los guards de presupuesto: {exc}", file=sys.stderr)

    result = load_campaign(campaign)
    print(f"PISTA REGISTRADA: {campaign.name} ({phase}) -> STATUS RUNNING")
    if result["errors"]:
        print("AVISO: la campaña tiene errores de validación; corregilos antes de relanzar:", file=sys.stderr)
        for error in result["errors"]:
            print(f"  - {error}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
