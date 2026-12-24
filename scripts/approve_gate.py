#!/usr/bin/env python3
"""Approve a pending gate: write a GATE_APROBADO fact and unlock the intent.

uso:
  approve_gate.py <campaign-dir> <I-###> "<alcance>" "<rollback>" [--auto]

The fact gets the next F-GATE-### id. The intent's gate cell becomes
`APROBADO:F-GATE-###`. Re-run run.sh afterwards. `--auto` records that the
approval came from YOLO mode instead of a human.
"""
from __future__ import annotations

import re
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import FACT_COLUMNS, INTENT_COLUMNS, LEGACY_INTENT_COLUMNS, norm_header, read_table, replace_first_table  # noqa: E402


def main() -> int:
    if len(sys.argv) < 5:
        print('uso: approve_gate.py <campaign-dir> <I-###> "<alcance>" "<rollback>"', file=sys.stderr)
        return 2
    campaign = Path(sys.argv[1])
    iid = sys.argv[2]
    scope = sys.argv[3]
    rollback = sys.argv[4]
    auto = len(sys.argv) > 5 and sys.argv[5] == "--auto"

    fpath = campaign / "FACTS.md"
    ipath = campaign / "INTENTS.md"
    fheader, frows = read_table(fpath)
    iheader, irows = read_table(ipath)
    intent_ok = norm_header(iheader) in (
        norm_header(INTENT_COLUMNS),
        norm_header(LEGACY_INTENT_COLUMNS),
    )
    if fheader != FACT_COLUMNS or not intent_ok:
        print("esquema inesperado; ejecuta migrate_campaign.py", file=sys.stderr)
        return 1

    target = next((r for r in irows if len(r) > 0 and r[0].strip() == iid), None)
    if target is None:
        print(f"no existe la intención {iid}", file=sys.stderr)
        return 1
    gate = target[6].strip()
    if not gate.upper().startswith("PENDIENTE"):
        print(f"{iid}: gate actual '{gate}' no está pendiente", file=sys.stderr)
        return 1

    numbers = []
    for r in frows:
        if r and r[0].strip().upper().startswith("F-GATE-"):
            m = re.search(r"(\d+)$", r[0].strip())
            if m:
                numbers.append(int(m.group(1)))
    new_id = f"F-GATE-{max(numbers, default=0) + 1:03d}"
    ts = datetime.now().astimezone().isoformat(timespec="seconds")
    if auto:
        hecho = f"clase: {scope} | rollback: {rollback} | aprobada automáticamente (YOLO)"
        comando = "aprobación automática YOLO"
    else:
        hecho = f"clase: {scope} | rollback: {rollback} | aprobada por humano"
        comando = "aprobación humana"
    frows.append([new_id, "GATE_APROBADO", hecho, comando, "STATE.md", ts, iid])
    target[6] = f"APROBADO:{new_id}"

    replace_first_table(fpath, fheader, frows)
    replace_first_table(ipath, iheader, irows)
    print(f"GATE APROBADO {new_id} para {iid}. Vuelve a lanzar run.sh.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
