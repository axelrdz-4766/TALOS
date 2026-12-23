#!/usr/bin/env python3
"""Record one loop iteration in the campaign metrics table."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import METRIC_COLUMNS, read_table, replace_first_table  # noqa: E402


def main() -> int:
    if len(sys.argv) != 7:
        print(
            "uso: record_iteration.py <campaign> <iter> <before.json> <after.json> "
            "<summary.json> <rechazos>",
            file=sys.stderr,
        )
        return 2
    campaign = Path(sys.argv[1])
    it = sys.argv[2]
    before = json.loads(sys.argv[3])
    after = json.loads(sys.argv[4])
    summary = json.loads(sys.argv[5])
    rejects = sys.argv[6]

    verified_delta = int(after.get("facts_verified", 0)) - int(before.get("facts_verified", 0))
    dropped_delta = int(after.get("intents_dropped", 0)) - int(before.get("intents_dropped", 0))
    row = [
        it,
        after.get("phase", ""),
        str(after.get("intents_open", 0)),
        str(dropped_delta),
        str(verified_delta),
        str(summary.get("tool_calls", "")),
        str(rejects),
        str(round(float(summary.get("seconds", 0) or 0))),
    ]
    path = campaign / "metrics.md"
    header, rows = read_table(path)
    if header != METRIC_COLUMNS:
        print(f"metrics.md: encabezado inesperado {header}", file=sys.stderr)
        return 1
    replace_first_table(path, header, rows + [row])
    print(" | ".join(row))
    return 0


if __name__ == "__main__":
    sys.exit(main())
