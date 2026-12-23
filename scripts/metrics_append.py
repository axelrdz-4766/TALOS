#!/usr/bin/env python3
"""Append a row to the first (iteration) table of metrics.md."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import METRIC_COLUMNS, read_table, replace_first_table  # noqa: E402


def main() -> int:
    if len(sys.argv) != 1 + len(METRIC_COLUMNS):
        print(
            "uso: metrics_append.py <campaign-dir> " + " ".join(METRIC_COLUMNS),
            file=sys.stderr,
        )
        return 2
    campaign = Path(sys.argv[1])
    path = campaign / "metrics.md"
    header, rows = read_table(path)
    if header != METRIC_COLUMNS:
        print(f"metrics.md: encabezado inesperado {header}", file=sys.stderr)
        return 1
    rows.append(sys.argv[2:])
    replace_first_table(path, header, rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
