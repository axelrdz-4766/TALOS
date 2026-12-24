#!/usr/bin/env python3
"""Set a top-level `KEY: value` field in STATE.md, preserving the rest."""
from __future__ import annotations

import re
import sys
from pathlib import Path

from campaign_lib import write_text_atomic


def set_field(path: Path, key: str, value: str) -> None:
    """Set a top-level `KEY: value` field in a STATE.md file, preserving the rest."""
    if not path.exists():
        raise FileNotFoundError(f"no existe {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    pattern = re.compile(rf"^{re.escape(key)}\s*:")
    replaced = False
    out: list[str] = []
    for line in lines:
        if pattern.match(line):
            out.append(f"{key}: {value}")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        # Insert before the first section header ("## ..."), else at the end.
        insert_at = next((i for i, line in enumerate(out) if line.startswith("##")), len(out))
        out.insert(insert_at, f"{key}: {value}")
    write_text_atomic(path, "\n".join(out) + "\n")


def main() -> int:
    if len(sys.argv) < 4:
        print("uso: state_set.py <campaign-dir> <KEY> <value>", file=sys.stderr)
        return 2
    campaign = Path(sys.argv[1])
    key = sys.argv[2]
    value = " ".join(sys.argv[3:])
    path = campaign / "STATE.md"
    if not path.exists():
        print(f"no existe {path}", file=sys.stderr)
        return 1
    set_field(path, key, value)
    return 0


if __name__ == "__main__":
    sys.exit(main())
