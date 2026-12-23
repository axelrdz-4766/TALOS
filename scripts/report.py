#!/usr/bin/env python3
"""Aggregate campaign metrics into a markdown table.

Usage:
    report.py <campaigns-dir> [--out FILE]

Reads FACTS.md / INTENTS.md / STATE.md through the same parser as the
validator. It does not print credentials, flags or artifact contents.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate import load, stats  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("campaigns_dir")
    ap.add_argument("--out")
    args = ap.parse_args()
    root = Path(args.campaigns_dir).resolve()
    boxes = []
    for child in sorted(root.iterdir()):
        if child.name.startswith("_"):
            continue
        if not child.is_dir():
            continue
        if not (child / "FACTS.md").exists() or not (child / "STATE.md").exists():
            continue
        result = load(child)
        st = stats(result)
        st["box"] = child.name
        st["errors"] = len(result["errors"])
        boxes.append(st)

    lines = [
        "# Campaign report",
        "",
        "| caja | estado | fase | hechos VERIFIED | hechos totales | intents DONE | intents DROPPED | OPEN | errores de esquema |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for b in boxes:
        lines.append(
            f"| {b['box']} | {b['status']} | {b['phase']} | {b['facts_verified']} | "
            f"{b['facts_total']} | {b['intents_done']} | {b['intents_dropped']} | "
            f"{b['intents_open']} | {b['errors']} |"
        )
    solved = sum(1 for b in boxes if b["status"].upper().startswith("DONE"))
    lines += [
        "",
        f"Cajas: {len(boxes)} · resueltas (STATUS DONE): {solved}",
        "",
    ]
    text = "\n".join(lines)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"escrito {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
