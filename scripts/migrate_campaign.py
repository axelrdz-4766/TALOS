#!/usr/bin/env python3
"""Migrate a legacy campaign to SCHEMA 3.

Converts bullet-style FACTS/INTENTS, the old 8/9-column INTENTS table, and the
old 6/7-column DEADENDS table to the canonical schema with the `familia`
column. It also escapes stray pipes and adds/updates the SCHEMA marker.

Usage:
    migrate_campaign.py <campaign-dir> [--dry-run]

It does not fabricate missing history: unknown columns become `—`. Run it from
a copy or after git init if you want to review the diff.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    find_first_table,
    is_separator,
    parse_table_block,
    render_table,
    split_md_row,
)


def _fix_rows(rows: list[list[str]], expected: int, join_from: int, join_to: int) -> list[list[str]]:
    """Fix rows with extra cells by joining the middle slice."""
    fixed = []
    for cells in rows:
        if len(cells) > expected:
            cells = cells[:join_from] + [" | ".join(cells[join_from:join_to])] + cells[join_to:]
        if len(cells) < expected:
            cells = cells + ["—"] * (expected - len(cells))
        fixed.append(cells[:expected])
    return fixed


def migrate_facts(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    span = find_first_table(text)
    changed = False
    if span is not None:
        header, rows = parse_table_block(lines[span[0] : span[1]])
        if header == FACT_COLUMNS and all(len(r) == len(FACT_COLUMNS) for r in rows):
            return False
        rows = _fix_rows(rows, len(FACT_COLUMNS), 2, -4)
        out = lines[: span[0]] + render_table(FACT_COLUMNS, rows).splitlines() + lines[span[1] :]
        changed = True
    else:
        bullet_idx = [i for i, l in enumerate(lines) if re.match(r"^\s*-\s+F-", l)]
        if not bullet_idx:
            raise SystemExit(f"{path}: no se encontró tabla ni bullets de FACTS")
        rows = []
        for i in bullet_idx:
            raw = re.sub(r"^\s*-\s*", "", lines[i]).strip()
            cells = split_md_row(raw)
            if len(cells) == 5:
                fid, tag, hecho, artefacto, ts = cells
                artefacto = re.sub(r"^artefacto:\s*", "", artefacto)
                rows.append([fid, tag, hecho, "—", artefacto, ts, "—"])
            else:
                fid, tag = cells[0], cells[1]
                ts = cells[-1]
                hecho = " | ".join(cells[2:-1])
                rows.append([fid, tag, hecho, "—", "—", ts, "—"])
        prefix = [l for l in lines[: bullet_idx[0]]]
        while prefix and not prefix[-1].strip():
            prefix.pop()
        out = prefix + [""] + render_table(FACT_COLUMNS, rows).splitlines()
        changed = True
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return changed


def migrate_intents(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    span = find_first_table(text)
    changed = False
    if span is not None:
        header, rows = parse_table_block(lines[span[0] : span[1]])
        if header == INTENT_COLUMNS and all(len(r) == len(INTENT_COLUMNS) for r in rows):
            return False
        new_rows = []
        for cells in rows:
            if len(cells) == 8:
                # old: ID estado sources accion cmd expected alineacion creada
                iid, estado, sources, accion, cmd, expected, alineacion, creada = cells
                new_rows.append([iid, estado, sources, accion, cmd, expected, "no", alineacion, creada, "sin-familia"])
            elif len(cells) == 9:
                new_rows.append(cells + ["sin-familia"])
            elif len(cells) == 10:
                new_rows.append(cells)
            else:
                new_rows.append((cells + ["—"] * 10)[:10])
        out = lines[: span[0]] + render_table(INTENT_COLUMNS, new_rows).splitlines() + lines[span[1] :]
        changed = True
    else:
        bullet_idx = [i for i, l in enumerate(lines) if re.match(r"^\s*-\s+I-", l)]
        if not bullet_idx:
            raise SystemExit(f"{path}: no se encontró tabla ni bullets de INTENTS")
        new_rows = []
        for i in bullet_idx:
            raw = re.sub(r"^\s*-\s*", "", lines[i]).strip()
            cells = split_md_row(raw)
            iid, estado = cells[0], cells[1]
            accion = cells[2] if len(cells) > 2 else "—"
            rest = cells[3:]
            sources = "—"
            effect = "—"
            gate = "no"
            for part in rest:
                stripped = part.strip()
                if stripped.upper().startswith("SOURCES:"):
                    sources = stripped.split(":", 1)[1].strip()
                elif stripped.lower().startswith("gate:"):
                    value = stripped.split(":", 1)[1].strip()
                    gate = f"APROBADO:{value}" if value.startswith("F-") else (value or "no")
                elif stripped.lower().startswith(("hecho:", "motivo:")):
                    effect = stripped.split(":", 1)[1].strip()
                elif effect == "—" and stripped:
                    effect = stripped
            new_rows.append([iid, estado, sources, accion, "—", effect, gate, "—", "—", "sin-familia"])
        prefix = list(lines[: bullet_idx[0]])
        while prefix and not prefix[-1].strip():
            prefix.pop()
        out = prefix + [""] + render_table(INTENT_COLUMNS, new_rows).splitlines()
        changed = True
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return changed


def migrate_deadends(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    span = find_first_table(text)
    if span is None:
        return False
    header, rows = parse_table_block(lines[span[0] : span[1]])
    if header == DEADEND_COLUMNS and all(len(r) == len(DEADEND_COLUMNS) for r in rows):
        return False
    new_rows = []
    for cells in rows:
        if len(cells) == 6:
            # old: ID vector motivo fase fecha cambio
            iid, vector, motivo, fase, fecha, cambio = cells
            new_rows.append([iid, vector, "—", motivo, fase, fecha, cambio, "sin-familia"])
        elif len(cells) == 4:
            # malformed legacy row: ID | primitiva | motivo | cambio
            new_rows.append([cells[0], cells[1], "—", cells[2], "—", "—", cells[3], "sin-familia"])
        elif len(cells) == 7:
            new_rows.append(cells + ["sin-familia"])
        elif len(cells) == 8:
            new_rows.append(cells)
        else:
            new_rows.append((cells + ["—"] * 8)[:8])
    out = lines[: span[0]] + render_table(DEADEND_COLUMNS, new_rows).splitlines() + lines[span[1] :]
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return True


def ensure_schema(path: Path) -> bool:
    if not path.exists():
        return False
    text = path.read_text(encoding="utf-8")
    if re.search(r"^SCHEMA:\s*3\s*$", text, re.M):
        return False
    if re.search(r"^SCHEMA:\s*2\s*$", text, re.M):
        text = re.sub(r"^SCHEMA:\s*2\s*$", "SCHEMA: 3", text, count=1, flags=re.M)
        path.write_text(text, encoding="utf-8")
        return True
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("TARGET:"):
            lines.insert(i + 1, "SCHEMA: 3")
            break
    else:
        lines.insert(0, "SCHEMA: 3")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("campaign")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 1
    if args.dry_run:
        print(f"dry-run: se migraría {campaign}")
        return 0
    actions = []
    for name, func in (
        ("FACTS.md", migrate_facts),
        ("INTENTS.md", migrate_intents),
        ("DEADENDS.md", migrate_deadends),
        ("STATE.md", ensure_schema),
    ):
        p = campaign / name
        if not p.exists():
            print(f"AVISO: falta {name}")
            continue
        try:
            if func(p):
                actions.append(name)
        except SystemExit as exc:
            print(str(exc), file=sys.stderr)
            return 1
    if actions:
        manifest = campaign / "logs" / "state-manifest.json"
        if manifest.exists():
            manifest.unlink()
            print("AVISO: se eliminó logs/state-manifest.json; se reconstruye en la próxima corrida")
        print(f"{campaign.name}: migrado -> {', '.join(actions)}")
    else:
        print(f"{campaign.name}: ya estaba en SCHEMA 3")
    return 0


if __name__ == "__main__":
    sys.exit(main())
