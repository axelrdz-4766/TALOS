#!/usr/bin/env python3
"""Safe writer for the recon ledger (ASSETS.md and HYPOTHESES.md).

The agent should use this CLI instead of rewriting tables by hand. It
allocates IDs, escapes cells, backs up modified files, writes atomically and
validates the whole campaign after the edit (rolling back on error).

Usage:
    recon_state.py [--campaign DIR] asset add --tipo TYPE --valor VALUE \
        --origen ORIGIN --evidencia PATH --hechos F-001 [--padre A-001] \
        [--cobertura SIN_PROBAR]
    recon_state.py [--campaign DIR] asset set A-001 [--cobertura CUBIERTO] \
        [--hechos F-001,F-002] [--evidencia PATH] [--origen ORIGIN]
    recon_state.py [--campaign DIR] hyp add --activos A-001 --fuentes F-001 \
        --hipotesis TEXT --prediccion TEXT [--prioridad 1] [--estado NUEVA]
    recon_state.py [--campaign DIR] hyp set H-001 [--estado EN_PRUEBA] \
        [--prioridad 2] [--activos A-001] [--fuentes F-001]

If a campaign predates the ledger, the missing templates are copied on first
use. Existing campaigns without ASSETS.md/HYPOTHESES.md remain valid.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    ASSET_COVERAGE,
    ASSET_TYPES,
    HYPOTHESIS_COLUMNS,
    LEGACY_ASSET_COLUMNS,
    TableError,
    norm_header,
    read_table,
    replace_first_table,
)
from campaign_state import (  # noqa: E402
    StateError,
    backup,
    check_header,
    next_id,
    validate_or_raise,
)

TEMPLATES = Path(__file__).resolve().parent.parent / "framework" / "templates"


def ensure_files(campaign: Path) -> None:
    for name in ("ASSETS.md", "HYPOTHESES.md"):
        path = campaign / name
        if path.exists():
            continue
        source = TEMPLATES / name
        if not source.exists():
            raise StateError(f"falta la plantilla {source}")
        shutil.copy2(source, path)


def commit_table(campaign: Path, filename: str, expected: list[str], mutate) -> str:
    ensure_files(campaign)
    path = campaign / filename
    original = path.read_text(encoding="utf-8")
    header, rows = read_table(path)
    if filename == "ASSETS.md" and norm_header(header) == norm_header(LEGACY_ASSET_COLUMNS):
        header = list(ASSET_COLUMNS)
        rows = [row + ["—"] for row in rows]
    check_header(header, expected, filename)
    result = mutate(rows)
    backup(campaign, path)
    replace_first_table(path, header, result)
    validate_or_raise(campaign, [(path, original)])
    return filename


def asset_add(args, campaign: Path) -> str:
    header, rows = read_table(campaign / "ASSETS.md") if (campaign / "ASSETS.md").exists() else ([], [])
    new_id = next_id(rows, "A", [])
    parent = args.padre.strip() or "—"
    row = [
        new_id,
        args.tipo,
        args.valor,
        parent,
        args.origen,
        args.evidencia,
        args.cobertura,
        args.hechos,
        args.motivo.strip() or "—",
    ]

    def mutate(current: list[list[str]]) -> list[list[str]]:
        return current + [row]

    commit_table(campaign, "ASSETS.md", ASSET_COLUMNS, mutate)
    return new_id


def asset_set(args, campaign: Path) -> str:
    path = campaign / "ASSETS.md"
    if not path.exists():
        raise StateError("ASSETS.md no existe; agregá un activo primero")
    header, rows = read_table(path)

    def mutate(current: list[list[str]]) -> list[list[str]]:
        row = next((item for item in current if item and item[0] == args.asset), None)
        if row is None:
            raise StateError(f"no existe el activo {args.asset}")
        changed = False
        for index, value in (
            (1, args.tipo),
            (2, args.valor),
            (3, args.padre),
            (4, args.origen),
            (5, args.evidencia),
            (6, args.cobertura),
            (7, args.hechos),
            (8, args.motivo),
        ):
            if value is not None:
                row[index] = value.strip() if value.strip() else ("—" if index in {3, 8} else value)
                changed = True
        if not changed:
            raise StateError("asset set: no indicaste ningún campo para cambiar")
        return current

    commit_table(campaign, "ASSETS.md", ASSET_COLUMNS, mutate)
    return args.asset


def hypothesis_add(args, campaign: Path) -> str:
    header, rows = read_table(campaign / "HYPOTHESES.md") if (campaign / "HYPOTHESES.md").exists() else ([], [])
    if header:
        check_header(header, HYPOTHESIS_COLUMNS, "HYPOTHESES.md")
    new_id = next_id(rows, "H", [])
    row = [
        new_id,
        args.activos,
        args.fuentes,
        args.hipotesis,
        args.prediccion,
        str(args.prioridad),
        args.estado.strip().upper(),
    ]

    def mutate(current: list[list[str]]) -> list[list[str]]:
        return current + [row]

    commit_table(campaign, "HYPOTHESES.md", HYPOTHESIS_COLUMNS, mutate)
    return new_id


def hypothesis_set(args, campaign: Path) -> str:
    path = campaign / "HYPOTHESES.md"
    if not path.exists():
        raise StateError("HYPOTHESES.md no existe; agregá una hipótesis primero")
    header, rows = read_table(path)
    check_header(header, HYPOTHESIS_COLUMNS, "HYPOTHESES.md")

    def mutate(current: list[list[str]]) -> list[list[str]]:
        row = next((item for item in current if item and item[0] == args.hypothesis), None)
        if row is None:
            raise StateError(f"no existe la hipótesis {args.hypothesis}")
        changed = False
        for index, value in (
            (1, args.activos),
            (2, args.fuentes),
            (3, args.hipotesis),
            (4, args.prediccion),
            (5, None if args.prioridad is None else str(args.prioridad)),
            (6, None if args.estado is None else args.estado.strip().upper()),
        ):
            if value is not None:
                row[index] = value
                changed = True
        if not changed:
            raise StateError("hyp set: no indicaste ningún campo para cambiar")
        return current

    commit_table(campaign, "HYPOTHESES.md", HYPOTHESIS_COLUMNS, mutate)
    return args.hypothesis


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="TALOS safe recon ledger writer")
    ap.add_argument("--campaign", default=".", help="campaign directory (default: cwd)")
    top = ap.add_subparsers(dest="area", required=True)

    asset = top.add_parser("asset", help="manage ASSETS.md rows")
    asset_sub = asset.add_subparsers(dest="asset_action", required=True)
    aadd = asset_sub.add_parser("add")
    aadd.add_argument("--tipo", required=True, choices=sorted(ASSET_TYPES))
    aadd.add_argument("--valor", required=True)
    aadd.add_argument("--padre", default="—")
    aadd.add_argument("--origen", required=True)
    aadd.add_argument("--evidencia", required=True)
    aadd.add_argument("--cobertura", default="SIN_PROBAR", choices=sorted(ASSET_COVERAGE))
    aadd.add_argument("--hechos", required=True)
    aadd.add_argument("--motivo", default="—", help="por qué queda pendiente (SIN_PROBAR/EN_CURSO)")
    aset = asset_sub.add_parser("set")
    aset.add_argument("asset")
    aset.add_argument("--tipo", choices=sorted(ASSET_TYPES))
    aset.add_argument("--valor")
    aset.add_argument("--padre")
    aset.add_argument("--origen")
    aset.add_argument("--evidencia")
    aset.add_argument("--cobertura", choices=sorted(ASSET_COVERAGE))
    aset.add_argument("--hechos")
    aset.add_argument("--motivo")

    hyp = top.add_parser("hyp", help="manage HYPOTHESES.md rows")
    hyp_sub = hyp.add_subparsers(dest="hyp_action", required=True)
    hadd = hyp_sub.add_parser("add")
    hadd.add_argument("--activos", required=True)
    hadd.add_argument("--fuentes", required=True)
    hadd.add_argument("--hipotesis", required=True)
    hadd.add_argument("--prediccion", required=True)
    hadd.add_argument("--prioridad", type=int, default=0)
    hadd.add_argument("--estado", default="NUEVA")
    hset = hyp_sub.add_parser("set")
    hset.add_argument("hypothesis")
    hset.add_argument("--activos")
    hset.add_argument("--fuentes")
    hset.add_argument("--hipotesis")
    hset.add_argument("--prediccion")
    hset.add_argument("--prioridad", type=int)
    hset.add_argument("--estado")

    return ap


def main() -> int:
    args = build_parser().parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"ERROR: no existe la carpeta {campaign}", file=sys.stderr)
        return 2
    try:
        if args.area == "asset" and args.asset_action == "add":
            print(asset_add(args, campaign))
        elif args.area == "asset" and args.asset_action == "set":
            print(asset_set(args, campaign))
        elif args.area == "hyp" and args.hyp_action == "add":
            print(hypothesis_add(args, campaign))
        elif args.area == "hyp" and args.hyp_action == "set":
            print(hypothesis_set(args, campaign))
        else:
            raise StateError("comando no reconocido")
    except (StateError, TableError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
