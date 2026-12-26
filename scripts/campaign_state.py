#!/usr/bin/env python3
"""Safe writer for the campaign graph (FACTS.md / INTENTS.md / DEADENDS.md / STATE.md).

The agent should use this CLI instead of rewriting markdown tables by hand. It
escapes cells, allocates IDs, keeps backups, writes atomically and validates the
campaign after the edit (rolling back on any validation error).

Usage (from the campaign directory, or with --campaign):
    campaign_state.py fact add --tag VERIFIED --hecho TEXT --artefacto PATH \
        [--comando CMD] [--ts TS] --padre I-001
    campaign_state.py intent add --sources "F-001, F-002" --accion TEXT \
        --cmd CMD --effect EFFECT --gate no --alineacion TEXT --familia FAMILY
    campaign_state.py intent done I-001
    campaign_state.py intent drop I-001
    campaign_state.py deadend add --primitiva TEXT --motivo TEXT --fase F4 \
        [--params-hash HASH] [--fecha TS] --cambio TEXT --familia FAMILY
    campaign_state.py state set KEY VALUE...

There is one OPEN intent at a time. New facts must hang from that OPEN intent;
a DONE intent needs at least one child fact. Historical facts and closed
intents are never rewritten (see logs/state-manifest.json).
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    LEGACY_DEADEND_COLUMNS,
    LEGACY_INTENT_COLUMNS,
    TableError,
    norm_header,
    read_table,
    replace_first_table,
    write_text_atomic,
)
from close_check import check as close_check_check  # noqa: E402
from state_integrity import load_manifest  # noqa: E402
from state_set import set_field  # noqa: E402
from validate import load as load_campaign  # noqa: E402

NORMAL_FACT_TAGS = {"VERIFIED", "FAILED", "PROVISIONAL"}
FASE_RE = re.compile(r"^F\d+$")
FACT_ID_ONLY_RE = re.compile(r"^F-\d+$")


class StateError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def next_id(rows: list[list[str]], prefix: str, manifest_ids: list[str]) -> str:
    pattern = re.compile(rf"^{re.escape(prefix)}-(\d+)$")
    numbers: list[int] = []
    for row in rows:
        match = pattern.match(row[0] if row else "")
        if match:
            numbers.append(int(match.group(1)))
    for item in manifest_ids:
        match = pattern.match(item)
        if match:
            numbers.append(int(match.group(1)))
    return f"{prefix}-{max(numbers, default=0) + 1:03d}"


def check_header(header: list[str], expected: list[str], name: str) -> None:
    if norm_header(header) != norm_header(expected):
        raise StateError(f"{name}: encabezado inválido {header}; esperado {expected}")


def check_intent_header(header: list[str]) -> None:
    if norm_header(header) == norm_header(INTENT_COLUMNS):
        return
    if norm_header(header) == norm_header(LEGACY_INTENT_COLUMNS):
        raise StateError(
            "INTENTS.md está en SCHEMA 2 (sin columna familia); ejecutá scripts/migrate_campaign.py"
        )
    raise StateError(f"INTENTS.md: encabezado inválido {header}; esperado {INTENT_COLUMNS}")


def check_deadend_header(header: list[str]) -> None:
    if norm_header(header) == norm_header(DEADEND_COLUMNS):
        return
    if norm_header(header) == norm_header(LEGACY_DEADEND_COLUMNS):
        raise StateError(
            "DEADENDS.md está en SCHEMA 2 (sin columna familia); ejecutá scripts/migrate_campaign.py"
        )
    raise StateError(f"DEADENDS.md: encabezado inválido {header}; esperado {DEADEND_COLUMNS}")


def backup(campaign: Path, path: Path) -> Path:
    backup_dir = campaign / "logs" / "state-backup" / f"{datetime.now():%Y%m%d-%H%M%S}-{os.getpid()}"
    backup_dir.mkdir(parents=True, exist_ok=True)
    target = backup_dir / path.name
    shutil.copy2(path, target)
    return target


def validate_or_raise(campaign: Path, rollback: list[tuple[Path, str]]) -> None:
    result = load_campaign(campaign)
    if result["errors"]:
        for path, original in rollback:
            write_text_atomic(path, original)
        detail = "\n".join(f"  - {error}" for error in result["errors"])
        raise StateError("la validación falló; se restauró el archivo original:\n" + detail)


def commit_table(
    campaign: Path,
    filename: str,
    expected: list[str],
    mutate,
) -> str:
    path = campaign / filename
    original = path.read_text(encoding="utf-8")
    header, rows = read_table(path)
    check_header(header, expected, filename)
    result = mutate(rows)
    backup(campaign, path)
    replace_first_table(path, header, result)
    validate_or_raise(campaign, [(path, original)])
    return filename


def fact_add(args, campaign: Path) -> str:
    if args.tag not in NORMAL_FACT_TAGS:
        raise StateError(
            "tags permitidos: VERIFIED | FAILED | PROVISIONAL (los GATE_* los crea approve_gate.py)"
        )
    fact_header, fact_rows = read_table(campaign / "FACTS.md")
    check_header(fact_header, FACT_COLUMNS, "FACTS.md")
    intent_header, intent_rows = read_table(campaign / "INTENTS.md")
    check_intent_header(intent_header)

    parent = args.padre.strip()
    if not parent or parent in {"—", "-"}:
        raise StateError("fact add exige --padre I-### (el hecho cuelga de la intención que lo produjo)")
    parent_row = next((row for row in intent_rows if row[0] == parent), None)
    if parent_row is None:
        raise StateError(f"no existe la intención padre {parent}")
    if parent_row[1] != "OPEN":
        raise StateError(
            f"{parent} está {parent_row[1]}; los hechos nuevos deben colgar de la intención OPEN"
        )

    manifest = load_manifest(campaign)
    known = list(manifest.get("facts", {}).keys()) if manifest else []
    new_id = next_id(fact_rows, "F", known)
    row = [
        new_id,
        args.tag,
        args.hecho,
        args.comando or "—",
        args.artefacto,
        args.ts or now_iso(),
        parent,
    ]

    def mutate(rows: list[list[str]]) -> list[list[str]]:
        return rows + [row]

    commit_table(campaign, "FACTS.md", FACT_COLUMNS, mutate)
    return new_id


def intent_add(args, campaign: Path) -> str:
    header, rows = read_table(campaign / "INTENTS.md")
    check_intent_header(header)
    open_rows = [row[0] for row in rows if len(row) > 1 and row[1] == "OPEN"]
    if open_rows:
        raise StateError("ya hay una intención OPEN: " + ", ".join(open_rows) + " (regla: una por iteración)")
    manifest = load_manifest(campaign)
    known = list(manifest.get("intents", {}).keys()) if manifest else []
    new_id = next_id(rows, "I", known)
    row = [
        new_id,
        "OPEN",
        args.sources,
        args.accion,
        args.cmd,
        args.effect,
        args.gate,
        args.alineacion,
        args.creada or now_iso(),
        args.familia,
    ]

    def mutate(current: list[list[str]]) -> list[list[str]]:
        return current + [row]

    commit_table(campaign, "INTENTS.md", INTENT_COLUMNS, mutate)
    return new_id


def close_intent(args, campaign: Path, new_state: str) -> str:
    path = campaign / "INTENTS.md"
    original = path.read_text(encoding="utf-8")
    header, rows = read_table(path)
    check_intent_header(header)
    row = next((item for item in rows if item[0] == args.intent), None)
    if row is None:
        raise StateError(f"no existe la intención {args.intent}")
    if row[1] != "OPEN":
        raise StateError(f"{args.intent} está {row[1]}; solo se cierra una intención OPEN")

    if new_state == "DONE":
        fact_header, fact_rows = read_table(campaign / "FACTS.md")
        check_header(fact_header, FACT_COLUMNS, "FACTS.md")
        if not any(len(fact) > 6 and fact[6] == args.intent for fact in fact_rows):
            raise StateError(
                f"{args.intent} no tiene hecho hijo; agregá uno con `fact add --padre {args.intent}` "
                "antes de cerrar DONE"
            )
    row[1] = new_state
    backup(campaign, path)
    replace_first_table(path, header, rows)
    validate_or_raise(campaign, [(path, original)])
    return row[0]


def deadend_add(args, campaign: Path) -> str:
    header, rows = read_table(campaign / "DEADENDS.md")
    check_deadend_header(header)
    fase = str(args.fase or "").strip().upper()
    if not FASE_RE.match(fase):
        raise StateError(
            "deadend --fase debe ser F<n> (p. ej. F2, F6), no un ID de hecho"
        )
    primitiva = str(args.primitiva or "").strip()
    if (
        not primitiva
        or primitiva in {"—", "-"}
        or FACT_ID_ONLY_RE.match(primitiva)
    ):
        raise StateError(
            "deadend --primitiva debe describir la primitiva, no estar vacía ni ser solo F-###"
        )
    cambio = str(args.cambio or "").strip()
    if not cambio or FACT_ID_ONLY_RE.match(cambio):
        raise StateError(
            "deadend --cambio debe describir qué información cambia, no un F-###"
        )
    new_id = next_id(rows, "D", [])
    row = [
        new_id,
        primitiva,
        args.params_hash or "—",
        args.motivo,
        fase,
        args.fecha or now_iso(),
        cambio,
        args.familia,
    ]

    def mutate(current: list[list[str]]) -> list[list[str]]:
        return current + [row]

    commit_table(campaign, "DEADENDS.md", DEADEND_COLUMNS, mutate)
    return new_id


def state_set(args, campaign: Path) -> str:
    path = campaign / "STATE.md"
    if not path.exists():
        raise StateError(f"no existe {path}")
    value = " ".join(args.value).strip()
    if args.key.upper() == "STATUS" and value.upper().startswith("DONE"):
        doc_errors = close_check_check(campaign, require_closed_status=False)
        if doc_errors:
            raise StateError(
                "cierre documental incompleto antes de STATUS DONE:\n"
                + "\n".join(f"  - {error}" for error in doc_errors)
            )
    original = path.read_text(encoding="utf-8")
    backup(campaign, path)
    set_field(path, args.key, value)
    validate_or_raise(campaign, [(path, original)])
    return args.key


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="TALOS safe campaign state writer")
    ap.add_argument("--campaign", default=".", help="campaign directory (default: cwd)")
    top = ap.add_subparsers(dest="area", required=True)

    fact = top.add_parser("fact", help="add a fact")
    fact_sub = fact.add_subparsers(dest="fact_action", required=True)
    fadd = fact_sub.add_parser("add")
    fadd.add_argument("--tag", required=True, choices=sorted(NORMAL_FACT_TAGS))
    fadd.add_argument("--hecho", required=True)
    fadd.add_argument("--artefacto", required=True)
    fadd.add_argument("--comando", default="—")
    fadd.add_argument("--ts", default="")
    fadd.add_argument("--padre", required=True)

    intent = top.add_parser("intent", help="add/close an intent")
    intent_sub = intent.add_subparsers(dest="intent_action", required=True)
    iadd = intent_sub.add_parser("add")
    iadd.add_argument("--sources", required=True)
    iadd.add_argument("--accion", required=True)
    iadd.add_argument("--cmd", required=True)
    iadd.add_argument("--effect", required=True)
    iadd.add_argument("--gate", default="no")
    iadd.add_argument("--alineacion", required=True)
    iadd.add_argument("--creada", default="")
    iadd.add_argument("--familia", required=True)
    for name in ("done", "close", "drop"):
        close = intent_sub.add_parser(name)
        close.add_argument("intent")

    deadend = top.add_parser("deadend", help="add a dead end")
    deadend_sub = deadend.add_subparsers(dest="deadend_action", required=True)
    dadd = deadend_sub.add_parser("add")
    dadd.add_argument("--primitiva", required=True)
    dadd.add_argument("--params-hash", default="")
    dadd.add_argument("--motivo", required=True)
    dadd.add_argument("--fase", required=True)
    dadd.add_argument("--fecha", default="")
    dadd.add_argument("--cambio", required=True)
    dadd.add_argument("--familia", required=True)

    state = top.add_parser("state", help="set a top-level STATE field")
    state_sub = state.add_subparsers(dest="state_action", required=True)
    sset = state_sub.add_parser("set")
    sset.add_argument("key")
    sset.add_argument("value", nargs="+")

    return ap


def main() -> int:
    args = build_parser().parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"ERROR: no existe la carpeta {campaign}", file=sys.stderr)
        return 2
    try:
        if args.area == "fact":
            print(fact_add(args, campaign))
        elif args.area == "intent" and args.intent_action == "add":
            print(intent_add(args, campaign))
        elif args.area == "intent" and args.intent_action in {"done", "close"}:
            print(close_intent(args, campaign, "DONE"))
        elif args.area == "intent" and args.intent_action == "drop":
            print(close_intent(args, campaign, "DROPPED"))
        elif args.area == "deadend":
            print(deadend_add(args, campaign))
        elif args.area == "state":
            print(state_set(args, campaign))
        else:
            raise StateError("comando no reconocido")
    except (StateError, TableError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
