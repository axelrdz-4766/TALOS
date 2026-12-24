#!/usr/bin/env python3
"""Append-only integrity manifest for FACTS.md / INTENTS.md.

The runner snapshots the last validated state before each Pi call. The
validator then refuses a campaign in which an old fact was deleted or edited,
or a closed intent was changed/reopened. New facts/intents are allowed; they
become part of the manifest after the next successful validation snapshot.

Usage:
    state_integrity.py snapshot <campaign>
    state_integrity.py ensure <campaign>
    state_integrity.py check <campaign>
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    FACT_COLUMNS,
    INTENT_COLUMNS,
    LEGACY_INTENT_COLUMNS,
    TableError,
    norm_header,
    read_table,
    write_text_atomic,
)

MANIFEST_PATH = Path("logs/state-manifest.json")


def _read_snapshot(campaign: Path) -> dict:
    fact_header, fact_rows = read_table(campaign / "FACTS.md")
    intent_header, intent_rows = read_table(campaign / "INTENTS.md")
    if norm_header(fact_header) != norm_header(FACT_COLUMNS):
        raise TableError(f"FACTS.md: encabezado inesperado {fact_header}")
    intent_headers = (norm_header(INTENT_COLUMNS), norm_header(LEGACY_INTENT_COLUMNS))
    if norm_header(intent_header) not in intent_headers:
        raise TableError(f"INTENTS.md: encabezado inesperado {intent_header}")
    return {
        "version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "facts": {row[0]: row for row in fact_rows},
        "intents": {row[0]: row for row in intent_rows},
    }


def load_manifest(campaign: Path) -> dict | None:
    path = campaign / MANIFEST_PATH
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TableError(f"logs/state-manifest.json inválido: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("facts"), dict) or not isinstance(data.get("intents"), dict):
        raise TableError("logs/state-manifest.json: estructura inválida")
    return data


def build_manifest(campaign: Path) -> dict:
    return _read_snapshot(campaign)


def snapshot(campaign: Path) -> dict:
    manifest = build_manifest(campaign)
    path = campaign / MANIFEST_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(path, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    return manifest


def compare_manifest(campaign: Path, manifest: dict | None = None) -> list[str]:
    if manifest is None:
        try:
            manifest = load_manifest(campaign)
        except TableError as exc:
            return [str(exc)]
    if manifest is None:
        return []
    try:
        _, fact_rows = read_table(campaign / "FACTS.md")
        _, intent_rows = read_table(campaign / "INTENTS.md")
    except TableError:
        # Malformed tables are already reported by validate.py.
        return []

    current_facts = {row[0]: row for row in fact_rows}
    current_intents = {row[0]: row for row in intent_rows}
    errors: list[str] = []

    for fid, old in manifest.get("facts", {}).items():
        cur = current_facts.get(fid)
        if cur is None:
            errors.append(
                f"FACTS.md: hecho histórico eliminado {fid} (los hechos son inmutables; "
                "el valor previo está en logs/state-manifest.json)"
            )
        elif cur != old:
            errors.append(
                f"FACTS.md: hecho histórico modificado {fid} (los hechos son inmutables; "
                "corregir con un hecho nuevo; el valor previo está en logs/state-manifest.json)"
            )

    for iid, old in manifest.get("intents", {}).items():
        cur = current_intents.get(iid)
        if cur is None:
            errors.append(
                f"INTENTS.md: intención histórica eliminada {iid} (el historial no se borra)"
            )
            continue
        old_state = old[1] if len(old) > 1 else ""
        if old_state in {"DONE", "DROPPED"} and cur != old:
            errors.append(
                f"INTENTS.md: intención cerrada modificada {iid} (estado {old_state}; "
                "no se revierte ni se reescribe)"
            )
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="TALOS state integrity manifest")
    ap.add_argument("action", choices=["snapshot", "ensure", "check"])
    ap.add_argument("campaign")
    args = ap.parse_args()

    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2

    if args.action == "snapshot":
        try:
            snapshot(campaign)
        except TableError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print("SNAPSHOT")
        return 0

    if args.action == "ensure":
        if (campaign / MANIFEST_PATH).exists():
            print("EXISTS")
            return 0
        try:
            snapshot(campaign)
        except TableError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print("CREATED")
        return 0

    try:
        errors = compare_manifest(campaign)
    except TableError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
