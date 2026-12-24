#!/usr/bin/env python3
"""Target epoch tracking for campaign resets.

When TARGET.md's IP changes, all facts except the root F-001 and all intents
present at that moment are marked stale. The validator rejects OPEN intents
that cite stale facts or were created in an earlier epoch. The loop calls
`ensure` at startup; a changed target is moved back to F1 for re-baseline.

Usage:
    target_epoch.py ensure <campaign>
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    read_kv,
    read_state,
    split_md_row,
    write_text_atomic,
)
from state_set import set_field  # noqa: E402

EPOCH_FILE = Path("logs/target-epochs.json")
EPOCH_STALE_EXEMPT = {"F-001"}


def load_epochs(campaign: Path) -> dict | None:
    path = campaign / EPOCH_FILE
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"logs/target-epochs.json inválido: {exc}") from exc
    if not isinstance(data, dict) or not data.get("current_ip"):
        raise ValueError("logs/target-epochs.json: estructura inválida")
    return data


def epoch_sets(campaign: Path) -> tuple[set[str], set[str], str | None]:
    """Return (stale_facts, stale_intents, error) without modifying files."""
    try:
        data = load_epochs(campaign)
    except ValueError as exc:
        return set(), set(), str(exc)
    if data is None:
        return set(), set(), None
    facts = data.get("stale_facts", [])
    intents = data.get("stale_intents", [])
    if not isinstance(facts, list) or not isinstance(intents, list):
        return set(), set(), "logs/target-epochs.json: stale_facts/stale_intents inválidos"
    return {str(x) for x in facts}, {str(x) for x in intents}, None


def target_ip(campaign: Path) -> str:
    data = read_kv(campaign / "TARGET.md")
    ip = str(data.get("ip", "")).strip()
    if not ip:
        raise ValueError("TARGET.md no tiene IP")
    return ip


def table_ids(campaign: Path, filename: str) -> list[str]:
    path = campaign / filename
    if not path.exists():
        return []
    ids: list[str] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip().startswith("|"):
                continue
            cells = split_md_row(line)
            if cells and cells[0] and cells[0] not in {"ID", "---"}:
                ids.append(cells[0])
    except OSError:
        return []
    return ids


def save_epochs(campaign: Path, data: dict) -> None:
    path = campaign / EPOCH_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def ensure(campaign: Path) -> str:
    ip = target_ip(campaign)
    state_path = campaign / "STATE.md"
    state = read_state(state_path)
    if not state_path.exists():
        raise ValueError("STATE.md no existe")
    status = str(state.get("STATUS", "")).upper()
    old = load_epochs(campaign)

    if old is None:
        data = {
            "current_ip": ip,
            "epoch": 1,
            "stale_facts": [],
            "stale_intents": [],
            "history": [],
        }
        save_epochs(campaign, data)
        set_field(state_path, "TARGET", ip)
        set_field(state_path, "TARGET_EPOCH", "1")
        return f"INIT epoch=1 ip={ip}"

    epoch = int(old.get("epoch", 1) or 1)
    if str(old.get("current_ip", "")) == ip:
        if str(state.get("TARGET_EPOCH", "")).strip() != str(epoch):
            set_field(state_path, "TARGET_EPOCH", str(epoch))
        if str(state.get("TARGET", "")).strip() != ip:
            set_field(state_path, "TARGET", ip)
        return "OK"

    old_ip = str(old.get("current_ip", ""))
    facts = [fid for fid in table_ids(campaign, "FACTS.md") if fid not in EPOCH_STALE_EXEMPT]
    intents = table_ids(campaign, "INTENTS.md")
    stale_facts = sorted({str(x) for x in old.get("stale_facts", [])} | set(facts))
    stale_intents = sorted({str(x) for x in old.get("stale_intents", [])} | set(intents))
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    new_epoch = epoch + 1
    history = list(old.get("history", [])) if isinstance(old.get("history"), list) else []
    history.append({"epoch": epoch, "ip": old_ip, "ended": now})
    data = {
        "current_ip": ip,
        "epoch": new_epoch,
        "stale_facts": stale_facts,
        "stale_intents": stale_intents,
        "history": history,
    }
    save_epochs(campaign, data)

    set_field(state_path, "TARGET", ip)
    set_field(state_path, "TARGET_EPOCH", str(new_epoch))
    if not status.startswith("DONE"):
        set_field(state_path, "PHASE", "F1")
        set_field(state_path, "FOOTHOLD", "no")
        set_field(state_path, "CREDS", "0")
        set_field(
            state_path,
            "NEXT",
            f"TARGET CAMBIÓ a {ip} (época {new_epoch}): re-baseline en F1. Los hechos y las intenciones "
            f"de la época anterior no son utilizables; F-001 sigue siendo la raíz. No sigas con el estado anterior.",
        )
        set_field(state_path, "BLOCKERS", "ninguno")
        set_field(state_path, "STATUS", "RUNNING")
    return (
        f"CHANGED {old_ip} -> {ip} epoch={new_epoch} "
        f"stale_facts={len(stale_facts)} stale_intents={len(stale_intents)}"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="TALOS target epoch tracker")
    ap.add_argument("action", choices=["ensure"])
    ap.add_argument("campaign")
    args = ap.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    try:
        print(ensure(campaign))
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
