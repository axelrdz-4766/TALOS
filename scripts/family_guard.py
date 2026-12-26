#!/usr/bin/env python3
"""Per-family failure budget for the TALOS loop.

The runner snapshots FACTS/INTENTS before Pi. After Pi this script finds intents
that were closed DONE during that iteration and checks whether they produced a
VERIFIED fact. A DONE intent with no VERIFIED child counts as a failed attempt
for its `familia`; a success resets that family's counter. When a family reaches
the threshold the loop stops with FAMILIA_AGOTADA.

The budget is per family, not per parameter range: changing the port range,
vhost or payload of the same primitive does not reset it.

Usage:
    family_guard.py <campaign>
    family_guard.py --start <campaign>   # reset only after a family block
    family_guard.py --reset <campaign>   # unconditional reset (human hint)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import TableError, read_state, read_table  # noqa: E402
from state_integrity import load_manifest  # noqa: E402

FAMILY_FILE = Path("logs/family-progress.json")


def env_limit(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= 0 else default


def load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def reset(campaign: Path) -> str:
    state = {"families": {}, "blocked": False, "updated": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    save_state(campaign / FAMILY_FILE, state)
    return "RESET"


def reset_if_blocked(campaign: Path) -> str:
    path = campaign / FAMILY_FILE
    state = load_state(path)
    if not state.get("blocked"):
        return "NOOP"
    return reset(campaign)


def completed_intents(campaign: Path) -> list[tuple[str, str, bool]] | None:
    """Return (intent_id, family, has_verified_child) for intents closed this iteration."""
    try:
        manifest = load_manifest(campaign)
    except TableError:
        return None
    if manifest is None:
        return None
    try:
        _, intent_rows = read_table(campaign / "INTENTS.md")
        _, fact_rows = read_table(campaign / "FACTS.md")
    except TableError:
        return None

    verified_parents = {
        row[6]
        for row in fact_rows
        if len(row) > 6 and row[1] == "VERIFIED"
    }
    old_intents = manifest.get("intents", {})
    completed: list[tuple[str, str, bool]] = []
    for row in intent_rows:
        if len(row) < 2 or row[1] != "DONE":
            continue
        iid = row[0]
        old = old_intents.get(iid)
        if old is not None and len(old) > 1 and old[1] == "DONE":
            continue
        family = row[9].strip() if len(row) > 9 else "—"
        completed.append((iid, family, iid in verified_parents))
    return completed


def strict_events(campaign: Path, manifest: dict) -> dict[str, dict[str, int]] | None:
    """Count new FAILED facts, DROPPED intents and verified closures per family."""
    try:
        _, fact_rows = read_table(campaign / "FACTS.md")
        _, intent_rows = read_table(campaign / "INTENTS.md")
    except TableError:
        return None
    old_fact_ids = set(manifest.get("facts", {}).keys())
    old_intents = manifest.get("intents", {})
    intent_family = {
        row[0]: row[9].strip() for row in intent_rows if len(row) > 9
    }
    out: dict[str, dict[str, int]] = {}

    def entry(family: str) -> dict[str, int] | None:
        if not family or family in {"—", "-"}:
            return None
        return out.setdefault(
            family, {"failed_facts": 0, "dropped_no_fact": 0, "done_verified": 0}
        )

    for row in fact_rows:
        if len(row) < 7:
            continue
        if row[1] == "FAILED" and row[0] not in old_fact_ids:
            item = entry(intent_family.get(row[6], "").strip())
            if item is not None:
                item["failed_facts"] += 1

    verified_parents = {
        row[6] for row in fact_rows if len(row) > 6 and row[1] == "VERIFIED"
    }
    dropped_new: list[str] = []
    for row in intent_rows:
        if len(row) < 2:
            continue
        iid = row[0]
        family = (
            row[9].strip() if len(row) > 9 else intent_family.get(iid, "")
        ).strip()
        old = old_intents.get(iid, [None, ""])
        old_state = old[1] if isinstance(old, list) and len(old) > 1 else ""
        if row[1] == "DONE" and old_state != "DONE":
            if iid in verified_parents:
                item = entry(family)
                if item is not None:
                    item["done_verified"] += 1
        elif row[1] == "DROPPED" and old_state != "DROPPED":
            dropped_new.append(family)
    for family in dropped_new:
        item = entry(family)
        if item is not None and item["failed_facts"] == 0:
            item["dropped_no_fact"] += 1
    return out


def update(campaign: Path) -> str:
    try:
        status = str(read_state(campaign / "STATE.md").get("STATUS", "")).upper()
    except OSError:
        return "SKIP"
    if status.startswith("DONE") or status.startswith("BLOCKED"):
        return "SKIP"

    mode = os.environ.get("TALOS_FAMILY_FAIL_MODE", "legacy").strip().lower()
    action = os.environ.get("TALOS_FAMILY_EXHAUST_ACTION", "block").strip().lower()
    path = campaign / FAMILY_FILE
    state = load_state(path)
    families_raw = state.get("families", {})
    families: dict[str, dict] = {
        str(name): dict(value) for name, value in families_raw.items() if isinstance(value, dict)
    }
    threshold = env_limit("TALOS_FAMILY_FAILS", 5)
    updated = datetime.now(timezone.utc).isoformat(timespec="seconds")

    if mode != "strict":
        completed = completed_intents(campaign)
        if completed is None:
            return "SKIP"
        touched: dict[str, dict] = {}
        for _, family, success in completed:
            if not family or family in {"—", "-"}:
                continue
            item = touched.setdefault(family, {"success": False, "failures": 0})
            if success:
                item["success"] = True
            else:
                item["failures"] += 1

        block_family = ""
        block_fails = 0
        for family, result in touched.items():
            previous = families.get(family, {})
            try:
                previous_fails = int(previous.get("fails", 0) or 0)
            except (TypeError, ValueError):
                previous_fails = 0
            fails = 0 if result["success"] else previous_fails + int(result["failures"])
            families[family] = {"fails": fails}
            if threshold > 0 and fails >= threshold and fails > block_fails:
                block_family = family
                block_fails = fails

        blocked = bool(block_family)
        save_state(
            path,
            {"families": families, "blocked": blocked, "updated": updated},
        )
        if blocked:
            return f"BLOCK {block_family} {block_fails}"
        return "OK"

    try:
        manifest = load_manifest(campaign)
    except TableError:
        return "SKIP"
    if manifest is None:
        return "SKIP"
    events = strict_events(campaign, manifest)
    if events is None:
        return "SKIP"

    candidates: list[tuple[str, int]] = []
    for family, item in events.items():
        n_ev = int(item.get("failed_facts", 0)) + int(item.get("dropped_no_fact", 0))
        done_verified = int(item.get("done_verified", 0))
        if n_ev <= 0 and done_verified <= 0:
            continue
        previous = families.get(family, {})
        try:
            previous_fails = int(previous.get("fails", 0) or 0)
        except (TypeError, ValueError):
            previous_fails = 0
        fails = 0 if (n_ev == 0 and done_verified > 0) else previous_fails + n_ev
        families[family] = {"fails": fails}
        if threshold > 0 and n_ev > 0 and fails >= threshold:
            candidates.append((family, fails))
    selected = None
    if candidates:
        candidates.sort(key=lambda pair: (-pair[1], pair[0]))
        selected = candidates[0]
    if selected is None:
        save_state(path, {"families": families, "blocked": False, "updated": updated})
        return "OK"
    family, fails = selected
    if action == "pivot":
        families[family] = {"fails": 0}
        save_state(path, {"families": families, "blocked": False, "updated": updated})
        return f"PIVOT {family} {fails}"
    save_state(
        path,
        {"families": families, "blocked": True, "updated": updated},
    )
    return f"BLOCK {family} {fails}"


def main() -> int:
    ap = argparse.ArgumentParser(description="TALOS family failure budget")
    ap.add_argument("campaign")
    ap.add_argument("--start", action="store_true", help="reset if the last family block stopped the loop")
    ap.add_argument("--reset", action="store_true", help="reset all family counters unconditionally")
    args = ap.parse_args()

    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    if args.reset:
        print(reset(campaign))
        return 0
    if args.start:
        print(reset_if_blocked(campaign))
        return 0
    print(update(campaign))
    return 0


if __name__ == "__main__":
    sys.exit(main())
