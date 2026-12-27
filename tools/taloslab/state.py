"""In-process state helpers for TALOS probes."""
from __future__ import annotations

from pathlib import Path

from . import load_script_module

_BATCH_CACHE: dict[str, object] = {}


def _batch():
    if "batch" not in _BATCH_CACHE:
        _BATCH_CACHE["batch"] = load_script_module(
            "_talos_batch", "campaign_batch.py"
        )
    return _BATCH_CACHE["batch"]


def _lib():
    if "lib" not in _BATCH_CACHE:
        _BATCH_CACHE["lib"] = load_script_module(
            "_talos_campaign_lib", "campaign_lib.py"
        )
    return _BATCH_CACHE["lib"]


def apply(ops: list[dict], campaign: Path | None = None) -> list[str]:
    camp = Path(campaign) if campaign is not None else Path.cwd()
    return _batch().apply_batch(camp.resolve(), {"version": 1, "ops": ops})


def facts_matching(
    substring: str,
    tag: str | None = "VERIFIED",
    limit: int = 20,
    campaign: Path | None = None,
) -> list[dict]:
    camp = Path(campaign) if campaign is not None else Path.cwd()
    header, rows = _lib().read_table(camp / "FACTS.md")
    lowered = str(substring or "").lower()
    out: list[dict] = []
    for row in rows:
        item = {
            str(name).strip().lower(): (row[index] if index < len(row) else "")
            for index, name in enumerate(header)
        }
        if tag is not None and item.get("tag") != tag:
            continue
        if lowered not in str(item.get("hecho", "")).lower():
            continue
        out.append(item)
        if len(out) >= max(0, int(limit)):
            break
    return out
