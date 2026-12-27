#!/usr/bin/env python3
"""Shared artifact quarantine for a TALOS campaign.

The model and its workers consult `logs/quarantine.json` through bash-guard on
every tool call, so a dangerous artifact marked once is blocked for the whole
campaign. Only the operator can release an entry (CLI requires the literal
`--operator-confirm` flag).
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import write_text_atomic  # noqa: E402

QUARANTINE_FILENAME = "quarantine.json"
LOCK_FILENAME = "quarantine.lock"
MAX_HASH_BYTES = 50 * 1024 * 1024


def _logs_dir(campaign: Path) -> Path:
    return Path(campaign) / "logs"


def _quarantine_path(campaign: Path) -> Path:
    override = os.environ.get("TALOS_QUARANTINE_FILE", "").strip()
    if override:
        return Path(override)
    return _logs_dir(campaign) / QUARANTINE_FILENAME


def _lock_path(campaign: Path) -> Path:
    override = os.environ.get("TALOS_QUARANTINE_FILE", "").strip()
    if override:
        return Path(override + ".lock")
    return _logs_dir(campaign) / LOCK_FILENAME


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_entries(path: Path) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    entries = data.get("entries")
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def load_quarantine(campaign: Path) -> list[dict]:
    return _read_entries(_quarantine_path(campaign))


def is_quarantined(campaign: Path, target: Path) -> dict | None:
    target_path = Path(target)
    resolved = str(target_path.resolve(strict=False))
    entries = load_quarantine(campaign)
    for entry in entries:
        paths = entry.get("paths")
        if not isinstance(paths, list):
            continue
        for raw in paths:
            if not isinstance(raw, str) or not raw:
                continue
            if resolved == raw or resolved.startswith(raw + "/"):
                return entry
    try:
        if target_path.is_file() and target_path.stat().st_size < MAX_HASH_BYTES:
            digest = _sha256(target_path)
            for entry in entries:
                if entry.get("sha256") == digest:
                    return entry
    except OSError:
        pass
    return None


def mark_quarantine(
    campaign: Path, target: Path, reason: str, source: str = "agent"
) -> dict:
    campaign = Path(campaign)
    target = Path(target)
    if not target.exists():
        raise FileNotFoundError(str(target))
    if not target.is_file():
        raise ValueError("solo archivos regulares")
    clean_reason = " ".join(reason.split())[:200] or "marcado sin motivo"
    resolved = str(target.resolve(strict=False))
    digest = _sha256(target)
    logs = _logs_dir(campaign)
    logs.mkdir(parents=True, exist_ok=True)
    qpath = _quarantine_path(campaign)
    _lock_path(campaign).parent.mkdir(parents=True, exist_ok=True)
    with open(_lock_path(campaign), "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            entries = _read_entries(qpath)
            entry = next(
                (item for item in entries if item.get("sha256") == digest), None
            )
            if entry is None:
                entry = {
                    "sha256": digest,
                    "paths": [resolved],
                    "reason": clean_reason,
                    "source": source,
                    "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
                }
                entries.append(entry)
            else:
                paths = entry.get("paths")
                if not isinstance(paths, list):
                    paths = []
                if resolved not in paths:
                    paths.append(resolved)
                entry["paths"] = sorted(str(item) for item in paths)
            write_text_atomic(
                qpath,
                json.dumps(
                    {"version": 1, "entries": entries}, ensure_ascii=False, indent=2
                )
                + "\n",
            )
            os.chmod(qpath, 0o600)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
    return entry


def release_quarantine(campaign: Path, target: Path) -> bool:
    campaign = Path(campaign)
    resolved = str(Path(target).resolve(strict=False))
    logs = _logs_dir(campaign)
    logs.mkdir(parents=True, exist_ok=True)
    qpath = _quarantine_path(campaign)
    _lock_path(campaign).parent.mkdir(parents=True, exist_ok=True)
    with open(_lock_path(campaign), "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            entries = _read_entries(qpath)
            kept: list[dict] = []
            removed = False
            for entry in entries:
                paths = entry.get("paths")
                matched = isinstance(paths, list) and any(
                    isinstance(item, str) and item == resolved for item in paths
                )
                if matched:
                    removed = True
                else:
                    kept.append(entry)
            if removed:
                write_text_atomic(
                    qpath,
                    json.dumps(
                        {"version": 1, "entries": kept}, ensure_ascii=False, indent=2
                    )
                    + "\n",
                )
                os.chmod(qpath, 0o600)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
    return removed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="quarantine.py")
    sub = parser.add_subparsers(dest="command", required=True)
    mark_parser = sub.add_parser("mark")
    mark_parser.add_argument("campaign")
    mark_parser.add_argument("path")
    mark_parser.add_argument("--reason", default="")
    mark_parser.add_argument("--source", default="agent")
    check_parser = sub.add_parser("check")
    check_parser.add_argument("campaign")
    check_parser.add_argument("path")
    list_parser = sub.add_parser("list")
    list_parser.add_argument("campaign")
    release_parser = sub.add_parser("release")
    release_parser.add_argument("campaign")
    release_parser.add_argument("path")
    release_parser.add_argument("--operator-confirm", action="store_true")
    args = parser.parse_args(argv)
    campaign = Path(args.campaign)

    if args.command == "mark":
        try:
            entry = mark_quarantine(
                campaign, Path(args.path), args.reason, args.source
            )
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print("QUARANTINED " + str(entry.get("sha256", ""))[:8])
        return 0
    if args.command == "check":
        entry = is_quarantined(campaign, Path(args.path))
        if entry is None:
            return 1
        print("QUARANTINED: " + str(entry.get("reason", "")))
        return 0
    if args.command == "list":
        print(json.dumps(load_quarantine(campaign), ensure_ascii=False, indent=2))
        return 0
    if not args.operator_confirm:
        print("ERROR: release requiere --operator-confirm", file=sys.stderr)
        return 2
    return 0 if release_quarantine(campaign, Path(args.path)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
