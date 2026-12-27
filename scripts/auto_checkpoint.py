#!/usr/bin/env python3
"""Deterministic auto-checkpoint for incomplete iterations (no LLM).

The checkpoint lives in logs/AUTO_CHECKPOINT.json and is control data, not a
VERIFIED fact: it never proves a flag or closes an objective.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    clean_untrusted_inline,
    is_guard_block_result,
    read_table,
    result_plain_text,
    write_text_atomic,
)

MAX_CALLS = 8
MAX_FILES = 10
HARNESS_STOP_REASONS = frozenset(
    {
        "TIMEOUT",
        "MODEL_STALL",
        "API_TRANSIENT",
        "API_AUTH",
        "API_BUDGET",
        "PI_ERROR",
    }
)


def _column_index(header: list[str], name: str) -> int | None:
    wanted = name.strip().lower()
    for index, column in enumerate(header):
        if str(column).strip().lower() == wanted:
            return index
    return None


def _cell(row: list[str], index: int | None) -> str:
    if index is None or index >= len(row):
        return ""
    return str(row[index]).strip()


def _read_table_safe(path: Path) -> tuple[list[str], list[list[str]]]:
    try:
        return read_table(path)
    except Exception:
        return [], []


def count_verified(campaign: Path) -> int:
    header, rows = _read_table_safe(Path(campaign) / "FACTS.md")
    tag_index = _column_index(header, "tag")
    if tag_index is None:
        return 0
    return sum(1 for row in rows if _cell(row, tag_index) == "VERIFIED")


def has_open_intent(campaign: Path) -> bool:
    header, rows = _read_table_safe(Path(campaign) / "INTENTS.md")
    state_index = _column_index(header, "estado")
    if state_index is None:
        return False
    return any(_cell(row, state_index) == "OPEN" for row in rows)


def collect_tool_activity(raw_jsonl: Path | None) -> dict:
    activity = {"tool_starts": 0, "bash_executed": 0, "last_calls": []}
    if raw_jsonl is None:
        return activity
    path = Path(raw_jsonl)
    if not path.exists():
        return activity
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return activity
    starts: dict[str, dict] = {}
    ends: dict[str, dict] = {}
    order: list[str] = []
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(event, dict):
            continue
        etype = event.get("type")
        if etype == "tool_execution_start":
            activity["tool_starts"] += 1
            cid = str(event.get("toolCallId") or f"__anon{len(order)}")
            args = event.get("args")
            if not isinstance(args, dict):
                args = {}
            starts[cid] = {
                "toolName": str(event.get("toolName") or ""),
                "args": args,
            }
            order.append(cid)
        elif etype == "tool_execution_end":
            cid = str(event.get("toolCallId") or "")
            if cid:
                ends[cid] = event
    calls: list[dict] = []
    for cid in order:
        start = starts[cid]
        if start["toolName"] != "bash":
            continue
        end = ends.get(cid)
        result = end.get("result") if isinstance(end, dict) else None
        if end is not None and is_guard_block_result(result):
            continue
        args = start["args"]
        command = str(args.get("command") or "") if isinstance(args, dict) else ""
        ok = None if end is None else not bool(end.get("isError"))
        output = result_plain_text(result) if end is not None else ""
        activity["bash_executed"] += 1
        calls.append(
            {
                "cmd": clean_untrusted_inline(command, 150),
                "ok": ok,
                "out": clean_untrusted_inline(output, 120),
            }
        )
    activity["last_calls"] = calls[-MAX_CALLS:]
    return activity


def changed_files(campaign: Path, started_wall: float | None) -> list[dict]:
    campaign = Path(campaign)
    found: list[tuple[float, dict]] = []
    for subdir in ("notes", "loot"):
        base = campaign / subdir
        if not base.is_dir():
            continue
        try:
            paths = list(base.rglob("*"))
        except OSError:
            continue
        for path in paths:
            try:
                if not path.is_file():
                    continue
                stat = path.stat()
            except OSError:
                continue
            if started_wall is not None and stat.st_mtime < float(started_wall):
                continue
            found.append(
                (
                    stat.st_mtime,
                    {
                        "path": path.relative_to(campaign).as_posix(),
                        "size": stat.st_size,
                    },
                )
            )
    found.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in found[:MAX_FILES]]


def build_checkpoint(
    campaign: Path,
    iteration: int,
    reason: str,
    summary: dict | None,
    raw_jsonl: Path | None,
    started_wall: float | None,
) -> dict:
    activity = collect_tool_activity(raw_jsonl)
    summary_data: dict = {}
    if isinstance(summary, dict):
        for key in (
            "rc",
            "timed_out",
            "stalled",
            "tool_calls",
            "total_tokens",
            "seconds",
        ):
            if key in summary:
                summary_data[key] = summary[key]
    return {
        "schema": 1,
        "kind": "incomplete_checkpoint",
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "iteration": int(iteration),
        "reason": clean_untrusted_inline(reason or "iteracion_incompleta", 160),
        "provenance": "harness-auto (dato de control, NO prueba exito ni flags)",
        "summary": summary_data,
        "last_calls": activity["last_calls"],
        "bash_executed": activity["bash_executed"],
        "files_touched": changed_files(campaign, started_wall),
    }


def write_checkpoint(campaign: Path, data: dict) -> Path:
    logs = Path(campaign) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    path = logs / "AUTO_CHECKPOINT.json"
    write_text_atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    with (logs / "auto-checkpoint.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(data, ensure_ascii=False) + "\n")
    return path


def clear_checkpoint(campaign: Path) -> None:
    (Path(campaign) / "logs" / "AUTO_CHECKPOINT.json").unlink(missing_ok=True)


def maybe_write(
    campaign: Path,
    iteration: int,
    reason: str,
    summary: dict | None,
    raw_jsonl: Path | None,
    started_wall: float | None,
    verified_before: int,
) -> str:
    campaign = Path(campaign)
    verified_after = count_verified(campaign)
    has_open = has_open_intent(campaign)
    try:
        before = int(verified_before)
    except (TypeError, ValueError):
        before = 0
    delta = verified_after - before
    if has_open and (reason in HARNESS_STOP_REASONS or delta == 0):
        data = build_checkpoint(
            campaign, iteration, reason, summary, raw_jsonl, started_wall
        )
        write_checkpoint(campaign, data)
        return "written"
    clear_checkpoint(campaign)
    return "cleared"


def _load_summary(path_text: str) -> dict:
    if not path_text:
        return {}
    try:
        data = json.loads(Path(path_text).read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="auto_checkpoint.py")
    sub = parser.add_subparsers(dest="command", required=True)
    maybe_parser = sub.add_parser("maybe")
    maybe_parser.add_argument("--campaign", required=True)
    maybe_parser.add_argument("--iteration", type=int, required=True)
    maybe_parser.add_argument("--reason", default="")
    maybe_parser.add_argument("--summary-file", default="")
    maybe_parser.add_argument("--raw-file", default="")
    maybe_parser.add_argument("--started-wall", type=float, default=None)
    maybe_parser.add_argument("--verified-before", type=int, default=0)
    clear_parser = sub.add_parser("clear")
    clear_parser.add_argument("--campaign", required=True)
    count_parser = sub.add_parser("count-verified")
    count_parser.add_argument("campaign")
    args = parser.parse_args(argv)

    if args.command == "count-verified":
        try:
            print(count_verified(Path(args.campaign)))
        except Exception:
            print(0)
        return 0
    campaign = Path(args.campaign)
    if args.command == "clear":
        try:
            clear_checkpoint(campaign)
        except Exception as exc:  # noqa: BLE001
            print(f"AVISO: no se pudo limpiar el checkpoint: {exc}", file=sys.stderr)
        return 0
    try:
        summary = _load_summary(args.summary_file)
        raw_path = Path(args.raw_file) if args.raw_file else None
        action = maybe_write(
            campaign,
            args.iteration,
            args.reason,
            summary,
            raw_path,
            args.started_wall,
            args.verified_before,
        )
        print(action)
    except Exception as exc:  # noqa: BLE001
        print(f"AVISO: auto_checkpoint falló: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
