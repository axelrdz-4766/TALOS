#!/usr/bin/env python3
"""Circuit breaker for sterile gate re-openings without new VERIFIED facts."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import read_state, read_table, write_text_atomic  # noqa: E402

STATE_FILE = Path("logs") / "gate-reopen-state.json"
LOCK_FILE = Path("logs") / "gate-reopen.lock"


def signature_for(gate: str, review_text: str) -> str:
    norm = " ".join(str(review_text or "").lower().split())
    norm = re.sub(r"\b[fi]-\d+\b", "<ID>", norm)
    return hashlib.sha256(f"{gate}|{norm[:400]}".encode("utf-8")).hexdigest()[:12]


def count_verified(campaign: Path) -> int:
    try:
        header, rows = read_table(Path(campaign) / "FACTS.md")
    except Exception:
        return 0
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    tag_index = index.get("tag")
    if tag_index is None:
        return 0
    return sum(
        1
        for row in rows
        if tag_index < len(row) and str(row[tag_index]).strip() == "VERIFIED"
    )


def _load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": 1, "by_key": {}}
    if not isinstance(data, dict) or not isinstance(data.get("by_key"), dict):
        return {"version": 1, "by_key": {}}
    return data


def register_gate_event(
    campaign: Path,
    gate: str,
    source_text: str,
    max_reopen: int | None = None,
) -> dict:
    campaign = Path(campaign)
    if max_reopen is None:
        raw = os.environ.get("TALOS_GATE_REOPEN_MAX", "3")
        try:
            max_reopen = int(str(raw).strip() or "3")
        except ValueError:
            max_reopen = 3
    limit = int(max_reopen)
    if limit <= 0:
        return {"action": "off", "limit": limit, "count": 0, "key": ""}
    state_path = campaign / STATE_FILE
    lock_path = campaign / LOCK_FILE
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    sig = signature_for(gate, source_text)
    key = f"{gate}|{sig}"
    with open(lock_path, "a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            state = _load_state(state_path)
            by_key = state.setdefault("by_key", {})
            now_verified = count_verified(campaign)
            entry = by_key.get(key)
            if not isinstance(entry, dict):
                entry = {"count": 0, "last_seen_verified": now_verified}
            last_seen = int(entry.get("last_seen_verified", 0) or 0)
            if now_verified > last_seen:
                entry["count"] = 0
            entry["last_seen_verified"] = max(last_seen, now_verified)
            entry["count"] = int(entry.get("count", 0) or 0) + 1
            entry["ts"] = datetime.now().astimezone().isoformat(timespec="seconds")
            by_key[key] = entry
            state["version"] = 1
            write_text_atomic(
                state_path, json.dumps(state, ensure_ascii=False, indent=2) + "\n"
            )
            action = "block" if entry["count"] > limit else "allow"
            return {
                "action": action,
                "count": entry["count"],
                "limit": limit,
                "key": key,
            }
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _review_files(campaign: Path) -> list[Path]:
    logs = Path(campaign) / "logs"
    names = (
        "PROOF_REVIEW.md",
        "ROOTSVC_REVIEW.md",
        "RECON_REVIEW.md",
        "CLOSE_REVIEW.md",
    )
    existing = [logs / name for name in names if (logs / name).is_file()]
    existing.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    return existing


def _review_text(campaign: Path) -> tuple[str, str]:
    files = _review_files(campaign)
    if not files:
        return "cierre", ""
    gate = files[0].name.replace("_REVIEW.md", "") or "cierre"
    parts = []
    for path in files:
        try:
            parts.append(path.read_text(encoding="utf-8", errors="replace")[:20000])
        except OSError:
            continue
    return gate, "\n".join(parts)


def post_gates(
    campaign: Path,
    pre_status: str,
    post_status: str,
    pre_phase: str = "",
    post_phase: str = "",
) -> dict:
    pre_s = str(pre_status or "").strip().upper()
    post_s = str(post_status or "").strip().upper()
    pre_p = str(pre_phase or "").strip().upper()
    post_p = str(post_phase or "").strip().upper()
    reopened = (pre_s.startswith("DONE") and post_s.startswith("RUNNING")) or (
        pre_p in {"F7", "F8", "F9"}
        and post_p == "F6"
        and post_s.startswith("RUNNING")
    )
    if not reopened:
        return {"action": "allow", "count": 0, "limit": 0, "key": ""}
    gate, source = _review_text(Path(campaign))
    return register_gate_event(Path(campaign), gate, source)


def _state_path(campaign: Path) -> Path:
    return Path(campaign) / STATE_FILE


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gate_reopen_guard.py")
    sub = parser.add_subparsers(dest="command", required=True)
    reg = sub.add_parser("register")
    reg.add_argument("--campaign", required=True)
    reg.add_argument("--gate", required=True)
    reg.add_argument("--review-file", default=None)
    reg.add_argument("--max", type=int, default=None)
    post = sub.add_parser("post-gates")
    post.add_argument("--campaign", required=True)
    post.add_argument("--pre-status", default="")
    post.add_argument("--post-status", default="")
    post.add_argument("--pre-phase", default="")
    post.add_argument("--post-phase", default="")
    status = sub.add_parser("status")
    status.add_argument("--campaign", required=True)
    args = parser.parse_args(argv)
    campaign = Path(args.campaign).resolve()
    if args.command == "status":
        print(
            json.dumps(
                _load_state(_state_path(campaign)),
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    if args.command == "post-gates":
        result = post_gates(
            campaign,
            args.pre_status,
            args.post_status,
            args.pre_phase,
            args.post_phase,
        )
    else:
        source = ""
        if args.review_file:
            try:
                source = Path(args.review_file).read_text(
                    encoding="utf-8", errors="replace"
                )[:20000]
            except OSError:
                source = ""
        else:
            gate_name, source = _review_text(campaign)
            if gate_name == "cierre":
                gate_name = args.gate
            args.gate = gate_name if gate_name != "cierre" else args.gate
        result = register_gate_event(
            campaign, args.gate, source, max_reopen=args.max
        )
    print(json.dumps(result, ensure_ascii=False))
    return 10 if result.get("action") == "block" else 0


if __name__ == "__main__":
    raise SystemExit(main())
