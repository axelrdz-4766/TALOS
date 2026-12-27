#!/usr/bin/env python3
"""Deterministic playbook suggestions from tags matched against VERIFIED facts."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import read_table  # noqa: E402

GENERIC_FORBIDDEN_TAGS = frozenset(
    {"http", "linux", "root", "error", "file", "api", "port", "shell", "user"}
)
META_RE = re.compile(r"<!--\s*talos-playbook\s+tags:\s*([^>]+?)\s*-->")
TAG_RE = re.compile(r"[a-z0-9][a-z0-9 _-]{0,30}")


def parse_playbook_meta(text: str) -> tuple[list[str], str]:
    lines = str(text or "").splitlines()
    tags: list[str] = []
    for line in lines[:5]:
        match = META_RE.search(line)
        if not match:
            continue
        for raw in match.group(1).split(","):
            tag = raw.strip().lower()
            if not tag or not TAG_RE.fullmatch(tag):
                continue
            if tag in GENERIC_FORBIDDEN_TAGS:
                continue
            if tag not in tags:
                tags.append(tag)
        break
    title = ""
    for line in lines:
        if line.startswith("# "):
            title = line[2:].strip()[:60]
            break
    return tags, title


def tag_pattern(tag: str) -> re.Pattern:
    return re.compile(
        r"(?<![a-z0-9])" + re.escape(str(tag)) + r"(?![a-z0-9])", re.I
    )


def suggest_playbooks(
    campaign: Path,
    limit: int = 3,
    min_hits: int = 2,
    playbooks_dir: Path | None = None,
) -> list[dict]:
    if int(limit) < 1 or int(min_hits) < 1:
        return []
    pdir = (
        Path(playbooks_dir)
        if playbooks_dir is not None
        else Path(__file__).resolve().parent.parent / "framework" / "playbooks"
    )
    try:
        header, rows = read_table(Path(campaign) / "FACTS.md")
    except Exception:
        return []
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    tag_i = index.get("tag")
    hecho_i = index.get("hecho")
    id_i = index.get("id")
    if tag_i is None or hecho_i is None or id_i is None:
        return []
    corpus: list[tuple[str, str]] = []
    for row in rows:
        if tag_i >= len(row) or str(row[tag_i]).strip() != "VERIFIED":
            continue
        fid = str(row[id_i]).strip() if id_i < len(row) else ""
        hecho = str(row[hecho_i]).strip() if hecho_i < len(row) else ""
        if fid and hecho:
            corpus.append((fid, hecho))
    if not corpus:
        return []
    try:
        files = sorted(pdir.glob("*.md"))
    except OSError:
        return []
    results: list[dict] = []
    for path in files:
        if path.name == "README.md" or path.name.startswith((".", "_")):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        tags, _title = parse_playbook_meta(text)
        if not tags:
            continue
        matched_tags: list[str] = []
        all_ids: set[str] = set()
        for tag in tags:
            pattern = tag_pattern(tag)
            ids = {
                fid for fid, hecho in corpus if pattern.search(hecho)
            }
            if ids:
                matched_tags.append(tag)
                all_ids.update(ids)
        score = len(all_ids)
        if score < int(min_hits):
            continue

        def _num(value: str) -> int:
            try:
                return int(value.split("-", 1)[1])
            except (ValueError, IndexError):
                return 10**9

        results.append(
            {
                "file": path.name,
                "score": score,
                "tags": matched_tags[:4],
                "facts": sorted(all_ids, key=_num)[:4],
            }
        )
    results.sort(key=lambda item: (-int(item["score"]), item["file"]))
    return results[: int(limit)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="playbook_index.py")
    sub = parser.add_subparsers(dest="command", required=True)
    suggest = sub.add_parser("suggest")
    suggest.add_argument("campaign")
    suggest.add_argument("--limit", type=int, default=3)
    suggest.add_argument("--min-hits", type=int, default=2)
    args = parser.parse_args(argv)
    if args.command != "suggest":
        return 2
    try:
        data = suggest_playbooks(
            Path(args.campaign), limit=args.limit, min_hits=args.min_hits
        )
    except Exception:
        data = []
    print(json.dumps(data, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
