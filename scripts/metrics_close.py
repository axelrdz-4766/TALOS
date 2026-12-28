#!/usr/bin/env python3
"""Fill the ``## Cierre`` table of ``metrics.md`` with derived campaign timings.

This module is a best-effort telemetry helper for ``analyze.py``: it never
raises to the caller when invoked through the analyze hook, but its public
functions do raise ``TableError``/``OSError`` so they can be tested directly.
"""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import TableError, read_table, render_table, write_text_atomic  # noqa: E402
from proof_gate import FLAG_RE, PROOF_RE, ROOT_RE  # noqa: E402

FAILCLASS_RE = re.compile(r"\bFAILCLASS:([A-Za-z0-9_-]+)")
RUN_RE = re.compile(r"^=== run (\S+)")
ROOT_FLAG_RE = re.compile(r"\broot\.txt\b", re.I)
ROOT_ARTIFACT_CANDIDATES = ("loot/rootproof", "notes/root-verify.txt")
CLOSE_HEADER = ["métrica", "valor"]


def _fmt_duration(seconds: float) -> str:
    if seconds < 0:
        return "—"
    if seconds < 3600:
        return f"{int(seconds // 60)}m{int(seconds % 60)}s"
    return f"{int(seconds // 3600)}h{int((seconds % 3600) // 60)}m{int(seconds % 60)}s"


def _int(cell: str) -> int:
    try:
        return int(str(cell).strip())
    except (TypeError, ValueError):
        return 0


def _col(header: list[str], name: str, default: int) -> int:
    lowered = [cell.strip().lower() for cell in header]
    try:
        return lowered.index(name.lower())
    except ValueError:
        return default


def _read_rows(path: Path) -> tuple[list[str], list[list[str]]]:
    try:
        return read_table(path)
    except (OSError, TableError):
        return [], []


def first_run_start(campaign: Path) -> datetime | None:
    """Start of the first real run; skips preflight-aborted startups if possible.

    Prefers loop logs that reached ``=== ITER`` over headers that aborted in
    preflight before any iteration; falls back to the first ``=== run`` and then
    to the first FACTS row.
    """
    candidates: list[tuple[datetime, bool]] = []
    for path in sorted((campaign / "logs").glob("loop-*.log")):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except (OSError, UnicodeError):
            continue
        has_iter = any(line.startswith("=== ITER") for line in lines)
        for line in lines:
            match = RUN_RE.match(line)
            if not match:
                continue
            try:
                candidates.append((datetime.fromisoformat(match.group(1)), has_iter))
            except ValueError:
                continue
            break
    preferred = [dt for dt, has_iter in candidates if has_iter]
    if preferred:
        return preferred[0]
    if candidates:
        return candidates[0][0]
    fact_header, fact_rows = _read_rows(campaign / "FACTS.md")
    ts_idx = _col(fact_header, "ts", 5)
    best: datetime | None = None
    for row in fact_rows:
        if len(row) <= ts_idx:
            continue
        try:
            candidate = datetime.fromisoformat(row[ts_idx].strip())
        except ValueError:
            continue
        if best is None or candidate.timestamp() < best.timestamp():
            best = candidate
    return best


def _proof_ts_detail(
    fact_rows: list[list[str]],
    fact_header: list[str],
    start: datetime,
    predicate,
) -> tuple[str, str]:
    hecho_idx = _col(fact_header, "hecho", 2)
    tag_idx = _col(fact_header, "tag", 1)
    ts_idx = _col(fact_header, "ts", 5)
    best: datetime | None = None
    best_id = ""
    for row in fact_rows:
        if len(row) <= max(hecho_idx, tag_idx, ts_idx):
            continue
        if row[tag_idx].strip() != "VERIFIED":
            continue
        hecho = row[hecho_idx]
        if not PROOF_RE.search(hecho) or not predicate(hecho):
            continue
        try:
            ts = datetime.fromisoformat(row[ts_idx].strip())
        except ValueError:
            continue
        if best is None or ts.timestamp() < best.timestamp():
            best = ts
            best_id = str(row[0]).strip() if row else ""
    if best is None:
        return "—", ""
    return _fmt_duration(best.timestamp() - start.timestamp()), best_id


def _proof_ts(
    fact_rows: list[list[str]],
    fact_header: list[str],
    start: datetime,
    predicate,
) -> str:
    return _proof_ts_detail(fact_rows, fact_header, start, predicate)[0]


def _root_artifact_time(campaign: Path, start: datetime) -> tuple[str, str]:
    for relative in ROOT_ARTIFACT_CANDIDATES:
        path = campaign / relative
        try:
            if not path.is_file() or path.stat().st_size <= 0:
                continue
            stamp = datetime.fromtimestamp(path.stat().st_mtime, tz=start.tzinfo)
        except (OSError, OverflowError, ValueError):
            continue
        if stamp.timestamp() < start.timestamp():
            continue
        return _fmt_duration(stamp.timestamp() - start.timestamp()), relative
    return "—", "sin artefacto"


def _root_details(
    campaign: Path,
    start: datetime | None,
    fact_header: list[str],
    fact_rows: list[list[str]],
) -> tuple[str, str, str, str]:
    if start is None:
        return "—", "sin hecho", "—", "sin artefacto"
    root, fact_id = _proof_ts_detail(
        fact_rows,
        fact_header,
        start,
        lambda hecho: bool(ROOT_RE.search(hecho) or ROOT_FLAG_RE.search(hecho)),
    )
    artifact, artifact_source = _root_artifact_time(campaign, start)
    return root, fact_id or "sin hecho", artifact, artifact_source


def root_time_details(campaign: Path) -> dict:
    """Return the evidence timestamp and the proof-artifact timestamp for root."""
    start = first_run_start(campaign)
    fact_header, fact_rows = _read_rows(campaign / "FACTS.md")
    root, fact_id, artifact, artifact_source = _root_details(
        campaign, start, fact_header, fact_rows
    )
    if start is None:
        return {
            "start": "",
            "fact": root,
            "fact_id": fact_id,
            "artifact": artifact,
            "artifact_source": artifact_source,
        }
    return {
        "start": start.isoformat(),
        "fact": root,
        "fact_id": fact_id,
        "artifact": artifact,
        "artifact_source": artifact_source,
    }


def _dropped_classes(
    fact_header: list[str],
    fact_rows: list[list[str]],
    intent_rows: list[list[str]],
) -> tuple[int, dict[str, int]]:
    hecho_idx = _col(fact_header, "hecho", 2)
    padre_idx = _col(fact_header, "padre", 6)
    facts_by_parent: dict[str, list[str]] = defaultdict(list)
    for row in fact_rows:
        if len(row) > max(padre_idx, hecho_idx):
            facts_by_parent[row[padre_idx].strip()].append(row[hecho_idx])
    dropped_classes: dict[str, int] = defaultdict(int)
    dropped_intents = 0
    for row in intent_rows:
        if len(row) < 2 or row[1].strip() != "DROPPED":
            continue
        dropped_intents += 1
        found = None
        for hecho in facts_by_parent.get(row[0].strip(), []):
            match = FAILCLASS_RE.search(hecho)
            if match:
                found = match.group(1)
                break
        dropped_classes[found or "sin-etiqueta"] += 1
    return dropped_intents, dict(dropped_classes)


def dropped_class_counts(campaign: Path) -> tuple[int, dict[str, int]]:
    fact_header, fact_rows = _read_rows(campaign / "FACTS.md")
    _intent_header, intent_rows = _read_rows(campaign / "INTENTS.md")
    return _dropped_classes(fact_header, fact_rows, intent_rows)


def format_dropped_classes(total: int, counts: dict[str, int]) -> str:
    if not total:
        return "ninguno"
    return ", ".join(f"{key}:{value}" for key, value in sorted(counts.items()))


def compute_close_rows(campaign: Path) -> list[list[str]]:
    """Derive closure metrics from FACTS/INTENTS/metrics/loot."""
    metrics_path = campaign / "metrics.md"
    if not metrics_path.exists():
        raise TableError("metrics.md no existe")
    m_header, m_rows = read_table(metrics_path)
    fact_header, fact_rows = _read_rows(campaign / "FACTS.md")
    _intent_header, intent_rows = _read_rows(campaign / "INTENTS.md")

    fase_idx = _col(m_header, "fase", 1)
    dropped_idx = _col(m_header, "intents_dropped", 3)
    calls_idx = _col(m_header, "llamadas", 5)
    rejects_idx = _col(m_header, "rechazos", 6)

    total_calls = sum(_int(row[calls_idx]) for row in m_rows if len(row) > calls_idx)
    total_rejects = sum(_int(row[rejects_idx]) for row in m_rows if len(row) > rejects_idx)
    tag_idx = _col(fact_header, "tag", 1)
    tags = [
        row[tag_idx].strip()
        for row in fact_rows
        if len(row) > tag_idx
    ]
    facts_verified = tags.count("VERIFIED")
    facts_failed = tags.count("FAILED")
    facts_provisional = tags.count("PROVISIONAL")
    facts_gate_approved = tags.count("GATE_APROBADO")
    facts_gate_pending = tags.count("GATE_PENDIENTE")
    facts_gate = facts_gate_approved + facts_gate_pending
    facts_non_gate = len(tags) - facts_gate

    start = first_run_start(campaign)
    if start is None:
        foot = "—"
    else:
        foot = _proof_ts(
            fact_rows,
            fact_header,
            start,
            lambda hecho: not ROOT_RE.search(hecho) and not FLAG_RE.search(hecho),
        )
    root, root_fact_id, root_artifact, root_artifact_source = _root_details(
        campaign, start, fact_header, fact_rows
    )

    dropped_by_phase: dict[str, int] = defaultdict(int)
    for row in m_rows:
        if len(row) <= max(fase_idx, dropped_idx):
            continue
        count = _int(row[dropped_idx])
        if count:
            dropped_by_phase[row[fase_idx].strip()] += count
    dropped_phase_text = (
        ", ".join(f"{key}:{value}" for key, value in sorted(dropped_by_phase.items()))
        if dropped_by_phase
        else "ninguno"
    )

    dropped_intents, dropped_classes = _dropped_classes(
        fact_header, fact_rows, intent_rows
    )
    dropped_class_text = format_dropped_classes(dropped_intents, dropped_classes)

    flags: list[str] = []
    for name in ("user.txt", "root.txt"):
        path = campaign / "loot" / name
        try:
            if path.is_file() and path.stat().st_size > 0:
                flags.append(name)
        except OSError:
            continue
    flags_text = f"{len(flags)} ({', '.join(flags)})" if flags else "0"

    calls_per_verified = f"{total_calls / facts_verified:.2f}" if facts_verified > 0 else "—"

    return [
        ["tiempo a foothold", foot],
        ["tiempo a root", root],
        ["fuente tiempo a root", root_fact_id],
        ["tiempo a root (artefacto)", root_artifact],
        ["fuente tiempo a root (artefacto)", root_artifact_source],
        ["llamadas totales", str(total_calls)],
        ["llamadas por hecho VERIFIED", calls_per_verified],
        [
            "hechos sin gates",
            f"{facts_non_gate} ({facts_verified} VERIFIED, {facts_failed} FAILED, "
            f"{facts_provisional} PROVISIONAL)",
        ],
        [
            "gates",
            f"{facts_gate} ({facts_gate_approved} APROBADO, "
            f"{facts_gate_pending} PENDIENTE)",
        ],
        ["rechazos de precondición", str(total_rejects)],
        ["DROPPED por fase", dropped_phase_text],
        ["DROPPED por clase de fallo", dropped_class_text],
        ["flags obtenidos", flags_text],
    ]


def write_close_table(campaign: Path) -> list[list[str]]:
    """Replace (or insert) the ``## Cierre`` table in ``metrics.md``."""
    rows = compute_close_rows(campaign)
    path = campaign / "metrics.md"
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    table_lines = render_table(CLOSE_HEADER, rows).splitlines()
    heading = None
    for index, line in enumerate(lines):
        if line.strip() == "## Cierre":
            heading = index
            break
    if heading is None:
        base = text.rstrip("\n")
        write_text_atomic(path, base + "\n\n## Cierre\n" + "\n".join(table_lines) + "\n")
        return rows
    cursor = heading + 1
    while cursor < len(lines) and not lines[cursor].strip():
        cursor += 1
    if cursor < len(lines) and lines[cursor].strip().startswith("|"):
        start = cursor
        end = cursor
        while end < len(lines) and lines[end].strip().startswith("|"):
            end += 1
        new_lines = lines[:start] + table_lines + lines[end:]
    else:
        new_lines = lines[: heading + 1] + [""] + table_lines + lines[heading + 1 :]
    write_text_atomic(path, "\n".join(new_lines) + "\n")
    return rows


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Rellena la tabla ## Cierre de metrics.md")
    parser.add_argument("campaign", nargs="?", default=".")
    args = parser.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    rows = write_close_table(campaign)
    print(f"metrics.md actualizado: {campaign / 'metrics.md'} ({len(rows)} filas)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
