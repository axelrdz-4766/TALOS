#!/usr/bin/env python3
"""Verify that a campaign closed as DONE/BLOCKED has a real closure record.

A closed campaign needs:
  * FINDINGS.md with at least one findings-table row and a non-empty Cadena.
  * POSTMORTEM.md without the automatic skeleton/template placeholders.

The runner runs this at the top of the loop when STATE is DONE/BLOCKED. If it
fails, the loop reopens the campaign for one documentary iteration with
logs/CLOSE_REVIEW.md instead of silently stopping.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    TableError,
    is_separator,
    read_state,
    read_table,
    split_md_row,
)

POSTMORTEM_SECTIONS = (
    "## 1. Resultado",
    "## 2. Dónde se atoró",
    "## 3. Qué costó más",
    "## 4. Vectores descartados",
    "## 5. Cambios propuestos",
)
PLACEHOLDERS = (
    "(completar",
    "esqueleto automático",
    "Completar con lo que el análisis automático",
)
FLAG_FILES = ("user.txt", "root.txt")
FLAGS_METRICS_RE = re.compile(
    r"^\|\s*flags\s+obtenidos\s*\|\s*([^|]*)\|", re.I | re.M
)
FLAGS_NONE_RE = re.compile(
    r"(?:\bningun[ao]s?\b|\bsin\s+flags?\b|\b0\s+flags?\b|"
    r"\bno\s+se\s+(?:obtuvo|obtuvieron|encontr[oó])\b|"
    r"\bno\s+obtenid[oa]s?\b)",
    re.I,
)


def section_lines(text: str, heading: str) -> list[str]:
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.strip() == heading:
            start = i + 1
            break
    if start is None:
        return []
    out = []
    for line in lines[start:]:
        if line.startswith("## "):
            break
        if line.strip():
            out.append(line.strip())
    return out


def has_table_data(text: str) -> bool:
    """True if any markdown table in the file has at least one non-separator row."""
    in_table = False
    saw_separator = False
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            in_table = False
            saw_separator = False
            continue
        cells = split_md_row(line)
        if is_separator(cells):
            in_table = True
            saw_separator = True
            continue
        if not in_table or not saw_separator:
            in_table = True
            saw_separator = False
            continue
        if any(cell.strip() for cell in cells):
            return True
    return False


def actual_flag_files(campaign: Path) -> list[str]:
    found: list[str] = []
    for name in FLAG_FILES:
        path = campaign / "loot" / name
        try:
            if path.is_file() and path.read_text(
                encoding="utf-8", errors="replace"
            ).strip():
                found.append(name)
        except OSError:
            continue
    return found


def _metrics_flag_count(text: str) -> int | None:
    match = FLAGS_METRICS_RE.search(text or "")
    if not match:
        return None
    value = match.group(1).strip()
    if not value:
        return None
    number = re.match(r"(\d+)", value)
    if number:
        return int(number.group(1))
    if FLAGS_NONE_RE.search(value):
        return 0
    return None


def _postmortem_says_no_flags(text: str) -> bool:
    lines = section_lines(text, "## 1. Resultado") or text.splitlines()
    for line in lines:
        match = re.search(
            r"\bflags?\s*(?:obtenid[oa]s?\s*)?:\s*(.+)$", line, re.I
        )
        if match:
            value = match.group(1).strip()
            if re.match(
                r"(?:ningun[ao]s?|0\b|sin\b|no\s+se\b|no\s+obten)",
                value,
                re.I,
            ):
                return True
            continue
        if re.search(
            r"\b(?:no\s+se\s+obtuvo|no\s+obtenid[oa]s?|sin)\s+flags?\b",
            line,
            re.I,
        ):
            return True
    return False


def check(campaign: Path, require_closed_status: bool = True) -> list[str]:
    state = read_state(campaign / "STATE.md")
    status = str(state.get("STATUS", "")).upper()
    if require_closed_status and not (
        status.startswith("DONE") or status.startswith("BLOCKED")
    ):
        return []
    errors: list[str] = []

    findings_path = campaign / "FINDINGS.md"
    if not findings_path.exists():
        errors.append("FINDINGS.md no existe")
    else:
        text = findings_path.read_text(encoding="utf-8", errors="replace")
        chain_lines = section_lines(text, "## Cadena")
        chain_has_rows = any(line.startswith("|") for line in chain_lines)
        if not (has_table_data(text) or chain_has_rows):
            errors.append("FINDINGS.md no tiene filas de hallazgos")
        if not chain_lines:
            errors.append("FINDINGS.md: la sección '## Cadena' está vacía")

    postmortem_text = ""
    postmortem_path = campaign / "POSTMORTEM.md"
    if not postmortem_path.exists():
        errors.append("POSTMORTEM.md no existe")
    else:
        postmortem_text = postmortem_path.read_text(
            encoding="utf-8", errors="replace"
        )
        lowered = postmortem_text.lower()
        for marker in PLACEHOLDERS:
            if marker.lower() in lowered:
                errors.append(f"POSTMORTEM.md conserva el placeholder '{marker}'")
        for heading in POSTMORTEM_SECTIONS:
            if heading not in postmortem_text:
                errors.append(f"POSTMORTEM.md: falta la sección '{heading}'")
    flags_found = actual_flag_files(campaign)
    if flags_found:
        if postmortem_text and _postmortem_says_no_flags(postmortem_text):
            errors.append(
                "POSTMORTEM.md declara que no se obtuvieron flags pero existe "
                + ", ".join(f"loot/{name}" for name in flags_found)
            )
        metrics_path = campaign / "metrics.md"
        if metrics_path.is_file():
            metrics_text = metrics_path.read_text(
                encoding="utf-8", errors="replace"
            )
            count = _metrics_flag_count(metrics_text)
            if count is not None and count != len(flags_found):
                errors.append(
                    f"metrics.md: 'flags obtenidos' dice {count} pero loot tiene "
                    f"{len(flags_found)} ("
                    + ", ".join(f"loot/{name}" for name in flags_found)
                    + ")"
                )
    from proof_gate import evaluate as proof_evaluate

    proof = proof_evaluate(campaign)
    if proof.get("mode") in {"enforce", "strict"} and proof.get("applicable"):
        for item in proof.get("blockers", []):
            errors.append(f"PROOF: {item}")
    if (
        os.environ.get("TALOS_PROOF_GATE", "warn").strip().lower() == "strict"
        and (
            not require_closed_status
            or str(state.get("STATUS", "")).upper() == "DONE"
        )
    ):
        open_assets: list[str] = []
        try:
            header, rows = read_table(campaign / "ASSETS.md")
            lowered = {str(name).strip().lower(): index for index, name in enumerate(header)}
            id_index = lowered.get("id")
            cov_index = lowered.get("cobertura")
            if id_index is not None and cov_index is not None:
                for row in rows:
                    if max(id_index, cov_index) >= len(row):
                        continue
                    coverage = str(row[cov_index]).strip().upper()
                    if coverage in {"SIN_PROBAR", "EN_CURSO"}:
                        asset_id = str(row[id_index]).strip()
                        if asset_id:
                            open_assets.append(asset_id)
        except (TableError, OSError):
            open_assets = []
        open_assets = sorted(set(open_assets))
        if open_assets:
            findings_path = campaign / "FINDINGS.md"
            try:
                findings_text = findings_path.read_text(
                    encoding="utf-8", errors="replace"
                )
            except OSError:
                findings_text = ""
            section = "\n".join(
                section_lines(findings_text, "## Superficie no probada")
            )
            missing = [asset_id for asset_id in open_assets if asset_id not in section]
            if not section or missing:
                errors.append(
                    "Falta en FINDINGS.md '## Superficie no probada' con los activos "
                    f"abiertos: {', '.join(open_assets if not section else missing)}"
                )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verifica el cierre documental de una campaña")
    parser.add_argument("campaign")
    parser.add_argument(
        "--ignore-status",
        action="store_true",
        help="comprobar documentos aunque STATE no esté DONE/BLOCKED",
    )
    args = parser.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    errors = check(campaign, require_closed_status=not args.ignore_status)
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
