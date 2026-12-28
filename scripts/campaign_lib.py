#!/usr/bin/env python3
"""Shared parsing/writing helpers for the campaign files.

The campaign record is deliberately plain markdown: the model reads it cheaply
and a human can audit it. This module is the single place that knows how the
tables are split on pipes and how cells are escaped.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from pathlib import Path

FACT_COLUMNS = ["ID", "tag", "hecho", "comando", "artefacto", "ts", "padre"]
LEGACY_INTENT_COLUMNS = [
    "ID",
    "estado",
    "sources",
    "accion",
    "cmd",
    "effect",
    "gate",
    "alineacion",
    "creada",
]
INTENT_COLUMNS = LEGACY_INTENT_COLUMNS + ["familia"]
LEGACY_DEADEND_COLUMNS = ["ID", "primitiva", "params_hash", "motivo", "fase", "fecha", "cambio"]
DEADEND_COLUMNS = LEGACY_DEADEND_COLUMNS + ["familia"]
METRIC_COLUMNS = [
    "iter",
    "fase",
    "intents_abiertas",
    "intents_dropped",
    "hechos_VERIFIED",
    "llamadas",
    "rechazos",
    "seg",
]
HINT_COLUMNS = ["fecha", "fase", "pista"]
LEGACY_ASSET_COLUMNS = [
    "ID",
    "tipo",
    "valor",
    "padre",
    "origen",
    "evidencia",
    "cobertura",
    "hechos",
]
ASSET_COLUMNS = LEGACY_ASSET_COLUMNS + ["motivo"]
HYPOTHESIS_COLUMNS = ["ID", "activos", "fuentes", "hipotesis", "prediccion", "prioridad", "estado"]
CREDENTIALS_FILENAME = "CREDENTIALS.md"
CRED_COLUMNS = [
    "ID",
    "tipo",
    "principal",
    "secreto_ref",
    "origen",
    "verificado_en",
    "pendiente",
    "estado",
]
CRED_TYPES = frozenset({"password", "hash", "ssh_key", "token", "cookie"})
CRED_STATES = frozenset({"ACTIVA", "AGOTADA", "REVOCADA"})
ASSET_TYPES = {
    "host",
    "port",
    "service",
    "vhost",
    "path",
    "api",
    "auth",
    "cred",
    "tunnel",
    "share",
    "cert",
    "subdomain",
    "endpoint",
    "url",
    "ssrf",
}
ASSET_COVERAGE = {"SIN_PROBAR", "EN_CURSO", "CUBIERTO", "DESCARTADO"}
HYPOTHESIS_STATES = {"NUEVA", "EN_PRUEBA", "DESCARTADA"}

SEP_CELL = "---"


class TableError(ValueError):
    pass


def artifact_paths(campaign: Path, raw: str) -> list[Path]:
    """Resolve an artifact cell into paths.

    FACTS/other tables may list several artifacts separated by commas or
    semicolons. Both are separators, so a literal ``a; b`` filename cannot be
    used to satisfy a multi-artifact citation.
    """
    text = str(raw or "").strip()
    if not text or text in {"—", "-"}:
        return []
    paths: list[Path] = []
    for chunk in text.replace(";", ",").split(","):
        part = chunk.strip()
        if not part:
            continue
        path = Path(part)
        if not path.is_absolute():
            path = campaign / path
        paths.append(path)
    return paths


def escape_cell(value: str) -> str:
    """Escape a cell for a markdown table row."""
    return str(value).replace("|", "\\|").replace("\n", " ").strip()


def split_md_row(line: str) -> list[str]:
    """Split a markdown table row on unescaped pipes.

    Only ``\\|`` is treated as an escape. Other backslashes (Windows paths,
    regexes) are preserved so commands survive a round trip.
    """
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    cells: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s) and s[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "|":
            cells.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    cells.append("".join(cur).strip())
    return cells


def is_separator(cells: list[str]) -> bool:
    if not cells:
        return False
    return all(c and set(c) <= set("-: ") and "-" in c for c in cells)


def render_table(header: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(escape_cell(c) for c in header) + " |"]
    out.append("| " + " | ".join(SEP_CELL for _ in header) + " |")
    for row in rows:
        cells = list(row) + [""] * (len(header) - len(row))
        out.append("| " + " | ".join(escape_cell(c) for c in cells[: len(header)]) + " |")
    return "\n".join(out)


def find_first_table(text: str) -> tuple[int, int] | None:
    """Return (start_line, end_line_exclusive) of the first contiguous table."""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.strip().startswith("|"):
            start = i
            break
    if start is None:
        return None
    end = start
    while end < len(lines) and lines[end].strip().startswith("|"):
        end += 1
    return start, end


def parse_table_block(block_lines: list[str]) -> tuple[list[str], list[list[str]]]:
    if not block_lines:
        raise TableError("empty table")
    header = split_md_row(block_lines[0])
    idx = 1
    if len(block_lines) > 1 and is_separator(split_md_row(block_lines[1])):
        idx = 2
    rows: list[list[str]] = []
    for line in block_lines[idx:]:
        cells = split_md_row(line)
        if is_separator(cells):
            continue
        rows.append(cells)
    return header, rows


def read_table(path: Path) -> tuple[list[str], list[list[str]]]:
    text = path.read_text(encoding="utf-8")
    span = find_first_table(text)
    if span is None:
        raise TableError(f"{path}: no markdown table found")
    lines = text.splitlines()
    return parse_table_block(lines[span[0] : span[1]])


def write_text_atomic(path: Path, text: str) -> None:
    """Write UTF-8 text through a sibling temp file and rename it into place."""
    mode = None
    try:
        mode = path.stat().st_mode & 0o777
    except FileNotFoundError:
        mode = None
    tmp = path.with_name(f"{path.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    if mode is not None:
        tmp.chmod(mode)
    tmp.replace(path)


def replace_first_table(path: Path, header: list[str], rows: list[list[str]]) -> None:
    """Replace the first markdown table in the file, preserving all other text."""
    text = path.read_text(encoding="utf-8")
    span = find_first_table(text)
    if span is None:
        raise TableError(f"{path}: no markdown table found")
    lines = text.splitlines()
    start, end = span
    new_lines = lines[:start] + render_table(header, rows).splitlines() + lines[end:]
    write_text_atomic(path, "\n".join(new_lines) + "\n")


def norm_header(header: list[str]) -> list[str]:
    return [c.strip().lower() for c in header]


def read_state(path: Path) -> dict[str, str]:
    """Parse the `KEY: value` lines at the top of STATE.md."""
    state: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return state
    for line in text.splitlines():
        if line.startswith("##"):
            break
        if ":" in line and not line.lstrip().startswith(("-", "*", "|")):
            key, _, value = line.partition(":")
            state[key.strip()] = value.strip()
    return state


def read_kv(path: Path) -> dict[str, str]:
    """Parse `- Key: value` bullets (used by TARGET.md)."""
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith(("- ", "* ")):
            stripped = stripped[2:].strip()
        if ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        key = key.strip().lower()
        if key:
            data[key] = value.strip()
    return data


GUARD_BLOCK_MARKERS: tuple[str, ...] = (
    "Presupuesto de acción agotado",
    "Presupuesto de iteración casi agotado",
    "Scope bloqueado:",
    "Bloqueado por el guard de TALOS",
    "Bloqueado por TALOS (política de archivos)",
    "Bloqueado por protección DLP",
    "Bloqueado por cuarentena compartida",
    "[TALOS POLICY] Scope bloqueado",
    "[TALOS POLICY] Bloqueado:",
    "[TALOS POLICY] No ejecutes hint.py",
    "No ejecutes hint.py",
)

_UNTRUSTED_REPLACEMENTS = (
    ("TALOS_UNTRUSTED_DATA", "TALOS-UNTRUSTED-DATA"),
    ("```", "[bloque]"),
    ("[TALOS POLICY]", "[aviso citado]"),
    ("# PIVOT OBLIGATORIO", "PIVOT citado"),
    ("=== fin ", "fin citado "),
    ("# DIGEST DE ESTADO", "digest citado"),
)


def clean_untrusted_inline(text: object, limit: int = 260) -> str:
    """Neutralize control/format characters and harness-looking markers."""
    value = "" if text is None else str(text)
    chars: list[str] = []
    for ch in value:
        if unicodedata.category(ch) in {"Cf", "Cc"}:
            chars.append(" ")
        else:
            chars.append(ch)
    cleaned = "".join(chars)
    for old, new in _UNTRUSTED_REPLACEMENTS:
        cleaned = cleaned.replace(old, new)
    cleaned = " ".join(cleaned.split())
    if limit < 1:
        return ""
    if len(cleaned) > limit:
        cleaned = cleaned[: max(0, limit - 1)] + "…"
    return cleaned


def result_plain_text(result_obj: object) -> str:
    if isinstance(result_obj, str):
        return result_obj
    if isinstance(result_obj, dict):
        content = result_obj.get("content")
        if isinstance(content, list):
            parts: list[str] = []
            for item in content:
                if isinstance(item, dict):
                    text = item.get("text", "")
                    if isinstance(text, str):
                        parts.append(text)
            return "\n".join(parts)
    return ""


def is_guard_block_result(result_obj: object) -> bool:
    text = result_plain_text(result_obj)
    return any(marker in text for marker in GUARD_BLOCK_MARKERS)


STATE_SCRIPT_BASENAMES = frozenset(
    {
        "campaign_state.py",
        "recon_state.py",
        "validate.py",
        "close_check.py",
        "campaign_batch.py",
    }
)
STATE_PYTHON_BASENAMES = frozenset({"python3", "python"})
BASH_WRAPPERS = frozenset(
    {
        "sudo",
        "doas",
        "env",
        "timeout",
        "nice",
        "nohup",
        "stdbuf",
        "command",
        "exec",
        "time",
    }
)
BASH_WRAPPER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "sudo": frozenset(
        {
            "-u",
            "-g",
            "-C",
            "-D",
            "-h",
            "-p",
            "-r",
            "-t",
            "-U",
            "--user",
            "--group",
            "--chdir",
            "--host",
            "--prompt",
            "--role",
            "--type",
            "--other-user",
        }
    ),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "stdbuf": frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
}


def _bash_basename(token: str) -> str:
    return token.replace("\\", "/").rsplit("/", 1)[-1]


def bash_words(segment: str) -> list[str]:
    words: list[str] = []
    current = ""
    quote: str | None = None
    escaped = False
    for ch in segment:
        if escaped:
            current += ch
            escaped = False
            continue
        if ch == "\\" and quote != "'":
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = None
            else:
                current += ch
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch in (" ", "\t", "\r", "\n"):
            if current:
                words.append(current)
                current = ""
            continue
        current += ch
    if current:
        words.append(current)
    return words


def split_bash_segments(command: str) -> list[str]:
    segments: list[str] = []
    current = ""
    quote: str | None = None
    escaped = False
    for ch in command:
        if escaped:
            current += ch
            escaped = False
            continue
        if ch == "\\" and quote != "'":
            current += ch
            escaped = True
            continue
        if quote:
            current += ch
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            current += ch
            continue
        if ch in (";", "|", "&", "\n"):
            if current.strip():
                segments.append(current)
            current = ""
            continue
        current += ch
    if current.strip():
        segments.append(current)
    return segments


def strip_bash_wrappers(tokens: list[str]) -> list[str]:
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
            index += 1
            continue
        cmd = _bash_basename(token).lower()
        if cmd not in BASH_WRAPPERS:
            break
        index += 1
        while index < len(tokens) and tokens[index].startswith("-"):
            flag = tokens[index]
            index += 1
            flags = BASH_WRAPPER_VALUE_FLAGS.get(cmd)
            if flags and flag in flags and index < len(tokens):
                index += 1
        if cmd == "timeout" and index < len(tokens):
            index += 1
    return tokens[index:]


def is_state_only_bash(command: str) -> bool:
    try:
        if not command or "`" in command or "$(" in command:
            return False
        segments = split_bash_segments(command)
        if not segments:
            return False
        saw_state_script = False
        for segment in segments:
            tokens = strip_bash_wrappers(bash_words(segment))
            if len(tokens) < 1:
                return False
            interp = _bash_basename(tokens[0]).lower()
            if interp == "cd":
                if (
                    len(tokens) != 2
                    or not tokens[1]
                    or tokens[1].startswith("-")
                    or re.search(r"[<>|&;`]", tokens[1])
                ):
                    return False
                continue
            if interp == "echo":
                if any(re.search(r"[<>]", token) for token in tokens):
                    return False
                continue
            if len(tokens) < 2:
                return False
            if interp not in STATE_PYTHON_BASENAMES:
                return False
            script = _bash_basename(tokens[1])
            if script not in STATE_SCRIPT_BASENAMES:
                return False
            saw_state_script = True
        return saw_state_script
    except Exception:
        return False


def is_tool_guard_block(tool_name: str, end_event: Mapping | None) -> bool:
    del tool_name
    if not isinstance(end_event, Mapping):
        return False
    if not bool(end_event.get("isError")):
        return False
    return is_guard_block_result(end_event.get("result"))
