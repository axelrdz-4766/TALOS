#!/usr/bin/env python3
"""Build a compact, read-only state digest for the iteration prompt.

The digest gives the agent the working set for one iteration (STATE header,
OPEN intent, source/recent facts, last intents/deadends, hints and recent
commands) without making it cat FACTS/INTENTS/STATE on every fresh context.
Full files remain the source of truth and the digest points to them.
"""
from __future__ import annotations

import os
import re
import sys
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_budget import status as budget_status  # noqa: E402
from campaign_lib import (  # noqa: E402
    clean_untrusted_inline,
    read_state,
    read_table,
)
from hypothesis_guard import hypothesis_age_iters  # noqa: E402
from validate import parse_sources  # noqa: E402

MAX_FACTS = 12
MAX_CLOSED_INTENTS = 4
MAX_DEADENDS = 5
MAX_HINTS = 3
MAX_CMD_LINES = 3
MAX_OPEN_ASSETS = 8
MAX_PENDING_HYPOTHESES = 6
MAX_ENTITY_ASSETS = 10
MAX_FAMILIES = 8
COVERAGE_ORDER = ("SIN_PROBAR", "EN_CURSO", "CUBIERTO", "DESCARTADO")


def one_line(value, limit: int) -> str:
    return clean_untrusted_inline(value, limit)


def columns(header: list[str]) -> dict[str, int]:
    return {name.strip().lower(): i for i, name in enumerate(header)}


def cell(row: list[str], index: dict[str, int] | None, name: str, default: str = "—") -> str:
    key = name.lower()
    if not index or key not in index:
        return default
    i = index[key]
    return row[i] if i < len(row) and row[i].strip() else default


def read_table_safe(path: Path):
    if not path.exists():
        return [], []
    try:
        return read_table(path)
    except Exception:
        return [], []


def board_todo_line(campaign: Path, state: dict) -> str | None:
    phase = str(state.get("PHASE", "") or "").upper()
    if phase not in {"F5", "F6"}:
        return None
    for filename, label in (
        ("BOARD-privesc-windows.md", "Windows"),
        ("BOARD-privesc-linux.md", "Linux"),
    ):
        header, rows = read_table_safe(campaign / filename)
        if not rows:
            continue
        index = columns(header).get("estado")
        if index is None:
            continue
        todo = 0
        for row in rows:
            if len(row) > index and row[index].strip().upper() == "TODO":
                todo += 1
        return (
            f"- Tablero {label} ({phase}): {todo}/{len(rows)} filas TODO; "
            "actualizá estados y evidencia (TODO no prueba cobertura)."
        )
    return None


_PROTECTED_HEADINGS = (
    "## STATE (cabecera)",
    "## INTENCIÓN(ES) OPEN",
    "## PRESUPUESTO DE CAMPAÑA",
    "## ÚLTIMO INTENTO INCOMPLETO",
    "## TÚNELES Y JOBS EN SEGUNDO PLANO",
    "## ALERTAS ANTI-SEÑUELO / FAKE WINS",
    "## TABLERO",
)


def enforce_digest_limit(text: str, max_chars: int) -> str:
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    blocks = text.split("\n\n")

    def heading(block: str) -> str:
        stripped = block.lstrip()
        return stripped.splitlines()[0] if stripped else ""

    def protected(block: str) -> bool:
        first = heading(block)
        return any(first.startswith(item) for item in _PROTECTED_HEADINGS)

    def droppable_order(block: str) -> int:
        first = heading(block)
        if "## FAMILIAS" in first:
            return 0
        if "## RESUMEN POR ACTIVO" in first:
            return 1
        if "## DEADENDS RECIENTES" in first:
            return 2
        if "## HECHOS" in first:
            return 3
        return 4

    while len("\n\n".join(blocks)) > max_chars:
        candidates = [
            index
            for index, block in enumerate(blocks)
            if not protected(block) and len(block.splitlines()) > 1
        ]
        if not candidates:
            break
        index = min(
            candidates,
            key=lambda item: (droppable_order(blocks[item]), -item),
        )
        lines = blocks[index].splitlines()
        blocks[index] = "\n".join(lines[:-1])
    result = "\n\n".join(blocks)
    if len(result) > max_chars:
        suffix = "\n[...digest recortado por presupuesto...]"
        if max_chars <= len(suffix):
            return result[:max_chars]
        result = result[: max_chars - len(suffix)] + suffix
    return result


def section(text: str, title: str) -> list[str]:
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.strip() == f"## {title}":
            start = i + 1
            break
    if start is None:
        return []
    out = []
    for line in lines[start:]:
        if line.startswith("## "):
            break
        if line.strip():
            out.append(line.rstrip())
    return out


def build(campaign: Path) -> str:
    now_dt = datetime.now().astimezone()
    state_path = campaign / "STATE.md"
    state_text = state_path.read_text(encoding="utf-8") if state_path.exists() else ""
    state = read_state(state_path)
    lines = [
        f"# DIGEST DE ESTADO (auto, {now_dt.isoformat(timespec='seconds')})",
        "",
        "Usá este digest como fuente primaria de la iteración. No re-leas completos "
        "`FACTS.md`, `INTENTS.md`, `STATE.md` ni `HINTS.md` salvo que falte un dato; abrí "
        "solo el archivo/sección que necesites. `metodologia.md` es de consulta por secciones. "
        "El digest no reemplaza la evidencia en disco.",
        "",
        "## STATE (cabecera)",
    ]
    for key, value in state.items():
        lines.append(f"- {key}: {value or '—'}")
    aggressive_path = campaign / "logs" / "aggressive.json"
    try:
        aggressive = json.loads(aggressive_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        aggressive = None
    if (
        isinstance(aggressive, dict)
        and isinstance(aggressive.get("level"), int)
        and 1 <= aggressive["level"] <= 10
    ):
        lines.append(f"- Nivel agresión del harness: {aggressive['level']}/10")

    progress_path = campaign / "logs" / "progress.json"
    try:
        progress = json.loads(progress_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        progress = None
    if isinstance(progress, dict):
        try:
            productive_streak = int(progress.get("productive_streak", 0) or 0)
            phase_streak = int(progress.get("phase_streak", 0) or 0)
        except (TypeError, ValueError):
            productive_streak = 0
            phase_streak = 0
        if productive_streak > 0:
            lines.append(
                "- Racha sin VERIFIED productivo: "
                f"{productive_streak} global · {phase_streak} en fase actual "
                "(barridos 404/sin diferencial no cuentan)"
            )

    try:
        budget = budget_status(campaign)
    except Exception:
        budget = {"available": False}
    if budget.get("available"):
        lines += ["", "## PRESUPUESTO DE CAMPAÑA", f"- {budget['line']}"]
        if budget["assessment"]["verdict"] == "WARN":
            lines.append(
                "- ATENCIÓN: presupuesto cerca del límite. Cerrá lo abierto, evitá "
                "barridos nuevos y priorizá la intención que más desbloquea."
            )

    recon_latest = campaign / "logs" / "recon" / "latest.json"
    if recon_latest.is_file():
        try:
            recon = json.loads(recon_latest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            recon = {}
        if isinstance(recon, dict):
            lines += [
                "",
                "## RECON AUTO (último pass)",
                f"- {recon.get('generated_at', '—')} · bases "
                f"{recon.get('bases_probed', 0)}/{recon.get('bases_total', 0)} · SSRF "
                f"{recon.get('ssrf_probed', 0)}/{recon.get('ssrf_total', 0)} · outliers "
                f"{recon.get('outliers', 0)} · vhosts auto-aprobados "
                f"{recon.get('scope_auto_added', 0)} · errores "
                f"{len(recon.get('errors') or [])}",
                "- Convertí los outliers en hechos CTRL/VER y activos; el detalle "
                "está en `logs/recon/latest.json` y en los records de `logs/recon/auto/`.",
            ]

    objective = campaign / "OBJECTIVE.md"
    if objective.exists():
        lines += ["", "## OBJECTIVE", one_line(objective.read_text(encoding="utf-8"), 700)]

    caps = section(state_text, "CAPS")
    if caps:
        lines += ["", "## CAPS", *caps[:12]]

    fact_header, fact_rows = read_table_safe(campaign / "FACTS.md")
    fact_index = columns(fact_header)
    intents_header, intent_rows = read_table_safe(campaign / "INTENTS.md")
    intent_index = columns(intents_header)

    open_intents = [
        row for row in intent_rows
        if cell(row, intent_index, "estado") == "OPEN"
    ]
    lines += ["", "## INTENCIÓN(ES) OPEN"]
    if not open_intents:
        lines.append("- ninguna (creá exactamente una según el protocolo)")
    for row in open_intents:
        iid = cell(row, intent_index, "ID")
        sources = cell(row, intent_index, "sources")
        lines += [
            f"### {iid} · familia={cell(row, intent_index, 'familia')} · gate={cell(row, intent_index, 'gate')}",
            f"- SOURCES: {sources}",
            f"- ACCIÓN: {one_line(cell(row, intent_index, 'accion'), 500)}",
            f"- CMD: {one_line(cell(row, intent_index, 'cmd'), 600)}",
            f"- EFFECT: {cell(row, intent_index, 'effect')}",
        ]

    asset_header, asset_rows = read_table_safe(campaign / "ASSETS.md")
    asset_index = columns(asset_header)
    if asset_header:
        counts = Counter(cell(row, asset_index, "cobertura") for row in asset_rows)
        summary = " · ".join(f"{name}={counts.get(name, 0)}" for name in COVERAGE_ORDER)
        lines += ["", "## ACTIVOS Y COBERTURA", f"- Total: {len(asset_rows)} · {summary}"]
        pending_assets = [
            row for row in asset_rows
            if cell(row, asset_index, "cobertura") in {"SIN_PROBAR", "EN_CURSO"}
        ]
        for row in pending_assets[:MAX_OPEN_ASSETS]:
            lines.append(
                f"- {cell(row, asset_index, 'ID')} [{cell(row, asset_index, 'tipo')}] "
                f"{one_line(cell(row, asset_index, 'valor'), 160)} · "
                f"cobertura={cell(row, asset_index, 'cobertura')} · "
                f"padre={cell(row, asset_index, 'padre')} · "
                f"hechos={cell(row, asset_index, 'hechos')} · "
                f"motivo={one_line(cell(row, asset_index, 'motivo'), 160) or '—'}"
            )
        if len(pending_assets) > MAX_OPEN_ASSETS:
            lines.append(f"- … y {len(pending_assets) - MAX_OPEN_ASSETS} activo(s) pendiente(s) más.")

    hypothesis_header, hypothesis_rows = read_table_safe(campaign / "HYPOTHESES.md")
    hypothesis_index = columns(hypothesis_header)
    if hypothesis_header:
        pending_hypotheses = [
            row for row in hypothesis_rows
            if cell(row, hypothesis_index, "estado") in {"NUEVA", "EN_PRUEBA"}
        ]

        def priority(row: list[str]) -> int:
            try:
                return int(cell(row, hypothesis_index, "prioridad"))
            except ValueError:
                return 9999

        pending_hypotheses.sort(key=priority)
        lines += ["", "## HIPÓTESIS PENDIENTES"]
        if not pending_hypotheses:
            lines.append("- ninguna")
        for row in pending_hypotheses[:MAX_PENDING_HYPOTHESES]:
            try:
                age = hypothesis_age_iters(row, fact_rows, intent_rows, now_dt)
            except Exception:
                age = 0
            lines.append(
                f"- {cell(row, hypothesis_index, 'ID')} "
                f"activos={cell(row, hypothesis_index, 'activos')} · "
                f"prioridad={cell(row, hypothesis_index, 'prioridad')} · "
                f"edad_iters={age} · "
                f"estado={cell(row, hypothesis_index, 'estado')} · "
                f"{one_line(cell(row, hypothesis_index, 'hipotesis'), 300)} "
                f"(prueba: {one_line(cell(row, hypothesis_index, 'prediccion'), 180)})"
            )
        if len(pending_hypotheses) > MAX_PENDING_HYPOTHESES:
            lines.append(
                f"- … y {len(pending_hypotheses) - MAX_PENDING_HYPOTHESES} hipótesis más."
            )

    source_ids: list[str] = []
    for row in open_intents:
        source_ids.extend(parse_sources(cell(row, intent_index, "sources", "")))

    facts_by_id = {
        cell(row, fact_index, "ID"): row for row in fact_rows
    }
    selected: list[list[str]] = []
    seen: set[str] = set()
    if "F-001" in facts_by_id:
        selected.append(facts_by_id["F-001"])
        seen.add("F-001")
    for fid in source_ids:
        if fid in facts_by_id and fid not in seen:
            selected.append(facts_by_id[fid])
            seen.add(fid)
    for row in fact_rows[-MAX_FACTS:]:
        fid = cell(row, fact_index, "ID")
        if fid not in seen:
            selected.append(row)
            seen.add(fid)

    lines += ["", "## HECHOS (fuentes de la intención + recientes)"]
    if not selected:
        lines.append("- sin hechos legibles en FACTS.md")
    for row in selected:
        fid = cell(row, fact_index, "ID")
        lines.append(
            f"- {fid} [{cell(row, fact_index, 'tag')}] "
            f"{one_line(cell(row, fact_index, 'hecho'), 450)} "
            f"(art: {one_line(cell(row, fact_index, 'artefacto'), 160)}; "
            f"padre: {cell(row, fact_index, 'padre')}; ts: {cell(row, fact_index, 'ts')})"
        )

    closed = [
        row for row in intent_rows
        if cell(row, intent_index, "estado") in {"DONE", "DROPPED"}
    ][-MAX_CLOSED_INTENTS:]
    if closed:
        lines += ["", "## ÚLTIMAS INTENCIONES CERRADAS"]
        for row in closed:
            lines.append(
                f"- {cell(row, intent_index, 'ID')} [{cell(row, intent_index, 'estado')}] "
                f"familia={cell(row, intent_index, 'familia')} · "
                f"{one_line(cell(row, intent_index, 'accion'), 260)}"
            )

    dead_header, dead_rows = read_table_safe(campaign / "DEADENDS.md")
    dead_index = columns(dead_header)
    if dead_rows:
        lines += ["", "## DEADENDS RECIENTES (no repetir sin cambio)"]
        for row in dead_rows[-MAX_DEADENDS:]:
            lines.append(
                f"- {cell(row, dead_index, 'ID')} familia={cell(row, dead_index, 'familia')} "
                f"{one_line(cell(row, dead_index, 'motivo'), 260)} "
                f"→ {one_line(cell(row, dead_index, 'cambio'), 180)}"
            )

    hint_header, hint_rows = read_table_safe(campaign / "HINTS.md")
    hint_index = columns(hint_header)
    if hint_rows:
        lines += ["", "## PISTAS HUMANAS RECIENTES"]
        for row in hint_rows[-MAX_HINTS:]:
            lines.append(
                f"- {cell(row, hint_index, 'fecha')} [{cell(row, hint_index, 'fase')}] "
                f"{one_line(cell(row, hint_index, 'pista'), 400)}"
            )

    last_cmds = section(state_text, "LAST CMDS")[:MAX_CMD_LINES]
    if last_cmds:
        lines += ["", "## ÚLTIMOS COMANDOS (no repetir)"]
        lines += [f"- {one_line(line[2:] if line.startswith('- ') else line, 400)}" for line in last_cmds]

    checkpoint_path = campaign / "logs" / "AUTO_CHECKPOINT.json"
    try:
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        checkpoint = None
    if isinstance(checkpoint, dict) and checkpoint.get("kind") == "incomplete_checkpoint":
        lines += [
            "",
            "## ÚLTIMO INTENTO INCOMPLETO (registro del harness, NO prueba éxito ni flags)",
        ]
        lines.append(
            "- "
            + clean_untrusted_inline(
                "iter "
                + str(checkpoint.get("iteration", "?"))
                + " · "
                + str(checkpoint.get("reason", "")),
                200,
            )
        )
        calls = checkpoint.get("last_calls")
        if isinstance(calls, list):
            for call in calls[:8]:
                if not isinstance(call, dict):
                    continue
                cmd = clean_untrusted_inline(str(call.get("cmd", "")), 160)
                out = clean_untrusted_inline(str(call.get("out", "")), 110)
                if out:
                    lines.append(f"- bash: {cmd} → {out}")
                else:
                    lines.append(f"- bash: {cmd}")
        files_touched = checkpoint.get("files_touched")
        if isinstance(files_touched, list) and files_touched:
            joined = ", ".join(
                str(item.get("path", ""))
                for item in files_touched[:10]
                if isinstance(item, dict)
            )
            if joined:
                lines.append(
                    "- Archivos locales tocados: "
                    + clean_untrusted_inline(joined, 300)
                )

    def _coverage_rank(row: list[str]) -> int:
        coverage = cell(row, asset_index, "cobertura")
        try:
            return COVERAGE_ORDER.index(coverage)
        except ValueError:
            return len(COVERAGE_ORDER)

    ranked_assets = sorted(
        asset_rows,
        key=lambda row: (_coverage_rank(row), cell(row, asset_index, "ID")),
    )[:MAX_ENTITY_ASSETS]
    if ranked_assets:
        lines += [
            "",
            "## RESUMEN POR ACTIVO (memoria de sesiones anteriores — IDs de hechos)",
        ]
        for row in ranked_assets:
            aid = cell(row, asset_index, "ID")
            linked = set(re.findall(r"\bF-\d+\b", cell(row, asset_index, "hechos")))
            if aid and aid not in {"—", "-"}:
                pattern = re.compile(r"\b" + re.escape(aid) + r"\b")
                for fact_row in fact_rows:
                    if cell(fact_row, fact_index, "tag") != "VERIFIED":
                        continue
                    if pattern.search(cell(fact_row, fact_index, "hecho")):
                        fid = cell(fact_row, fact_index, "ID")
                        if fid:
                            linked.add(fid)

            def _fact_number(item: str) -> int:
                try:
                    return int(item.split("-", 1)[1])
                except (ValueError, IndexError):
                    return 10**9

            ids = sorted(linked, key=_fact_number)
            if len(ids) > 12:
                ids_text = ",".join(ids[:12]) + f" (+{len(ids) - 12} más)"
            else:
                ids_text = ",".join(ids) if ids else "—"
            tipo = clean_untrusted_inline(cell(row, asset_index, "tipo"), 30)
            cobertura = clean_untrusted_inline(
                cell(row, asset_index, "cobertura"), 20
            )
            valor = clean_untrusted_inline(cell(row, asset_index, "valor"), 60)
            lines.append(
                f"- {aid} [{tipo}, {cobertura}] {valor} · hechos: {ids_text}"
            )

    families: dict[str, dict] = {}
    if "familia" in intent_index:
        for row in intent_rows:
            family = cell(row, intent_index, "familia")
            if not family or family in {"—", "-"}:
                continue
            info = families.setdefault(
                family,
                {"total": 0, "dropped": 0, "done": 0, "open": 0, "ids": []},
            )
            info["total"] += 1
            estado = cell(row, intent_index, "estado")
            if estado == "DROPPED":
                info["dropped"] += 1
            elif estado == "DONE":
                info["done"] += 1
            elif estado == "OPEN":
                info["open"] += 1
            iid = cell(row, intent_index, "ID")
            if iid:
                info["ids"].append(iid)
    if families:
        failed_by_parent: dict[str, int] = {}
        for fact_row in fact_rows:
            if cell(fact_row, fact_index, "tag") != "FAILED":
                continue
            padre = cell(fact_row, fact_index, "padre")
            failed_by_parent[padre] = failed_by_parent.get(padre, 0) + 1
        family_rows = []
        for family, info in families.items():
            failed = sum(failed_by_parent.get(iid, 0) for iid in info["ids"])
            tdi = min(
                100,
                15 * info["dropped"]
                + 5 * failed
                + (20 if info["open"] > 0 else 0),
            )
            family_rows.append((family, tdi, info, failed))
        family_rows.sort(key=lambda item: (-item[1], item[0]))
        lines += ["", "## FAMILIAS: INTENTOS Y DIFICULTAD (TDI)"]
        for family, tdi, info, failed in family_rows[:MAX_FAMILIES]:
            closed = info["done"] + info["dropped"]
            lines.append(
                f"- familia={clean_untrusted_inline(family, 60)} · TDI={tdi} · "
                f"intents={closed}/{info['total']} "
                f"(DROPPED={info['dropped']}, OPEN={info['open']}) · "
                f"FAILED_facts={failed}"
            )

    if (campaign / "CREDENTIALS.md").is_file():
        try:
            from credentials import summary_for_digest

            credential_lines = summary_for_digest(campaign, limit=6)
        except Exception:
            credential_lines = []
        if credential_lines:
            lines += ["", "## CREDENCIALES (solo referencias, sin secretos)"]
            lines.extend(credential_lines)
            lines.append(
                "- Los valores de credenciales están fuera del prompt en ficheros "
                "con permisos 0600; no los escribas en FACTS.md, comandos ni POSTMORTEM."
            )

    tools_ok = False
    present_tool_lines: list[str] = []
    missing_tool_names: list[str] = []
    priority_missing_hints: tuple[str, ...] = ()
    try:
        from tool_caps import PRIORITY_MISSING_HINTS, capabilities_summary, get_caps

        caps = get_caps(campaign, refresh=False)
        present_tool_lines, missing_tool_names = capabilities_summary(
            caps, max_missing=max(len(caps), 6)
        )
        priority_missing_hints = PRIORITY_MISSING_HINTS
        tools_ok = True
    except Exception:
        tools_ok = False
    if tools_ok:
        lines += ["", "## HERRAMIENTAS OPCIONALES INSTALADAS"]
        lines.extend(present_tool_lines[:12])
        priority_missing = [
            name
            for name in priority_missing_hints
            if name in missing_tool_names
        ]
        lines.append(
            "- No instaladas en este host (no intentes invocarlas sin instalar): "
            + (", ".join(priority_missing) if priority_missing else "ninguna")
        )

    try:
        import playbook_index

        suggested_playbooks = playbook_index.suggest_playbooks(
            campaign, limit=3, min_hits=2
        )
    except Exception:
        suggested_playbooks = []
    if suggested_playbooks:
        lines += ["", "## PLAYBOOKS SUGERIDOS POR EVIDENCIA"]
        for item in suggested_playbooks:
            lines.append(
                f"- _playbooks/{item.get('file', '')} · "
                f"tags={','.join(str(tag) for tag in item.get('tags', []))} · "
                f"evidencia: {','.join(str(fid) for fid in item.get('facts', []))}"
            )

    try:
        import jobs

        active_jobs = jobs.list_jobs(campaign, active_only=True, healthcheck=True)
    except Exception:
        active_jobs = []
    if active_jobs:
        lines += ["", "## TÚNELES Y JOBS EN SEGUNDO PLANO"]
        for item in active_jobs[:4]:
            job_id = clean_untrusted_inline(str(item.get("job_id", "")), 40)
            name = clean_untrusted_inline(str(item.get("name", "")), 40)
            ports = [int(p) for p in item.get("ports", []) if str(p).isdigit()]
            ports_up = [int(p) for p in item.get("ports_up", []) if str(p).isdigit()]
            intent_id = clean_untrusted_inline(str(item.get("intent_id", "") or "-"), 40)
            keep = 1 if item.get("keep") else 0
            if ports:
                listening = (
                    ",".join(str(p) for p in ports_up) if ports_up else "arrancando"
                )
                lines.append(
                    f"- {job_id} · {name} · puertos={','.join(str(p) for p in ports)} · "
                    f"escuchando={listening} · intent={intent_id} · keep={keep}"
                )
            else:
                lines.append(
                    f"- {job_id} · {name} · puertos=- · estado=activo · "
                    f"intent={intent_id} · keep={keep}"
                )

    try:
        decoy_data = json.loads(
            (campaign / "logs" / "DECOY_ALERTS.json").read_text(encoding="utf-8")
        )
        decoy_alerts = (
            decoy_data.get("alerts", []) if isinstance(decoy_data, dict) else []
        )
        if not isinstance(decoy_alerts, list):
            decoy_alerts = []
    except Exception:
        decoy_alerts = []
    if decoy_alerts:
        lines += ["", "## ALERTAS ANTI-SEÑUELO / FAKE WINS"]
        for alert in decoy_alerts[:4]:
            if not isinstance(alert, dict):
                continue
            severity = clean_untrusted_inline(str(alert.get("severity", "warn")), 20)
            kind = clean_untrusted_inline(str(alert.get("kind", "")), 40)
            summary = clean_untrusted_inline(str(alert.get("summary", "")), 220)
            lines.append(f"- [{severity}] {kind}: {summary}")
        if len(decoy_alerts) > 4:
            lines.append(
                f"(y {len(decoy_alerts) - 4} alertas más en logs/DECOY_ALERTS.json)"
            )

    board_line = board_todo_line(campaign, state)
    if board_line:
        lines += ["", "## TABLERO", board_line]

    lines += [
        "",
        "## DETALLE COMPLETO",
        "- Archivos: `STATE.md`, `OBJECTIVE.md`, `FACTS.md`, `INTENTS.md`, `DEADENDS.md`, `HINTS.md`, "
        "`ASSETS.md`, `HYPOTHESES.md`.",
        "- Metodología: `metodologia.md` (consultar la sección necesaria, no releer completa por inercia).",
        "- Tablero: `BOARD-privesc-linux.md` / `BOARD-privesc-windows.md` si la fase es F5/F6.",
        "- Playbooks: `_playbooks/`.",
    ]
    try:
        max_chars = int(
            os.environ.get("TALOS_DIGEST_MAX_CHARS", "24000") or "24000"
        )
    except ValueError:
        max_chars = 24000
    if max_chars <= 0:
        max_chars = 24000
    return enforce_digest_limit("\n".join(lines), max_chars)


def main() -> int:
    if len(sys.argv) != 2:
        print("uso: context_digest.py <campaña>", file=sys.stderr)
        return 2
    campaign = Path(sys.argv[1]).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    print(build(campaign))
    return 0


if __name__ == "__main__":
    sys.exit(main())
