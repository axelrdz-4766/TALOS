#!/usr/bin/env python3
"""Pre-execution validation for a campaign (FACTS/INTENTS/TARGET/STATE).

Exit codes
    0  valid (or only warnings)
    1  invalid intent / malformed campaign record
    2  at least one OPEN intent has a pending human gate

The rules enforced here are intentionally structural. Whether a command really
produced its claimed effect is a human/agent discipline and is checked by the
evidence artifacts, not by this script.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import (  # noqa: E402
    ASSET_COLUMNS,
    ASSET_COVERAGE,
    ASSET_TYPES,
    CRED_COLUMNS,
    CRED_STATES,
    CRED_TYPES,
    CREDENTIALS_FILENAME,
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    HYPOTHESIS_COLUMNS,
    HYPOTHESIS_STATES,
    INTENT_COLUMNS,
    LEGACY_ASSET_COLUMNS,
    LEGACY_DEADEND_COLUMNS,
    LEGACY_INTENT_COLUMNS,
    METRIC_COLUMNS,
    TableError,
    norm_header,
    read_kv,
    read_state,
    read_table,
)
from state_integrity import compare_manifest  # noqa: E402
from target_epoch import epoch_sets, load_epochs  # noqa: E402

FACT_TAGS = {"VERIFIED", "FAILED", "PROVISIONAL", "GATE_APROBADO", "GATE_PENDIENTE"}
SOURCE_OK = {"VERIFIED", "FAILED", "GATE_APROBADO"}
INTENT_STATES = {"OPEN", "DONE", "DROPPED"}
REQUIRED_STATE = ["TARGET", "PHASE", "AUTONOMY", "STATUS"]
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HTB_HOST_RE = re.compile(r"\b[a-zA-Z0-9][a-zA-Z0-9._-]*\.htb\b", re.I)
FACT_ID_RE = re.compile(r"^F-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$")
INTENT_ID_RE = re.compile(r"^I-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$")
ASSET_ID_RE = re.compile(r"^A-\d+$")
ASSET_RANGE_RE = re.compile(r"^(A-\d+)\.\.(A-\d+)$")
HYPOTHESIS_ID_RE = re.compile(r"^H-\d+$")
CRED_ID_RE = re.compile(r"^C-\d{3,}$")
RANGE_RE = re.compile(r"^(F-\d+)\.\.(F-\d+)$")


def parse_sources(value: str) -> list[str]:
    out: list[str] = []
    for part in re.split(r"[,\s]+", value.strip()):
        if not part or part in {"—", "-"}:
            continue
        m = RANGE_RE.match(part)
        if m:
            a = int(m.group(1)[2:])
            b = int(m.group(2)[2:])
            if b >= a and b - a <= 500:
                for n in range(a, b + 1):
                    out.append(f"F-{n:03d}")
                continue
        out.append(part)
    return out


def parse_asset_refs(value: str) -> list[str]:
    out: list[str] = []
    for part in re.split(r"[,\s]+", value.strip()):
        if not part or part in {"—", "-"}:
            continue
        match = ASSET_RANGE_RE.match(part)
        if match:
            start = int(match.group(1)[2:])
            end = int(match.group(2)[2:])
            if end >= start and end - start <= 500:
                out.extend(f"A-{n:03d}" for n in range(start, end + 1))
            continue
        out.append(part)
    return out


def numeric_id(item_id: str) -> int | None:
    m = re.search(r"(\d+)", item_id)
    return int(m.group(1)) if m else None


def _rows(header: list[str], rows: list[list[str]], expected: list[str], errors: list[str], name: str):
    if norm_header(header) != norm_header(expected):
        errors.append(
            f"{name}: encabezado inválido. Esperado {expected}, recibido {header}. "
            "Si la caja es legacy, ejecuta scripts/migrate_campaign.py."
        )
    return rows


def load(campaign: Path) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    facts: dict[str, dict] = {}
    intents: dict[str, dict] = {}

    if not campaign.is_dir():
        return {
            "errors": [f"no existe la carpeta {campaign}"],
            "warnings": [],
            "facts": {},
            "intents": {},
            "state": {},
            "gate_pending": [],
            "target": {},
        }

    # ---------------- FACTS ----------------
    facts_path = campaign / "FACTS.md"
    if not facts_path.exists():
        errors.append("FACTS.md no existe")
    else:
        try:
            header, rows = read_table(facts_path)
        except TableError as exc:
            errors.append(f"FACTS.md: {exc}")
            header, rows = [], []
        _rows(header, rows, FACT_COLUMNS, errors, "FACTS.md")
        for n, cells in enumerate(rows, 1):
            if len(cells) != len(FACT_COLUMNS):
                errors.append(
                    f"FACTS.md fila {n}: {len(cells)} columnas, se esperan {len(FACT_COLUMNS)} "
                    "(escapa los pipes internos como \\|)"
                )
                cells = (cells + [""] * len(FACT_COLUMNS))[: len(FACT_COLUMNS)]
            fid, tag, hecho, comando, artefacto, ts, padre = cells
            if not FACT_ID_RE.match(fid):
                errors.append(f"FACTS.md fila {n}: ID inválido '{fid}'")
            if fid in facts:
                errors.append(f"FACTS.md: ID duplicado {fid}")
            if tag not in FACT_TAGS:
                errors.append(f"{fid}: tag inválido '{tag}' (permitidos: {sorted(FACT_TAGS)})")
            if not hecho or hecho in {"—", "-"}:
                errors.append(f"{fid}: 'hecho' vacío")
            if not artefacto and tag in {"VERIFIED", "FAILED"}:
                errors.append(f"{fid}: hecho {tag} sin artefacto")
            facts[fid] = {
                "id": fid,
                "tag": tag,
                "hecho": hecho,
                "comando": comando,
                "artefacto": artefacto,
                "ts": ts,
                "padre": padre,
            }

    # ---------------- INTENTS ----------------
    intent_has_family = True
    intents_path = campaign / "INTENTS.md"
    if not intents_path.exists():
        errors.append("INTENTS.md no existe")
    else:
        intent_has_family = True
        try:
            header, rows = read_table(intents_path)
        except TableError:
            # An empty campaign (only template header) is allowed: read_table
            # works because the header rows are a table.
            header, rows = [], []
            errors.append("INTENTS.md: no se encontró tabla válida")
        if norm_header(header) == norm_header(INTENT_COLUMNS):
            intent_columns = INTENT_COLUMNS
        elif norm_header(header) == norm_header(LEGACY_INTENT_COLUMNS):
            intent_columns = LEGACY_INTENT_COLUMNS
            intent_has_family = False
        else:
            errors.append(
                f"INTENTS.md: encabezado inválido. Esperado {INTENT_COLUMNS} "
                f"(SCHEMA 3) o {LEGACY_INTENT_COLUMNS} (SCHEMA 2), recibido {header}"
            )
            intent_columns = INTENT_COLUMNS
        for n, cells in enumerate(rows, 1):
            if len(cells) != len(intent_columns):
                errors.append(
                    f"INTENTS.md fila {n}: {len(cells)} columnas, se esperan {len(intent_columns)} "
                    "(escapa los pipes internos como \\|)"
                )
                cells = (cells + [""] * len(intent_columns))[: len(intent_columns)]
            if intent_has_family:
                iid, estado, sources, accion, cmd, effect, gate, alineacion, creada, familia = cells
            else:
                iid, estado, sources, accion, cmd, effect, gate, alineacion, creada = cells
                familia = "—"
            if not INTENT_ID_RE.match(iid):
                errors.append(f"INTENTS.md fila {n}: ID inválido '{iid}'")
            if iid in intents:
                errors.append(f"INTENTS.md: ID duplicado {iid}")
            if estado not in INTENT_STATES:
                errors.append(f"{iid}: estado inválido '{estado}'")
            intents[iid] = {
                "id": iid,
                "estado": estado,
                "sources": sources,
                "accion": accion,
                "cmd": cmd,
                "effect": effect,
                "gate": gate,
                "alineacion": alineacion,
                "creada": creada,
                "familia": familia,
            }

    # ---------------- ASSETS / HYPOTHESES ----------------
    assets: dict[str, dict] = {}
    hypotheses: dict[str, dict] = {}
    asset_keys: dict[tuple[str, str, str], str] = {}
    assets_path = campaign / "ASSETS.md"
    if assets_path.exists():
        try:
            header, rows = read_table(assets_path)
        except TableError as exc:
            errors.append(f"ASSETS.md: {exc}")
            header, rows = [], []
        if norm_header(header) == norm_header(ASSET_COLUMNS):
            asset_columns = ASSET_COLUMNS
        elif norm_header(header) == norm_header(LEGACY_ASSET_COLUMNS):
            asset_columns = LEGACY_ASSET_COLUMNS
        else:
            errors.append(
                f"ASSETS.md: encabezado inválido. Esperado {ASSET_COLUMNS} "
                f"(o legacy {LEGACY_ASSET_COLUMNS}), recibido {header}"
            )
            asset_columns = ASSET_COLUMNS
        has_motivo = norm_header(asset_columns) == norm_header(ASSET_COLUMNS)
        for n, cells in enumerate(rows, 1):
            if len(cells) != len(asset_columns):
                errors.append(
                    f"ASSETS.md fila {n}: {len(cells)} columnas, se esperan "
                    f"{len(asset_columns)} (escapa los pipes internos como \\|)"
                )
                cells = (cells + [""] * len(asset_columns))[: len(asset_columns)]
            if has_motivo:
                aid, tipo, valor, padre, origen, evidencia, cobertura, hechos, motivo = cells
            else:
                aid, tipo, valor, padre, origen, evidencia, cobertura, hechos = cells
                motivo = "—"
            motivo = motivo.strip() or "—"
            if not ASSET_ID_RE.match(aid):
                errors.append(f"ASSETS.md fila {n}: ID inválido '{aid}'")
            if aid in assets:
                errors.append(f"ASSETS.md: ID duplicado {aid}")
            if tipo not in ASSET_TYPES:
                errors.append(f"{aid}: tipo inválido '{tipo}' (permitidos: {sorted(ASSET_TYPES)})")
            if not valor or valor in {"—", "-"}:
                errors.append(f"{aid}: 'valor' vacío")
            if not origen or origen in {"—", "-"}:
                errors.append(f"{aid}: 'origen' vacío")
            if not evidencia or evidencia in {"—", "-"}:
                errors.append(f"{aid}: 'evidencia' vacía")
            if cobertura not in ASSET_COVERAGE:
                errors.append(
                    f"{aid}: cobertura inválida '{cobertura}' "
                    f"(permitidas: {sorted(ASSET_COVERAGE)})"
                )
            parent = padre.strip()
            if parent in {"", "—", "-"}:
                parent = "—"
            normalized_value = valor.strip()
            if tipo in {"host", "vhost", "service", "subdomain", "cert"}:
                normalized_value = normalized_value.lower()
            asset_key = (tipo, normalized_value, parent)
            if asset_key in asset_keys:
                errors.append(
                    f"{aid}: activo duplicado ({tipo}, {valor}, {parent}); "
                    f"ya existe como {asset_keys[asset_key]}"
                )
            else:
                asset_keys[asset_key] = aid
            facts_refs = parse_sources(hechos)
            if not facts_refs:
                errors.append(f"{aid}: sin hechos que respalden el activo")
            for fid in facts_refs:
                if fid not in facts:
                    errors.append(f"{aid}: hecho inexistente {fid}")
            assets[aid] = {
                "id": aid,
                "tipo": tipo,
                "valor": valor,
                "padre": parent,
                "origen": origen,
                "evidencia": evidencia,
                "cobertura": cobertura,
                "hechos": facts_refs,
                "motivo": motivo,
            }

        for aid, asset in assets.items():
            parent = asset["padre"]
            if parent != "—" and parent not in assets:
                errors.append(f"{aid}: padre {parent} inexistente")
            elif parent == aid:
                errors.append(f"{aid}: es su propio padre")
            elif parent != "—":
                seen = {aid}
                current = parent
                while current != "—" and current in assets:
                    if current in seen:
                        errors.append(f"{aid}: ciclo en padres de activos ({current})")
                        break
                    seen.add(current)
                    current = assets[current]["padre"]

    hypotheses_path = campaign / "HYPOTHESES.md"
    if hypotheses_path.exists():
        try:
            header, rows = read_table(hypotheses_path)
        except TableError as exc:
            errors.append(f"HYPOTHESES.md: {exc}")
            header, rows = [], []
        _rows(header, rows, HYPOTHESIS_COLUMNS, errors, "HYPOTHESES.md")
        for n, cells in enumerate(rows, 1):
            if len(cells) != len(HYPOTHESIS_COLUMNS):
                errors.append(
                    f"HYPOTHESES.md fila {n}: {len(cells)} columnas, se esperan "
                    f"{len(HYPOTHESIS_COLUMNS)} (escapa los pipes internos como \\|)"
                )
                cells = (cells + [""] * len(HYPOTHESIS_COLUMNS))[: len(HYPOTHESIS_COLUMNS)]
            hid, activos, fuentes, hipotesis, prediccion, prioridad, estado = cells
            if not HYPOTHESIS_ID_RE.match(hid):
                errors.append(f"HYPOTHESES.md fila {n}: ID inválido '{hid}'")
            if hid in hypotheses:
                errors.append(f"HYPOTHESES.md: ID duplicado {hid}")
            asset_refs = parse_asset_refs(activos)
            if not asset_refs:
                errors.append(f"{hid}: sin activos")
            for asset_id in asset_refs:
                if asset_id not in assets:
                    errors.append(f"{hid}: activo inexistente {asset_id}")
            fact_refs = parse_sources(fuentes)
            if not fact_refs:
                errors.append(f"{hid}: sin fuentes")
            for fid in fact_refs:
                if fid not in facts:
                    errors.append(f"{hid}: fuente inexistente {fid}")
            if not hipotesis or hipotesis in {"—", "-"}:
                errors.append(f"{hid}: 'hipotesis' vacía")
            if not prediccion or prediccion in {"—", "-"}:
                errors.append(f"{hid}: 'prediccion' vacía")
            try:
                priority_value = int(prioridad)
                if priority_value < 0:
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"{hid}: prioridad inválida '{prioridad}' (entero >= 0)")
            estado_clean = estado.strip()
            if estado_clean not in HYPOTHESIS_STATES:
                if estado_clean.startswith("PROMOVIDA:"):
                    iid = estado_clean.split(":", 1)[1].strip()
                    if not iid or iid not in intents:
                        errors.append(f"{hid}: estado {estado_clean} cita una intención inexistente")
                else:
                    errors.append(
                        f"{hid}: estado inválido '{estado}' "
                        "(permitidos: NUEVA, EN_PRUEBA, DESCARTADA, PROMOVIDA:I-###)"
                    )
            hypotheses[hid] = {
                "id": hid,
                "activos": asset_refs,
                "fuentes": fact_refs,
                "hipotesis": hipotesis,
                "prediccion": prediccion,
                "prioridad": prioridad,
                "estado": estado_clean,
            }

    # ---------------- CREDENTIALS ----------------
    credentials_path = campaign / CREDENTIALS_FILENAME
    if credentials_path.is_file():
        try:
            header, rows = read_table(credentials_path)
        except TableError as exc:
            errors.append(f"{CREDENTIALS_FILENAME}: {exc}")
            header, rows = [], []
        _rows(header, rows, CRED_COLUMNS, errors, CREDENTIALS_FILENAME)
        seen_cred_ids: set[str] = set()
        for n, cells in enumerate(rows, 1):
            if len(cells) != len(CRED_COLUMNS):
                errors.append(
                    f"CREDENTIALS.md fila {n}: {len(cells)} columnas, se esperan "
                    f"{len(CRED_COLUMNS)} (escapa los pipes internos como \\|)"
                )
                cells = (cells + [""] * len(CRED_COLUMNS))[: len(CRED_COLUMNS)]
            cid, tipo, _principal, secreto_ref, _origen, _verif, _pend, estado = cells
            if not CRED_ID_RE.match(cid):
                errors.append(f"CREDENTIALS.md fila {n}: ID inválido '{cid}'")
            if cid in seen_cred_ids:
                errors.append(f"CREDENTIALS.md: ID duplicado {cid}")
            seen_cred_ids.add(cid)
            if tipo not in CRED_TYPES:
                errors.append(
                    f"CREDENTIALS.md {cid}: tipo inválido '{tipo}' "
                    f"(permitidos: {sorted(CRED_TYPES)})"
                )
            if (
                not secreto_ref.startswith("loot/secrets/C-")
                or "/.." in secreto_ref
                or ":" in secreto_ref
            ):
                errors.append(
                    f"CREDENTIALS.md {cid}: secreto_ref inválido '{secreto_ref}' "
                    "(esperado loot/secrets/C-###)"
                )
            if estado not in CRED_STATES:
                errors.append(
                    f"CREDENTIALS.md {cid}: estado inválido '{estado}' "
                    f"(permitidos: {sorted(CRED_STATES)})"
                )

    # ---------------- STATE / TARGET ----------------
    state = read_state(campaign / "STATE.md")
    for key in REQUIRED_STATE:
        if not state.get(key):
            errors.append(f"STATE.md: falta '{key}: ...'")
    schema = str(state.get("SCHEMA", "") or "")
    if schema and schema not in {"2", "3"}:
        errors.append(f"STATE.md: SCHEMA={schema} incompatible; esta versión usa SCHEMA: 3 (o 2 legacy)")
    if intent_has_family is False and schema == "3":
        errors.append("STATE.md: SCHEMA=3 pero INTENTS.md no tiene la columna familia (migrá con migrate_campaign.py)")
    if intent_has_family and schema == "2":
        warnings.append("STATE.md: SCHEMA=2 con INTENTS de SCHEMA 3; actualizá SCHEMA a 3")

    target = read_kv(campaign / "TARGET.md")
    target_ip = ""
    m = IPV4_RE.search(target.get("ip", ""))
    if m:
        target_ip = m.group(0)
    allowed_ips: set[str] = {"127.0.0.1", "0.0.0.0"}
    if target_ip:
        allowed_ips.add(target_ip)
    for extra_key in ("allowed_ips", "attacker_ip", "vhosts"):
        for ip in IPV4_RE.findall(target.get(extra_key, "")):
            allowed_ips.add(ip)
    allowed_hosts: set[str] = set()
    for key in ("hostname", "vhosts", "allowed_hosts"):
        for host in HTB_HOST_RE.findall(target.get(key, "")):
            allowed_hosts.add(host.lower())

    stale_facts, stale_intents, epoch_error = epoch_sets(campaign)
    epoch_data = None
    if epoch_error:
        errors.append(epoch_error)
    else:
        try:
            epoch_data = load_epochs(campaign)
        except ValueError as exc:
            errors.append(str(exc))
    if epoch_data and target_ip and str(epoch_data.get("current_ip", "")) != target_ip:
        errors.append(
            "TARGET.md cambió de IP; ejecutá scripts/target_epoch.py ensure y re-baséate en F1 "
            "(los hechos de la época anterior quedarán no utilizables)"
        )

    # ---------------- semantic checks ----------------
    open_intents: list[str] = []
    gate_pending: list[dict] = []

    for iid, it in intents.items():
        state_name = it["estado"]
        if state_name == "OPEN":
            open_intents.append(iid)
        sources = parse_sources(it["sources"])
        if state_name == "OPEN" and iid in stale_intents:
            errors.append(f"{iid}: intención OPEN de una época anterior del target; descartala y re-baseline")
        if not sources:
            if state_name == "OPEN":
                errors.append(f"{iid}: OPEN sin SOURCES")
            else:
                warnings.append(f"{iid}: sin SOURCES (intento histórico)")
        for src in sources:
            if state_name == "OPEN" and src in stale_facts:
                errors.append(f"{iid}: fuente {src} es de una época anterior del target; re-baseline")
            fact = facts.get(src)
            if fact is None:
                errors.append(f"{iid}: fuente inexistente {src}")
                continue
            if fact["tag"] not in SOURCE_OK:
                msg = f"{iid}: fuente {src} tiene tag {fact['tag']} (no sirve como precondición)"
                if state_name == "OPEN":
                    errors.append(msg)
                else:
                    warnings.append(msg)
            # Aciclicidad: un hecho producido por una intención posterior no
            # puede sostener esta intención.
            padre = fact["padre"]
            if padre.startswith("I-"):
                if padre not in intents:
                    msg = f"{iid}: {src} cita la intención padre inexistente {padre}"
                    (errors if state_name == "OPEN" else warnings).append(msg)
                else:
                    a, b = numeric_id(padre), numeric_id(iid)
                    if a is not None and b is not None and a >= b:
                        msg = f"{iid}: ciclo/orden inválido con {src} (padre {padre})"
                        (errors if state_name == "OPEN" else warnings).append(msg)

        if state_name != "OPEN":
            if not it["cmd"] or it["cmd"] in {"—", "-"}:
                warnings.append(f"{iid}: cmd vacío (intento histórico)")
            if not it["effect"] or it["effect"] in {"—", "-"}:
                warnings.append(f"{iid}: effect vacío (intento histórico)")
            continue

        # OPEN intent: everything that runs must be declared and scoped.
        if not it["cmd"] or it["cmd"] in {"—", "-"}:
            errors.append(f"{iid}: OPEN sin cmd")
        if not it["effect"] or it["effect"] in {"—", "-"}:
            errors.append(f"{iid}: OPEN sin predicado de efecto (columna effect)")
        if intent_has_family and it["familia"].strip() in {"", "—", "-"}:
            errors.append(f"{iid}: OPEN sin familia (columna familia)")

        gate = it["gate"].strip()
        upper = gate.upper()
        if upper.startswith("PENDIENTE"):
            gate_pending.append({"id": iid, "class": gate.split(":", 1)[1].strip() if ":" in gate else gate})
        elif upper.startswith("APROBADO"):
            gate_fact = gate.split(":", 1)[1].strip() if ":" in gate else ""
            f = facts.get(gate_fact)
            if f is None:
                errors.append(f"{iid}: gate APROBADO cita {gate_fact or '(vacío)'} que no existe")
            elif f["tag"] != "GATE_APROBADO":
                errors.append(f"{iid}: {gate_fact} existe pero su tag es {f['tag']}, no GATE_APROBADO")
        elif upper in {"", "—", "-"}:
            errors.append(f"{iid}: OPEN debe declarar gate: no | PENDIENTE:<clase> | APROBADO:F-GATE-###")
        elif upper.startswith("NO"):
            pass
        else:
            errors.append(f"{iid}: valor de gate inválido '{gate}'")

        scope_text = f"{it['cmd']} {it['effect']}"
        for ip in IPV4_RE.findall(scope_text):
            if ip not in allowed_ips:
                errors.append(f"{iid}: IP fuera de alcance {ip} (TARGET.md)")
        if allowed_hosts:
            for host in HTB_HOST_RE.findall(scope_text):
                if host.lower() not in allowed_hosts:
                    errors.append(f"{iid}: host fuera de alcance {host} (TARGET.md)")

    if len(open_intents) > 1:
        errors.append(
            "más de una intención OPEN en la misma campaña: "
            + ", ".join(sorted(open_intents))
            + " (regla: una intención por iteración)"
        )
    if state.get("STATUS", "").upper().startswith("DONE") and open_intents:
        errors.append("STATE STATUS=DONE pero hay intenciones OPEN: " + ", ".join(sorted(open_intents)))

    # ---------------- integrity / history ----------------
    # A DONE intent should have produced at least one fact in its execution.
    # Legacy campaigns still get a warning; the safe writer enforces it for new work.
    fact_parents = {fact["padre"] for fact in facts.values()}
    for iid, it in intents.items():
        if it["estado"] == "DONE" and iid not in fact_parents:
            warnings.append(f"{iid}: DONE sin hecho hijo en FACTS.md")
    errors.extend(compare_manifest(campaign))

    # ---------------- side tables ----------------
    for fname, allowed in (
        ("DEADENDS.md", (DEADEND_COLUMNS, LEGACY_DEADEND_COLUMNS)),
        ("metrics.md", (METRIC_COLUMNS,)),
    ):
        path = campaign / fname
        if not path.exists():
            warnings.append(f"{fname} no existe")
            continue
        try:
            header, rows = read_table(path)
        except TableError as exc:
            errors.append(f"{fname}: {exc}")
            continue
        expected = next((cols for cols in allowed if norm_header(header) == norm_header(cols)), None)
        if expected is None:
            errors.append(f"{fname}: encabezado inválido. Esperado {allowed}, recibido {header}")
            continue
        for n, cells in enumerate(rows, 1):
            if len(cells) != len(expected):
                errors.append(
                    f"{fname} fila {n}: {len(cells)} columnas, se esperan {len(expected)} "
                    "(escapa los pipes internos como \\|)"
                )

    return {
        "errors": errors,
        "warnings": warnings,
        "facts": facts,
        "intents": intents,
        "assets": assets,
        "hypotheses": hypotheses,
        "state": state,
        "gate_pending": gate_pending,
        "target": target,
        "open_intents": open_intents,
    }


def stats(result: dict) -> dict:
    facts = result["facts"]
    intents = result["intents"]
    assets = result.get("assets", {})
    hypotheses = result.get("hypotheses", {})
    state = result["state"]
    gate_tags = {"GATE_APROBADO", "GATE_PENDIENTE"}
    return {
        "facts_total": len(facts),
        "facts_verified": sum(1 for f in facts.values() if f["tag"] == "VERIFIED"),
        "facts_failed": sum(1 for f in facts.values() if f["tag"] == "FAILED"),
        "facts_provisional": sum(1 for f in facts.values() if f["tag"] == "PROVISIONAL"),
        "facts_gate": sum(1 for f in facts.values() if f["tag"] in gate_tags),
        "facts_gate_approved": sum(
            1 for f in facts.values() if f["tag"] == "GATE_APROBADO"
        ),
        "facts_gate_pending": sum(
            1 for f in facts.values() if f["tag"] == "GATE_PENDIENTE"
        ),
        "facts_non_gate": sum(1 for f in facts.values() if f["tag"] not in gate_tags),
        "intents_total": len(intents),
        "intents_open": sum(1 for i in intents.values() if i["estado"] == "OPEN"),
        "intents_done": sum(1 for i in intents.values() if i["estado"] == "DONE"),
        "intents_dropped": sum(1 for i in intents.values() if i["estado"] == "DROPPED"),
        "assets_total": len(assets),
        "assets_sin_probar": sum(1 for a in assets.values() if a["cobertura"] == "SIN_PROBAR"),
        "hypotheses_total": len(hypotheses),
        "hypotheses_pending": sum(
            1 for h in hypotheses.values() if h["estado"] in {"NUEVA", "EN_PRUEBA"}
        ),
        "phase": state.get("PHASE", ""),
        "status": state.get("STATUS", ""),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate a campaign directory.")
    ap.add_argument("campaign", nargs="?", default=".", help="carpeta de la caja (default: cwd)")
    ap.add_argument("--json", action="store_true", help="salida JSON")
    ap.add_argument("--strict", action="store_true", help="los warnings también fallan")
    ap.add_argument("--stats", action="store_true", help="imprime solo métricas de conteo")
    args = ap.parse_args()

    campaign = Path(args.campaign).resolve()
    result = load(campaign)
    st = stats(result)

    if args.stats:
        print(json.dumps(st, ensure_ascii=False))
        return 0

    errors = list(result["errors"])
    warnings = list(result["warnings"])
    if args.strict:
        errors += [f"[strict] {w}" for w in warnings]
        warnings = []

    code = 1 if errors else (2 if result["gate_pending"] else 0)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": code == 0,
                    "exit_code": code,
                    "errors": errors,
                    "warnings": warnings,
                    "gate_pending": result["gate_pending"],
                    "stats": st,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        for w in warnings:
            print(f"AVISO: {w}")
        for e in errors:
            print(f"ERROR: {e}")
        for g in result["gate_pending"]:
            print(f"GATE PENDIENTE: {g['id']} — {g['class']}")
        if code == 0:
            print(
                f"OK {campaign.name}: {st['facts_verified']} hechos VERIFIED, "
                f"{st['intents_open']} intención OPEN, fase {st['phase']}"
            )
        elif code == 2:
            print("La intención requiere aprobación humana (gate).")
    return code


if __name__ == "__main__":
    sys.exit(main())
