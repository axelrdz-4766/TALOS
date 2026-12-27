#!/usr/bin/env python3
"""Prepare isolated branch directories with a precomputed hypothesis packet."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import uuid
from datetime import datetime
from pathlib import Path

sys_path_root = Path(__file__).resolve().parent
import sys  # noqa: E402

sys.path.insert(0, str(sys_path_root))
import campaign_state  # noqa: E402
from campaign_lib import (  # noqa: E402
    clean_untrusted_inline,
    read_table,
    write_text_atomic,
)
from state_integrity import snapshot as integrity_snapshot  # noqa: E402

BRANCH_BATCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}")
REPO_ROOT = Path(__file__).resolve().parent.parent
COPIED_FILES = (
    "FACTS.md",
    "INTENTS.md",
    "DEADENDS.md",
    "ASSETS.md",
    "HYPOTHESES.md",
    "STATE.md",
    "TARGET.md",
    "OBJECTIVE.md",
    "HINTS.md",
)
FIXED_PROMPT = """# RONDA DE RAMA AISLADA

Sos una rama efímera de verificación con contexto limpio. Tenés UNA intención OPEN en este directorio (tu cwd es una carpeta aislada de rama, no la campaña principal). Reglas:
- Trabajá SOLO en esta intención y esta hipótesis: no abras otros vectores ni nuevas familias.
- Guardá TODOS los artefactos y pruebas dentro de este directorio bajo notes/ (rutas relativas notes/...). Leer notas/ originales de la campaña está permitido en solo lectura cuando el paquete las cita.
- Cerrá la intención con campaign_batch.py apply (o campaign_state.py) de este directorio dejando hechos VERIFIED con PROOF: y artefactos reales cuando confirmes, o estado negativo documentado/DEADENDS si refutás.
- No edites TARGET.md ni HINTS.md ni archivos fuera de este directorio. Respetá TARGET.md y scope. Nunca writeups.
- Cuando tengas veredicto probado (positivo o negativo) o agotes tu margen, cerrá y terminá enseguida sin seguir explorando otros temas.
"""


def _cell(row: list[str], index: int | None) -> str:
    if index is None or index >= len(row):
        return ""
    return str(row[index]).strip()


def _load_hypotheses(campaign: Path) -> list[dict]:
    try:
        header, rows = read_table(Path(campaign) / "HYPOTHESES.md")
    except Exception:
        return []
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    needed = ("id", "activos", "fuentes", "hipotesis", "prediccion", "prioridad", "estado")
    if any(name not in index for name in needed):
        return []
    out: list[dict] = []
    for row in rows:
        hid = _cell(row, index["id"])
        if not hid:
            continue
        fuentes_raw = _cell(row, index["fuentes"])
        src_ids: list[str] = []
        for fid in re.findall(r"\bF-\d+\b", fuentes_raw):
            if fid not in src_ids:
                src_ids.append(fid)
        prio_raw = _cell(row, index["prioridad"])
        try:
            prio = int(prio_raw)
        except (TypeError, ValueError):
            prio = 9
        out.append(
            {
                "id": hid,
                "activos": _cell(row, index["activos"]),
                "fuentes": ",".join(src_ids),
                "hipotesis": _cell(row, index["hipotesis"]),
                "prediccion": _cell(row, index["prediccion"]),
                "prioridad": prio,
                "estado": _cell(row, index["estado"]).upper(),
            }
        )
    return out


def get_hypothesis(campaign: Path, hid: str) -> dict | None:
    wanted = str(hid or "").strip()
    for item in _load_hypotheses(campaign):
        if item["id"] == wanted:
            return {
                "id": item["id"],
                "activos": item["activos"],
                "fuentes": item["fuentes"],
                "hipotesis": item["hipotesis"],
                "prediccion": item["prediccion"],
                "prioridad": item["prioridad"],
            }
    return None


def select_hypotheses(campaign: Path, max_branches: int) -> list[dict]:
    if int(max_branches) < 1:
        return []
    campaign = Path(campaign)
    try:
        header, rows = read_table(campaign / "FACTS.md")
    except Exception:
        return []
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    fact_ids = {
        _cell(row, index.get("id")) for row in rows if index.get("id") is not None
    }
    fact_ids.discard("")
    candidates: list[tuple[int, str, dict]] = []
    for item in _load_hypotheses(campaign):
        if item["estado"] not in {"NUEVA", "EN_PRUEBA"}:
            continue
        src_ids = [part for part in item["fuentes"].split(",") if part]
        if not src_ids or any(fid not in fact_ids for fid in src_ids):
            continue
        candidates.append(
            (
                int(item["prioridad"]),
                item["id"],
                {
                    "id": item["id"],
                    "activos": item["activos"],
                    "fuentes": ",".join(src_ids),
                    "hipotesis": item["hipotesis"],
                    "prediccion": item["prediccion"],
                    "prioridad": int(item["prioridad"]),
                },
            )
        )
    candidates.sort(key=lambda entry: (entry[0], entry[1]))
    return [entry[2] for entry in candidates[: int(max_branches)]]


def new_batch_id() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]


def branch_dir_name(batch_id: str, index: int) -> str:
    if not BRANCH_BATCH_RE.fullmatch(str(batch_id or "")):
        raise ValueError("batch_id inválido")
    return f"B-{int(index):02d}"


def _source_fragments(branch_dir: Path, src_ids: list[str]) -> list[str]:
    try:
        header, rows = read_table(branch_dir / "FACTS.md")
    except Exception:
        return []
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    by_id = {_cell(row, index.get("id")): row for row in rows}
    lines: list[str] = []
    for fid in src_ids[:6]:
        row = by_id.get(fid)
        if row is None:
            continue
        lines.append(
            "- "
            + fid
            + " ["
            + clean_untrusted_inline(_cell(row, index.get("tag")), 20)
            + "] "
            + clean_untrusted_inline(_cell(row, index.get("hecho")), 220)
            + " · artefacto: "
            + clean_untrusted_inline(_cell(row, index.get("artefacto")), 120)
        )
    return lines


def _family_deadends(branch_dir: Path, hyp: dict) -> list[str]:
    try:
        header, rows = read_table(branch_dir / "DEADENDS.md")
    except Exception:
        return []
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    words = {
        word.lower()
        for word in re.findall(r"[A-Za-z]{5,}", str(hyp.get("hipotesis", "")))
    }
    found: list[str] = []
    for row in reversed(rows):
        texto = " ".join(
            _cell(row, index.get(name))
            for name in ("primitiva", "motivo", "cambio", "familia")
        )
        row_words = {word.lower() for word in re.findall(r"[A-Za-z]{5,}", texto)}
        if words and not (words & row_words):
            continue
        found.append(
            "- "
            + clean_untrusted_inline(_cell(row, index.get("id")), 20)
            + " ["
            + clean_untrusted_inline(_cell(row, index.get("familia")), 40)
            + "] "
            + clean_untrusted_inline(_cell(row, index.get("motivo")), 160)
        )
        if len(found) >= 5:
            break
    return found


def _prompt_brief(
    branch_dir: Path, batch_id: str, hyp: dict, intent_id: str
) -> str:
    src_ids = [part for part in str(hyp.get("fuentes", "")).split(",") if part]
    lines = [
        "",
        "## PAQUETE DE HIPÓTESIS (precomputado por el harness)",
        "",
        f"Hipótesis: {clean_untrusted_inline(hyp.get('id', ''), 20)} "
        f"(prioridad P{int(hyp.get('prioridad', 9))})",
        f"Activos: {clean_untrusted_inline(hyp.get('activos', '—'), 120)}",
        f"Fuentes (hechos): {clean_untrusted_inline(','.join(src_ids), 120)}",
        f"Hipótesis: {clean_untrusted_inline(hyp.get('hipotesis', ''), 260)}",
        f"Predicción falsable: {clean_untrusted_inline(hyp.get('prediccion', ''), 260)}",
        f"Intent en este directorio: {intent_id}",
        "",
        "### Fragmentos de fuentes citadas",
    ]
    fragments = _source_fragments(branch_dir, src_ids)
    lines.extend(fragments or ["- sin fragmentos disponibles"])
    lines.extend(["", "### DEADENDS de esta familia"])
    deadends = _family_deadends(branch_dir, hyp)
    lines.extend(deadends or ["ninguno específico"])
    lines.extend(
        [
            "",
            "Referencia rápida: `metodologia.md` y `herramientas.md` (symlinks de solo lectura).",
            "",
        ]
    )
    return "\n".join(lines)


def prepare_branch(
    canonical: Path, batch_dir: Path, batch_id: str, hyp: dict, index: int
) -> Path:
    canonical = Path(canonical)
    if not BRANCH_BATCH_RE.fullmatch(str(batch_id or "")):
        raise ValueError("batch_id inválido")
    for required in ("FACTS.md", "INTENTS.md", "STATE.md"):
        if not (canonical / required).is_file():
            raise ValueError(f"campaña canónica sin {required}")
    branch_dir = Path(batch_dir) / branch_dir_name(batch_id, index)
    branch_dir.mkdir(parents=True, exist_ok=False)
    os.chmod(branch_dir, 0o700)
    for name in COPIED_FILES:
        source = canonical / name
        if source.is_file():
            shutil.copy2(source, branch_dir / name)
    (branch_dir / "logs").mkdir(exist_ok=True)
    epochs = canonical / "logs" / "target-epochs.json"
    if epochs.is_file():
        shutil.copy2(epochs, branch_dir / "logs" / "target-epochs.json")
    (branch_dir / "notes").mkdir(exist_ok=True)
    (branch_dir / "loot").mkdir(exist_ok=True)
    playbooks_src = canonical / "_playbooks"
    if not playbooks_src.is_dir():
        playbooks_src = REPO_ROOT / "framework" / "playbooks"
    if playbooks_src.is_dir():
        playbooks_dst = branch_dir / "_playbooks"
        playbooks_dst.mkdir(exist_ok=True)
        for source in sorted(playbooks_src.iterdir()):
            if source.is_file():
                target = playbooks_dst / source.name
                if not target.exists():
                    os.symlink(source.resolve(), target)
    for name in ("AGENT.md", "metodologia.md", "herramientas.md"):
        source = canonical / name
        if not source.is_file():
            source = REPO_ROOT / "framework" / name
        if source.is_file():
            target = branch_dir / name
            if not target.exists():
                os.symlink(source.resolve(), target)
    integrity_snapshot(branch_dir)
    try:
        header, rows = read_table(branch_dir / "INTENTS.md")
        index_map = {str(name).strip().lower(): i for i, name in enumerate(header)}
        id_i = index_map.get("id")
        state_i = index_map.get("estado")
        open_ids = []
        if id_i is not None and state_i is not None:
            for row in rows:
                if _cell(row, state_i).upper() == "OPEN":
                    open_ids.append(_cell(row, id_i))
        for iid in open_ids:
            campaign_state.close_intent(
                argparse.Namespace(intent=iid), branch_dir, "DROPPED"
            )
    except Exception as exc:
        raise RuntimeError(f"no se pudieron cerrar intents OPEN heredadas: {exc}") from exc
    accion = " ".join(
        f"Verificar o refutar hipotesis {hyp.get('id','')}: {hyp.get('hipotesis','')}".split()
    )[:220]
    effect = " ".join(str(hyp.get("prediccion") or "").split())[:220]
    if not effect:
        effect = f"Prueba falsable de {hyp.get('id','')}"
    familia = f"branch-{str(hyp.get('id','')).lower()}"
    try:
        intent_id = campaign_state.intent_add(
            argparse.Namespace(
                sources=str(hyp.get("fuentes", "")),
                accion=accion,
                cmd=f"Investigar hipotesis {hyp.get('id','')} con prueba controlada y evidencia",
                effect=effect,
                gate="no",
                alineacion=f"Directa: probar hipotesis {hyp.get('id','')} de la cola",
                creada="",
                familia=familia,
            ),
            branch_dir,
        )
    except Exception as exc:
        raise RuntimeError(f"no se pudo crear la intención de rama: {exc}") from exc
    try:
        campaign_state.state_set(
            argparse.Namespace(key="STATUS", value=["RUNNING"]), branch_dir
        )
        campaign_state.state_set(
            argparse.Namespace(
                key="NEXT",
                value=[
                    f"Probar {hyp.get('id','')} en rama {branch_id_name(batch_id, index)} y cerrar intención con batch"
                ],
            ),
            branch_dir,
        )
        campaign_state.state_set(
            argparse.Namespace(key="BLOCKERS", value=[""]), branch_dir
        )
    except Exception as exc:
        raise RuntimeError(f"no se pudo actualizar STATE de rama: {exc}") from exc
    integrity_snapshot(branch_dir)
    prompt = FIXED_PROMPT + _prompt_brief(branch_dir, batch_id, hyp, intent_id)
    write_text_atomic(branch_dir / "PROMPT.md", prompt)
    from validate import load as validate_load

    errors = validate_load(branch_dir).get("errors") or []
    if errors:
        raise RuntimeError("rama inválida: " + "; ".join(errors[:3]))
    return branch_dir


def branch_id_name(batch_id: str, index: int) -> str:
    return branch_dir_name(batch_id, index)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="branch_packet.py")
    sub = parser.add_subparsers(dest="command", required=True)
    select = sub.add_parser("select")
    select.add_argument("--campaign", required=True)
    select.add_argument("--max-branches", type=int, default=2)
    prepare = sub.add_parser("prepare")
    prepare.add_argument("--campaign", required=True)
    prepare.add_argument("--batch-id", required=True)
    prepare.add_argument("--hyp-ids", required=True)
    prepare.add_argument("--batch-dir", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    campaign = Path(args.campaign).resolve()
    if args.command == "select":
        print(
            json.dumps(
                select_hypotheses(campaign, args.max_branches),
                ensure_ascii=False,
            )
        )
        return 0
    try:
        batch_id = args.batch_id
        batch_dir = Path(args.batch_dir)
        branches = []
        created = datetime.now().astimezone().isoformat(timespec="seconds")
        for index, hid in enumerate(
            [item.strip() for item in args.hyp_ids.split(",") if item.strip()], 1
        ):
            hyp = get_hypothesis(campaign, hid)
            if hyp is None:
                raise ValueError(f"hipótesis inexistente {hid}")
            branch_dir = prepare_branch(campaign, batch_dir, batch_id, hyp, index)
            try:
                rel = str(branch_dir.resolve().relative_to(campaign))
            except ValueError:
                rel = str(branch_dir.resolve())
            branches.append(
                {
                    "id": branch_dir_name(batch_id, index),
                    "hyp_id": hid,
                    "hyp": hyp,
                    "branch_dir": rel,
                    "branch_tag": f"{batch_id}-{branch_dir_name(batch_id, index)}",
                }
            )
        plan = {
            "batch_id": batch_id,
            "created": created,
            "branches": branches,
        }
        write_text_atomic(
            batch_dir / "plan.json",
            json.dumps(plan, ensure_ascii=False, indent=2) + "\n",
        )
        print(json.dumps(plan, ensure_ascii=False))
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"ERROR branch_packet: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
