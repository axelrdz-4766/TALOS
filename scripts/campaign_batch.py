#!/usr/bin/env python3
"""Apply several campaign-state mutations atomically in one CLI call.

Usage:
    campaign_batch.py --campaign . apply --file notes/ops.json

The JSON spec is ``{"version": 1, "ops": [...]}``; ops are reordered by a safe
dependency order and, if any op fails, every tracked state file is restored to
its pre-batch content.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_state  # noqa: E402
import recon_state  # noqa: E402
from campaign_lib import write_text_atomic  # noqa: E402


class BatchError(RuntimeError):
    pass


OP_ORDER = {
    "fact_add": 0,
    "deadend_add": 1,
    "intent_done": 2,
    "intent_drop": 2,
    "intent_add": 3,
    "asset_add": 4,
    "asset_set": 4,
    "hyp_add": 4,
    "hyp_set": 4,
    "state_set": 5,
}
TRACKED_FILES = (
    "FACTS.md",
    "INTENTS.md",
    "DEADENDS.md",
    "STATE.md",
    "ASSETS.md",
    "HYPOTHESES.md",
    "logs/state-manifest.json",
)

REQUIRED_FIELDS = {
    "fact_add": ("tag", "hecho", "artefacto", "padre"),
    "intent_add": ("sources", "accion", "cmd", "effect", "alineacion", "familia"),
    "intent_done": ("id",),
    "intent_drop": ("id",),
    "deadend_add": ("primitiva", "motivo", "fase", "cambio", "familia"),
    "asset_add": ("tipo", "valor", "origen", "evidencia", "hechos"),
    "asset_set": ("asset",),
    "hyp_add": ("activos", "fuentes", "hipotesis", "prediccion"),
    "hyp_set": ("hypothesis",),
    "state_set": ("key", "value"),
}
OPTIONAL_FIELDS = {
    "fact_add": ("comando", "ts"),
    "intent_add": ("gate", "creada"),
    "deadend_add": ("params_hash", "fecha"),
    "asset_add": ("padre", "cobertura", "motivo"),
    "asset_set": (
        "tipo",
        "valor",
        "padre",
        "origen",
        "evidencia",
        "cobertura",
        "hechos",
        "motivo",
    ),
    "hyp_add": ("prioridad", "estado"),
    "hyp_set": (
        "activos",
        "fuentes",
        "hipotesis",
        "prediccion",
        "prioridad",
        "estado",
    ),
}
ASSET_SETTABLE_FIELDS = (
    "tipo",
    "valor",
    "padre",
    "origen",
    "evidencia",
    "cobertura",
    "hechos",
    "motivo",
)
HYP_SETTABLE_FIELDS = (
    "activos",
    "fuentes",
    "hipotesis",
    "prediccion",
    "prioridad",
    "estado",
)


def _validate_spec(spec: Any) -> list[dict]:
    if not isinstance(spec, dict):
        raise BatchError("spec inválido: la raíz debe ser un objeto JSON")
    if spec.get("version") != 1:
        raise BatchError("spec inválido: version debe ser 1")
    ops = spec.get("ops")
    if not isinstance(ops, list):
        raise BatchError("spec inválido: ops debe ser una lista")
    if not (1 <= len(ops) <= 30):
        raise BatchError("spec inválido: ops debe tener entre 1 y 30 elementos")
    validated: list[dict] = []
    for position, op in enumerate(ops):
        if not isinstance(op, dict):
            raise BatchError(f"spec inválido: op {position} no es un objeto")
        name = op.get("op")
        if name not in OP_ORDER:
            raise BatchError(f"spec inválido: op {position} desconocida {name!r}")
        for field in REQUIRED_FIELDS[name]:
            if field not in op:
                raise BatchError(
                    f"spec inválido: op {position} ({name}) sin campo {field}"
                )
            value = op[field]
            if name == "state_set" and field == "value":
                if isinstance(value, bool):
                    pass
                elif not isinstance(value, (str, int, float)):
                    raise BatchError(
                        f"spec inválido: op {position} ({name}) value no es str/número/bool"
                    )
                if not str(value).strip():
                    raise BatchError(
                        f"spec inválido: op {position} ({name}) value vacío"
                    )
                continue
            if not isinstance(value, str) or not value.strip():
                raise BatchError(
                    f"spec inválido: op {position} ({name}) campo {field} vacío o no string"
                )
        for field in OPTIONAL_FIELDS.get(name, ()):
            if field == "prioridad":
                continue
            if field in op:
                value = op[field]
                if value is None and name in {"asset_set", "hyp_set"}:
                    continue
                if not isinstance(value, str):
                    raise BatchError(
                        f"spec inválido: op {position} ({name}) campo {field} no string"
                    )
                if name in {"hyp_add", "hyp_set"} and field == "estado" and not value.strip():
                    raise BatchError(
                        f"spec inválido: op {position} ({name}) campo estado vacío"
                    )
        if "prioridad" in op and op["prioridad"] is not None:
            value = op["prioridad"]
            if isinstance(value, bool) or not isinstance(value, int):
                raise BatchError(
                    f"spec inválido: op {position} ({name}) prioridad no entera"
                )
        if name == "asset_add":
            if op["tipo"] not in recon_state.ASSET_TYPES:
                raise BatchError(
                    f"spec inválido: op {position} ({name}) tipo fuera de ASSET_TYPES"
                )
            cobertura = op.get("cobertura")
            if cobertura is not None and cobertura not in recon_state.ASSET_COVERAGE:
                raise BatchError(
                    f"spec inválido: op {position} ({name}) cobertura inválida"
                )
        if name == "asset_set":
            tipo = op.get("tipo")
            if tipo is not None and tipo not in recon_state.ASSET_TYPES:
                raise BatchError(
                    f"spec inválido: op {position} ({name}) tipo fuera de ASSET_TYPES"
                )
            cobertura = op.get("cobertura")
            if cobertura is not None and cobertura not in recon_state.ASSET_COVERAGE:
                raise BatchError(
                    f"spec inválido: op {position} ({name}) cobertura inválida"
                )
            if not any(
                field in op and op[field] is not None
                for field in ASSET_SETTABLE_FIELDS
            ):
                raise BatchError(
                    f"spec inválido: op {position} (asset_set) sin campos para cambiar"
                )
        if name == "hyp_set" and not any(
            field in op and op[field] is not None for field in HYP_SETTABLE_FIELDS
        ):
            raise BatchError(
                f"spec inválido: op {position} (hyp_set) sin campos para cambiar"
            )
        if name in {"hyp_add", "hyp_set"} and "estado" in op and op["estado"] is not None:
            op["estado"] = str(op["estado"]).strip().upper()
        validated.append(op)
    return validated


def _run_op(op: dict, campaign: Path) -> str:
    name = op["op"]
    if name == "fact_add":
        ns = argparse.Namespace(
            tag=op["tag"],
            hecho=op["hecho"],
            artefacto=op["artefacto"],
            padre=op["padre"],
            comando=op.get("comando", "—"),
            ts=op.get("ts", ""),
        )
        return campaign_state.fact_add(ns, campaign)
    if name == "intent_add":
        ns = argparse.Namespace(
            sources=op["sources"],
            accion=op["accion"],
            cmd=op["cmd"],
            effect=op["effect"],
            alineacion=op["alineacion"],
            familia=op["familia"],
            gate=op.get("gate", "no"),
            creada=op.get("creada", ""),
        )
        return campaign_state.intent_add(ns, campaign)
    if name == "intent_done":
        return campaign_state.close_intent(
            argparse.Namespace(intent=op["id"]), campaign, "DONE"
        )
    if name == "intent_drop":
        return campaign_state.close_intent(
            argparse.Namespace(intent=op["id"]), campaign, "DROPPED"
        )
    if name == "deadend_add":
        ns = argparse.Namespace(
            primitiva=op["primitiva"],
            motivo=op["motivo"],
            fase=op["fase"],
            cambio=op["cambio"],
            familia=op["familia"],
            params_hash=op.get("params_hash", ""),
            fecha=op.get("fecha", ""),
        )
        return campaign_state.deadend_add(ns, campaign)
    if name == "asset_add":
        ns = argparse.Namespace(
            tipo=op["tipo"],
            valor=op["valor"],
            padre=op.get("padre") or "—",
            origen=op["origen"],
            evidencia=op["evidencia"],
            cobertura=op.get("cobertura") or "SIN_PROBAR",
            hechos=op["hechos"],
            motivo=op.get("motivo") or "—",
        )
        return recon_state.asset_add(ns, campaign)
    if name == "asset_set":
        ns = argparse.Namespace(
            asset=op["asset"],
            tipo=op.get("tipo"),
            valor=op.get("valor"),
            padre=op.get("padre"),
            origen=op.get("origen"),
            evidencia=op.get("evidencia"),
            cobertura=op.get("cobertura"),
            hechos=op.get("hechos"),
            motivo=op.get("motivo"),
        )
        return recon_state.asset_set(ns, campaign)
    if name == "hyp_add":
        prioridad = op.get("prioridad")
        ns = argparse.Namespace(
            activos=op["activos"],
            fuentes=op["fuentes"],
            hipotesis=op["hipotesis"],
            prediccion=op["prediccion"],
            prioridad=0 if prioridad is None else int(prioridad),
            estado=str(op.get("estado") or "NUEVA").strip().upper(),
        )
        return recon_state.hypothesis_add(ns, campaign)
    if name == "hyp_set":
        prioridad = op.get("prioridad")
        estado = op.get("estado")
        ns = argparse.Namespace(
            hypothesis=op["hypothesis"],
            activos=op.get("activos"),
            fuentes=op.get("fuentes"),
            hipotesis=op.get("hipotesis"),
            prediccion=op.get("prediccion"),
            prioridad=None if prioridad is None else int(prioridad),
            estado=None if estado is None else str(estado).strip().upper(),
        )
        return recon_state.hypothesis_set(ns, campaign)
    if name == "state_set":
        ns = argparse.Namespace(key=op["key"], value=[str(op["value"])])
        return campaign_state.state_set(ns, campaign)
    raise BatchError(f"op desconocida {name!r}")


def _snapshot(campaign: Path) -> dict[str, str | None]:
    originals: dict[str, str | None] = {}
    for name in TRACKED_FILES:
        path = campaign / name
        try:
            originals[name] = path.read_text(encoding="utf-8") if path.exists() else None
        except OSError:
            originals[name] = None
    return originals


def _restore(campaign: Path, originals: dict[str, str | None]) -> None:
    for name in TRACKED_FILES:
        path = campaign / name
        original = originals.get(name)
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            write_text_atomic(path, original)


def apply_batch(campaign: Path, spec: dict[str, Any]) -> list[str]:
    """Validate and execute a batch spec against ``campaign``."""
    ops = _validate_spec(spec)
    order = sorted(
        range(len(ops)), key=lambda index: (OP_ORDER[ops[index]["op"]], index)
    )
    originals = _snapshot(campaign)
    results: list[str] = []
    for index in order:
        op = ops[index]
        op_name = op["op"]
        try:
            results.append(_run_op(op, campaign))
        except Exception as exc:
            _restore(campaign, originals)
            raise BatchError(
                f"batch revertido en op {index} ({op_name}): {exc}"
            ) from exc
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Batch atómico de estado de campaña")
    parser.add_argument("--campaign", default=".", help="campaign directory (default: cwd)")
    top = parser.add_subparsers(dest="area", required=True)
    apply_parser = top.add_parser("apply", help="aplicar un batch JSON")
    apply_parser.add_argument("--file", required=True)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"ERROR: no existe la carpeta {campaign}", file=sys.stderr)
        return 2
    try:
        spec = json.loads(Path(args.file).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: no se pudo leer {args.file}: {exc}", file=sys.stderr)
        return 2
    try:
        results = apply_batch(campaign, spec)
    except BatchError as exc:
        print(
            json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False),
            file=sys.stderr,
        )
        return 1
    print(json.dumps({"ok": True, "results": results}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
