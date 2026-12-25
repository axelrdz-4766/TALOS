#!/usr/bin/env python3
"""Coverage gate for the F6 local root-service/D-Bus inventory.

The gate requires a VERIFIED fact with ``ROOTSVC:`` and an inventory artifact
created from the target. It does not demand a particular exploit or CVE: the
goal is that the agent actually looked at root services before closing F6 or
moving to F7.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import read_state  # noqa: E402
from state_set import set_field  # noqa: E402
from validate import load  # noqa: E402

ROOTSVC_RE = re.compile(r"\bROOTSVC\s*:", re.I)
PACKAGES_RE = re.compile(r"\b(?:packages|paquetes)\b", re.I)
UNITS_RE = re.compile(r"\b(?:units|unidades)\b", re.I)
DBUS_RE = re.compile(r"\bdbus\b", re.I)
PHASE_RE = re.compile(r"F\d+", re.I)
MARKERS = ("== F6 INVENTORY ==", "== PACKAGES ==", "== SYSTEMD ==", "== DBUS ==")
FOOTHOLD_YES = {"yes", "true", "1", "si", "sí"}


def phase_key(value: str) -> str:
    match = PHASE_RE.search(value or "")
    return match.group(0).upper() if match else (value or "").strip().upper()


def artifact_paths(campaign: Path, raw: str) -> list[Path]:
    text = str(raw or "").strip()
    if not text or text in {"—", "-"}:
        return []
    paths: list[Path] = []
    for chunk in text.split(","):
        part = chunk.strip()
        if not part:
            continue
        path = Path(part)
        if not path.is_absolute():
            path = campaign / path
        paths.append(path)
    return paths


def artifact_is_inventory(path: Path) -> tuple[bool, str]:
    if not path.is_file():
        return False, "no existe"
    try:
        data = path.read_text(encoding="utf-8", errors="replace")[:2 * 1024 * 1024]
    except OSError as exc:
        return False, str(exc)
    if not data.strip():
        return False, "vacío"
    missing = [marker for marker in MARKERS if marker not in data]
    if missing:
        return False, "faltan secciones: " + ", ".join(missing)
    return True, ""


def effective_mode(campaign: Path, mode: str | None) -> str:
    value = (mode or os.environ.get("TALOS_ROOT_SVC_GATE", "auto") or "auto").strip().lower()
    if value == "auto":
        return "enforce" if (campaign / "ASSETS.md").exists() else "warn"
    if value not in {"warn", "enforce", "off"}:
        return "warn"
    return value


def evaluate(campaign: Path, mode: str | None = None) -> dict:
    mode = effective_mode(campaign, mode)
    result = load(campaign)
    state = result.get("state", {})
    phase = phase_key(str(state.get("PHASE", "") or ""))
    status = str(state.get("STATUS", "") or "").upper()
    foothold = str(state.get("FOOTHOLD", "") or "").strip().lower()
    data: dict = {
        "applicable": False,
        "phase": phase,
        "status": status,
        "mode": mode,
        "blockers": [],
        "warnings": [],
        "phase_adjusted_to": "",
        "status_reopened": False,
        "metrics": {},
    }
    if mode == "off":
        data["reason"] = "gate desactivado (TALOS_ROOT_SVC_GATE=off)"
        return data
    if result.get("errors"):
        data["reason"] = "campaña inválida; validate.py debe corregirse primero"
        return data
    if not (phase in {"F6", "F7"} or status.startswith("DONE")):
        data["reason"] = "la fase/estado actual no requiere inventario F6"
        return data
    if foothold not in FOOTHOLD_YES:
        data["reason"] = "sin FOOTHOLD: yes; gate de root no aplicable"
        return data

    data["applicable"] = True
    blockers: list[str] = data["blockers"]
    facts = result.get("facts", {})
    root_facts = [
        fact
        for fact in facts.values()
        if fact.get("tag") == "VERIFIED"
        and ROOTSVC_RE.search(str(fact.get("hecho", "") or ""))
    ]
    valid_facts: list[str] = []
    for fact in root_facts:
        fid = fact.get("id", "?")
        hecho = str(fact.get("hecho", "") or "")
        missing = []
        if not PACKAGES_RE.search(hecho):
            missing.append("packages/paquetes")
        if not UNITS_RE.search(hecho):
            missing.append("units/unidades")
        if not DBUS_RE.search(hecho):
            missing.append("dbus")
        if missing:
            blockers.append(
                f"F6: {fid} con ROOTSVC: no declara " + ", ".join(missing)
            )
        paths = artifact_paths(campaign, str(fact.get("artefacto", "") or ""))
        if not paths:
            blockers.append(f"F6: {fid} con ROOTSVC: sin artefacto de inventario")
            continue
        accepted = False
        reasons: list[str] = []
        for path in paths:
            ok, reason = artifact_is_inventory(path)
            if ok:
                accepted = True
                break
            reasons.append(f"{path.name}: {reason}")
        if accepted and not missing:
            valid_facts.append(fid)
        elif not accepted:
            blockers.append(
                f"F6: {fid}: el artefacto no es un inventario f6-inventory válido "
                f"({'; '.join(reasons[:3])})"
            )
    if not root_facts:
        blockers.append(
            "F6: falta inventario de servicios root/D-Bus "
            "(hecho VERIFIED con `ROOTSVC: packages=... units=... dbus=...` "
            "y artefacto `notes/f6-inventory-*.txt`)"
        )
    elif not valid_facts:
        blockers.append(
            "F6: ningún hecho ROOTSVC: válido cubre el inventario de servicios root/D-Bus"
        )
    data["metrics"] = {
        "root_facts": len(root_facts),
        "valid_inventory_facts": len(valid_facts),
        "inventory_present": bool(valid_facts),
    }
    return data


def review_text(data: dict) -> str:
    lines = [
        "# INVENTARIO F6 INCOMPLETO",
        "",
        "TALOS no encontró un inventario F6 válido de servicios root/D-Bus "
        f"(fase {data.get('phase') or '—'}, estado {data.get('status') or '—'}, modo {data.get('mode')}).",
    ]
    if data.get("phase_adjusted_to"):
        lines.append(f"La fase fue revertida a {data['phase_adjusted_to']}.")
    if data.get("status_reopened"):
        lines.append("El cierre se reabrió para completar el inventario.")
    lines += [
        "",
        "## Cómo cerrar",
        "",
        "- En el target, con el usuario del foothold, ejecutá `tools/f6-inventory`.",
        "- Guardá la salida en `notes/f6-inventory-<fecha>.txt` (la ruta que imprime el script).",
        "- Registrá un hecho VERIFIED con `ROOTSVC: packages=... units=... dbus=...` "
        "y ese artefacto.",
        "- Revisá daemons root con D-Bus/systemd/polkit y mapeá sus versiones a CVEs "
        "antes de priorizar kernel/SUID.",
        "- No pases a F7 ni cierres DONE sin ese inventario.",
    ]
    if data.get("blockers"):
        lines += ["", "## Bloqueos", ""] + [f"- {item}" for item in data["blockers"]]
    return "\n".join(lines) + "\n"


def apply_state(data: dict, campaign: Path) -> None:
    if data.get("mode") != "enforce" or not data.get("blockers"):
        return
    phase = data.get("phase", "")
    status = data.get("status", "")
    if phase == "F7":
        set_field(campaign / "STATE.md", "PHASE", "F6")
        data["phase_adjusted_to"] = "F6"
    if status.startswith("DONE"):
        set_field(campaign / "STATE.md", "STATUS", "RUNNING")
        data["status_reopened"] = True
        if phase not in {"F6", "F7"}:
            set_field(campaign / "STATE.md", "PHASE", "F6")
            data["phase_adjusted_to"] = "F6"


def write_review(campaign: Path, data: dict) -> Path:
    path = campaign / "logs" / "ROOTSVC_REVIEW.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(review_text(data), encoding="utf-8")
    return path


def summary_text(data: dict) -> str:
    if not data.get("applicable"):
        return f"Gate F6 servicios root: no aplicable ({data.get('reason', 'sin datos')})."
    metrics = data.get("metrics", {})
    return (
        f"- F6 servicios root · fase {data.get('phase')} · estado {data.get('status')} · "
        f"gate {len(data.get('blockers', []))} bloqueo(s) · "
        f"ROOTSVC válidos {metrics.get('valid_inventory_facts', 0)}/"
        f"{metrics.get('root_facts', 0)}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Gate de inventario F6 root/D-Bus")
    parser.add_argument("campaign", nargs="?", default=".")
    parser.add_argument("--mode", choices=["auto", "warn", "enforce", "off"], default=None)
    parser.add_argument("--write-review", action="store_true")
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    data = evaluate(campaign, args.mode)
    if data.get("applicable"):
        apply_state(data, campaign)
        if args.write_review and data.get("blockers"):
            write_review(campaign, data)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    elif args.summary:
        print(summary_text(data))
    else:
        print(summary_text(data))
        for item in data.get("blockers", []):
            print(f"- {item}")
    if args.summary:
        return 0
    if data.get("blockers"):
        return 11
    if data.get("warnings"):
        return 10
    return 0


if __name__ == "__main__":
    sys.exit(main())
