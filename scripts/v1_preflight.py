#!/usr/bin/env python3
"""Preflight validation for a formal V1 campaign run.

Usage:
    v1_preflight.py <campaign> [--write]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import TableError, read_state, read_table, write_text_atomic  # noqa: E402

CONFIG_KEYS = (
    "PI_PROVIDER",
    "PI_MODEL",
    "PI_THINKING",
    "TALOS_AGGRESSIVE",
    "TALOS_CAMPAIGN_BUDGET_TOKENS",
    "TALOS_CAMPAIGN_BUDGET_USD",
    "TALOS_PROOF_GATE",
    "TALOS_ROOT_SVC_GATE",
    "TALOS_RECON_GATE",
)


def _git(repo_root: Path, *args: str):
    try:
        return subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def check_v1_config(
    campaign: Path,
    environ: Mapping[str, str],
    repo_root: Path | None = None,
) -> dict:
    if repo_root is None:
        repo_root = Path(__file__).resolve().parent.parent
    config = {key: str(environ.get(key, "")) for key in CONFIG_KEYS}
    errors: list[str] = []
    aggressive = 0
    try:
        aggressive = int(config["TALOS_AGGRESSIVE"])
    except ValueError:
        errors.append("TALOS_AGGRESSIVE inválido para V1")
    if config["TALOS_PROOF_GATE"] != "enforce":
        errors.append("V1 requiere TALOS_PROOF_GATE=enforce")
    if config["TALOS_ROOT_SVC_GATE"] != "enforce":
        errors.append("V1 requiere TALOS_ROOT_SVC_GATE=enforce")
    if config["TALOS_RECON_GATE"] != "enforce":
        errors.append("V1 requiere TALOS_RECON_GATE=enforce")
    if str(environ.get("TALOS_RECON_AUTO", "")) != "safe":
        errors.append("V1 requiere TALOS_RECON_AUTO=safe")
    if str(environ.get("TALOS_SCOPE_AUTOPROMOTE", "")) != "safe":
        errors.append("V1 requiere TALOS_SCOPE_AUTOPROMOTE=safe")
    if str(environ.get("TALOS_YOLO", "")) != "1":
        errors.append("V1 requiere --yolo (TALOS_YOLO=1)")
    try:
        tokens = int(float(config["TALOS_CAMPAIGN_BUDGET_TOKENS"] or 0))
        usd = float(config["TALOS_CAMPAIGN_BUDGET_USD"] or 0)
    except (ValueError, TypeError):
        tokens = usd = 0
    if tokens <= 0 and usd <= 0:
        errors.append(
            "V1 exige presupuesto de campaña > 0 "
            "(TALOS_CAMPAIGN_BUDGET_TOKENS o TALOS_CAMPAIGN_BUDGET_USD)"
        )
    planner = str(environ.get("TALOS_PLANNER_WORKER", "") or "").strip().lower()
    if planner in {"1", "true", "yes", "on"}:
        errors.append("V1 oficial requiere planner/worker desactivado")
    stag_model = str(environ.get("TALOS_STAGNATION_MODEL", "") or "").strip()
    swap_raw = str(environ.get("TALOS_STAGNATION_SWAP", "0") or "0").strip().lower()
    if stag_model or swap_raw in {"1", "true", "yes", "on"}:
        errors.append(
            "V1 oficial requiere modelo único sin escalado por estancamiento "
            "(TALOS_STAGNATION_MODEL vacío y TALOS_STAGNATION_SWAP=0)"
        )
    if str(environ.get("TALOS_MODEL_ALLOY", "") or "").strip():
        errors.append("V1 oficial requiere modelo único (TALOS_MODEL_ALLOY vacío)")
    branches_env = str(environ.get("TALOS_BRANCHES", "1") or "1").strip()
    if branches_env != "1":
        errors.append("V1 oficial requiere TALOS_BRANCHES=1 (sin fan-out paralelo)")
    mode_val = str(environ.get("TALOS_MODE", "standard") or "standard").strip()
    if mode_val != "standard":
        errors.append(
            "V1 oficial requiere TALOS_MODE=standard (sin --mode ctf)"
        )
    py_raw = str(environ.get("TALOS_PY_EXEC", "0") or "0").strip().lower()
    if py_raw in {"1", "true", "yes", "on"}:
        errors.append("V1 oficial requiere TALOS_PY_EXEC=0 (sin REPL persistente)")

    fresh_start = not (campaign / "logs" / "v1-run.json").is_file()
    commit = ""
    if fresh_start:
        for fname, kind in (
            ("HINTS.md", "hints"),
            ("INTENTS.md", "intents"),
            ("FACTS.md", "facts"),
        ):
            try:
                _header, rows = read_table(campaign / fname)
            except (OSError, TableError) as exc:
                errors.append(f"campaña V1 ilegible: {fname}: {exc}")
                rows = []
            if kind == "hints" and rows:
                errors.append("campaña no fresca: HINTS.md ya tiene pistas")
            elif kind == "intents" and rows:
                errors.append("campaña no fresca: ya hay intenciones")
            elif kind == "facts" and not (
                len(rows) == 0 or (len(rows) == 1 and rows[0][0] == "F-001")
            ):
                errors.append("campaña no fresca: FACTS.md ya tiene hechos previos")
        loot_dir = campaign / "loot"
        if loot_dir.is_dir():
            try:
                dirty_loot = [
                    path.name
                    for path in loot_dir.glob("*.txt")
                    if path.is_file() and path.stat().st_size > 0
                ]
            except OSError:
                dirty_loot = []
            if dirty_loot:
                errors.append("loot/ ya contiene flags o txt previos")
        try:
            state = read_state(campaign / "STATE.md")
        except OSError:
            state = {}
        if not str(state.get("STATUS", "")).upper().startswith("RUNNING"):
            errors.append("campaña no fresca: STATE.md debe iniciar en RUNNING")
        rev = _git(repo_root, "rev-parse", "HEAD")
        if rev is None or rev.returncode != 0 or not rev.stdout.strip():
            errors.append("V1 requiere repo git con commit")
        else:
            commit = rev.stdout.strip()
        status = _git(repo_root, "status", "--porcelain")
        if status is None or status.returncode != 0 or status.stdout.strip() != "":
            errors.append(
                "V1 formal requiere working tree git limpio "
                "(commit pendientes antes de iniciar)"
            )
    else:
        marker = campaign / "logs" / "v1-run.json"
        old = None
        parsed_ok = False
        try:
            old = json.loads(marker.read_text(encoding="utf-8"))
            parsed_ok = True
        except (OSError, json.JSONDecodeError):
            errors.append("logs/v1-run.json corrupto")
        if parsed_ok:
            if not isinstance(old, dict):
                errors.append("logs/v1-run.json corrupto")
            else:
                old_config = old.get("config") or {}
                if not isinstance(old_config, dict):
                    old_config = {}
                for key in CONFIG_KEYS:
                    old_value = str(old_config.get(key, ""))
                    if old_value != config[key]:
                        errors.append(
                            f"config V1 cambió en reanudación: {key} "
                            f"(antes {old_value}, ahora {config[key]})"
                        )
                commit = str(old.get("commit") or "")
                try:
                    aggressive = int(old.get("aggressive", aggressive) or aggressive)
                except (TypeError, ValueError):
                    pass
    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "fresh_start": fresh_start,
        "commit": commit,
        "config": config,
        "aggressive": aggressive,
    }


def write_v1_marker(campaign: Path, result: dict, environ: Mapping[str, str]) -> None:
    del environ
    if not result.get("ok"):
        return
    marker = campaign / "logs" / "v1-run.json"
    if not result.get("fresh_start") and marker.exists():
        return
    payload = {
        "started_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "commit": result["commit"],
        "aggressive": result["aggressive"],
        "config": result["config"],
    }
    marker.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(marker, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Preflight de corrida formal V1")
    parser.add_argument("campaign")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    result = check_v1_config(campaign, os.environ)
    if args.write:
        try:
            write_v1_marker(campaign, result, os.environ)
        except OSError as exc:
            result["errors"].append(f"no se pudo escribir logs/v1-run.json: {exc}")
            result["ok"] = False
    for error in result["errors"]:
        print(f"ERROR: {error}", file=sys.stderr)
    if result["ok"]:
        print("V1 PREFLIGHT OK")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
