#!/usr/bin/env python3
"""Opt-in read-only review when productive progress stalls."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import unicodedata
from datetime import datetime
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
import context_digest  # noqa: E402
import pi_invocation  # noqa: E402
from campaign_budget import status as budget_status  # noqa: E402
from campaign_lib import read_state, write_text_atomic  # noqa: E402

STUCK_PLANNER = REPO_ROOT / "framework" / "STUCK_PLANNER.md"
REVIEW_FILE = Path("logs") / "STAGNATION_REVIEW.md"
STATE_FILE = Path("logs") / "stagnation-review-state.json"
SWAP_FILE = Path("logs") / "stagnation-next-model.json"


def _load_state(campaign: Path) -> dict:
    try:
        data = json.loads((Path(campaign) / STATE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def should_trigger(
    campaign: Path, current_iter: int, *, after: int, cooldown: int
) -> tuple[bool, str]:
    campaign = Path(campaign)
    if int(current_iter) < 2:
        return False, "iteracion_inicial"
    progress_path = campaign / "logs" / "progress.json"
    if not progress_path.is_file():
        return False, "sin_progress"
    try:
        progress = json.loads(progress_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, "sin_progress"
    if not isinstance(progress, dict):
        return False, "sin_progress"
    try:
        productive = int(progress.get("productive_streak", 0) or 0)
    except (TypeError, ValueError):
        productive = 0
    if after <= 0 or productive < after:
        return False, "racha_insuficiente"
    state_data = _load_state(campaign)
    last_iter = state_data.get("last_iter")
    safe_cooldown = max(1, int(cooldown))
    if last_iter is not None:
        try:
            if int(current_iter) - int(last_iter) < safe_cooldown:
                return False, "cooldown_revision"
        except (TypeError, ValueError):
            pass
    state = read_state(campaign / "STATE.md")
    if not str(state.get("STATUS", "") or "").upper().startswith("RUNNING"):
        return False, "estado_no_running"
    try:
        budget = budget_status(campaign)
        if budget.get("assessment", {}).get("verdict") == "BLOCK":
            return False, "presupuesto_agotado"
    except Exception:
        pass
    return True, "ok"


def _clean_review(text: str, max_chars: int) -> str:
    chars = []
    for ch in str(text or ""):
        if unicodedata.category(ch) == "Cf":
            continue
        chars.append(ch)
    cleaned = "".join(chars).replace("```", "``")
    cleaned = cleaned.strip()
    try:
        limit = int(max_chars)
    except (TypeError, ValueError):
        limit = 4000
    if limit > 0 and len(cleaned) > limit:
        cut = cleaned[:limit]
        newline = cut.rfind("\n")
        cleaned = cut[:newline] if newline > 0 else cut
    return cleaned


def run_review(
    campaign: Path,
    iteration: int,
    *,
    model: str,
    provider: str | None = None,
    thinking: str | None = None,
    timeout: int | None = None,
    max_chars: int | None = None,
) -> dict:
    campaign = Path(campaign).resolve()
    provider = provider or os.environ.get("TALOS_STAGNATION_PROVIDER") or os.environ.get(
        "PI_PROVIDER", ""
    )
    if not str(model or "").strip():
        raise ValueError("model vacío")
    thinking = thinking or os.environ.get("PI_THINKING", "medium")
    if timeout is None:
        try:
            timeout = int(os.environ.get("TALOS_STAGNATION_TIMEOUT", "300") or 300)
        except ValueError:
            timeout = 300
    if max_chars is None:
        try:
            max_chars = int(
                os.environ.get("TALOS_STAGNATION_MAX_CHARS", "4000") or 4000
            )
        except ValueError:
            max_chars = 4000
    try:
        idle_timeout = int(os.environ.get("TALOS_LLM_IDLE_TIMEOUT", "0") or 0)
    except ValueError:
        idle_timeout = 0
    digest = context_digest.build(campaign)
    fixed = (
        "Revisión de estancamiento productivo. No ejecutes herramientas: solo leé el "
        "digest y respondé con el formato de STUCK_PLANNER.md.\n"
        "Formulá Alternativa A y B con Invariante esperado, Accion de prueba y Control "
        "negativo usando solo fuentes F-### existentes. No repitas DEADENDS sin un "
        "cambio concreto.\n\n"
    )
    consigna = (
        "\n\n# CONSIGNA\nAnalizá el estancamiento productivo (VERIFIED productivos "
        "sin avance en las últimas iteraciones). Formulá Alternativa A y B con "
        "Invariante esperado, Accion de prueba y Control negativo usando solo "
        "fuentes F-### existentes. No repitas DEADENDS sin un cambio concreto."
    )
    prompt = fixed + digest + consigna
    system_prompt = STUCK_PLANNER.read_text(encoding="utf-8")
    result = pi_invocation.run_pi_once(
        campaign,
        prompt,
        provider=provider,
        model=model,
        thinking=thinking,
        system_prompt_text=system_prompt,
        tools="read",
        timeout=int(timeout),
        idle_timeout=idle_timeout,
        log_prefix="stagnation-review",
    )
    summary = result.get("summary") or {}
    reason = str(result.get("reason", "") or "")
    raw_file = str(result.get("raw_file", ""))
    summary_path = str(result.get("summary_path", ""))
    try:
        subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "campaign_budget.py"),
                "append",
                str(campaign),
                "--iter",
                str(iteration),
                "--summary",
                summary_path,
                "--rejected",
                "0",
                "--role",
                "stagnation_review",
                "--provider",
                str(provider),
                "--model",
                str(model),
                "--raw-file",
                raw_file,
                "--attempt",
                "1",
                "--attempt-total",
                "1",
                "--failover-reason",
                reason,
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        print("AVISO: no se pudo registrar el gasto de stagnation_review", file=sys.stderr)
    text = _clean_review(str(result.get("final_text", "") or ""), int(max_chars))
    rc = result.get("rc", 1)
    ok = bool(rc == 0 and not reason and len(text) > 50)
    review_path = ""
    if ok:
        path = campaign / REVIEW_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(
            path, f"<!-- iter: {int(iteration)} -->\n{text}\n"
        )
        review_path = str(path)
    else:
        try:
            (campaign / REVIEW_FILE).unlink(missing_ok=True)
        except OSError:
            pass
    state = _load_state(campaign)
    try:
        total = int(state.get("total_reviews", 0) or 0) + 1
    except (TypeError, ValueError):
        total = 1
    history = state.get("history")
    if not isinstance(history, list):
        history = []
    history.append(
        {
            "iter": int(iteration),
            "provider": str(provider),
            "model": str(model),
            "reason": reason,
            "chars": len(text),
        }
    )
    state_payload = {
        "last_iter": int(iteration),
        "total_reviews": total,
        "history": history[-20:],
    }
    state_path = campaign / STATE_FILE
    state_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(
        state_path, json.dumps(state_payload, ensure_ascii=False, indent=2) + "\n"
    )
    if ok and str(os.environ.get("TALOS_STAGNATION_SWAP", "0") or "0").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }:
        swap_path = campaign / SWAP_FILE
        swap_path.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(
            swap_path,
            json.dumps(
                {"provider": str(provider), "model": str(model)},
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
        )
    return {
        "ok": ok,
        "reason": reason,
        "review_path": review_path,
        "provider": str(provider),
        "model": str(model),
        "chars": len(text),
        "summary": summary,
    }


def take_swap(campaign: Path) -> tuple[str, str] | None:
    path = Path(campaign) / SWAP_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        return None
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
    if not isinstance(data, dict):
        return None
    provider = str(data.get("provider", "") or "")
    model = str(data.get("model", "") or "")
    if not model:
        return None
    return provider, model


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stagnation_review.py")
    sub = parser.add_subparsers(dest="command", required=True)
    run_parser = sub.add_parser("run")
    run_parser.add_argument("--campaign", required=True)
    run_parser.add_argument("--iter", type=int, required=True)
    run_parser.add_argument("--model", required=True)
    run_parser.add_argument("--provider", default=None)
    run_parser.add_argument("--timeout", type=int, default=None)
    run_parser.add_argument("--max-chars", type=int, default=None)
    should_parser = sub.add_parser("should")
    should_parser.add_argument("--campaign", required=True)
    should_parser.add_argument("--iter", type=int, required=True)
    should_parser.add_argument("--after", type=int, required=True)
    should_parser.add_argument("--cooldown", type=int, required=True)
    check_parser = sub.add_parser("check-or-run")
    check_parser.add_argument("--campaign", required=True)
    check_parser.add_argument("--iter", type=int, required=True)
    check_parser.add_argument("--model", required=True)
    swap_parser = sub.add_parser("take-swap")
    swap_parser.add_argument("--campaign", required=True)
    args = parser.parse_args(argv)
    campaign = Path(args.campaign).resolve()
    if args.command == "should":
        triggered, why = should_trigger(
            campaign, args.iter, after=args.after, cooldown=args.cooldown
        )
        print("1" if triggered else "0")
        return 0
    if args.command == "take-swap":
        pair = take_swap(campaign)
        if pair is not None:
            print(f"{pair[0]}\t{pair[1]}")
        return 0
    if args.command == "check-or-run":
        try:
            after = int(os.environ.get("TALOS_STAGNATION_AFTER", "2") or 2)
        except ValueError:
            after = 2
        try:
            cooldown = int(os.environ.get("TALOS_STAGNATION_COOLDOWN", "2") or 2)
        except ValueError:
            cooldown = 2
        triggered, why = should_trigger(
            campaign, args.iter, after=after, cooldown=cooldown
        )
        if not triggered:
            print(json.dumps({"ran": False, "why": why}, ensure_ascii=False))
            return 0
        try:
            result = run_review(campaign, args.iter, model=args.model)
        except (OSError, ValueError) as exc:
            print(json.dumps({"ran": True, "ok": False, "reason": str(exc)}, ensure_ascii=False))
            return 1
        print(json.dumps({"ran": True, **result}, ensure_ascii=False))
        return 0 if result.get("ok") else 1
    try:
        result = run_review(
            campaign,
            args.iter,
            model=args.model,
            provider=args.provider,
            timeout=args.timeout,
            max_chars=args.max_chars,
        )
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
