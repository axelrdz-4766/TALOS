#!/usr/bin/env python3
"""Opt-in per-iteration model alloy (seeded, reproducible, failover-aware)."""
from __future__ import annotations

import argparse
import fcntl
import json
import math
import os
import random
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import llm_chain  # noqa: E402
from campaign_lib import write_text_atomic  # noqa: E402

STATE_FILE = Path("logs") / "model-alloy.json"
LOCK_FILE = Path("logs") / "model-alloy.lock"


def parse_alloy(raw: str, default_provider: str) -> list[tuple[str, str, float]]:
    if raw is None or not str(raw).strip():
        return []
    weights: dict[tuple[str, str], float] = {}
    order: list[tuple[str, str]] = []
    for chunk in str(raw).split(","):
        text = chunk.strip()
        if not text:
            continue
        if "=" in text:
            left, weight_text = text.rsplit("=", 1)
            try:
                weight = float(weight_text.strip())
            except ValueError as exc:
                raise ValueError("peso invalido en alloy") from exc
        else:
            left = text
            weight = 1.0
        if not math.isfinite(weight) or weight <= 0:
            raise ValueError("peso invalido en alloy")
        entries = llm_chain.parse_entries(left.strip(), default_provider)
        if len(entries) != 1:
            raise ValueError(f"perfil invalido en alloy: {left.strip()}")
        provider, model = entries[0]
        if not provider or not model or "\t" in provider + model or "\n" in provider + model:
            raise ValueError(f"perfil invalido en alloy: {left.strip()}")
        key = (provider, model)
        if key not in weights:
            weights[key] = 0.0
            order.append(key)
        weights[key] += weight
    return [(provider, model, weights[(provider, model)]) for provider, model in order]


def _load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def chain_for_iteration(
    campaign: Path,
    iteration: int,
    raw: str,
    base_chain: list[tuple[str, str]],
    default_provider: str,
    seed: str | None = None,
) -> list[tuple[str, str]]:
    entries = parse_alloy(raw, default_provider)
    if not entries:
        return list(base_chain)
    campaign = Path(campaign)
    logs = campaign / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    state_path = campaign / STATE_FILE
    lock_path = campaign / LOCK_FILE
    with open(lock_path, "a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            state = _load_state(state_path)
            existing_seed = str(state.get("seed", "") or "").strip()
            if existing_seed:
                seed_final = existing_seed
            else:
                seed_final = (
                    str(seed or "").strip()
                    or os.environ.get("TALOS_MODEL_ALLOY_SEED", "").strip()
                    or secrets.token_hex(8)
                )
            choices = state.get("choices")
            if not isinstance(choices, dict):
                choices = {}
            key = str(int(iteration))
            recorded = choices.get(key)
            chosen: tuple[str, str] | None = None
            if (
                isinstance(recorded, list)
                and len(recorded) == 2
                and all(isinstance(item, str) and item.strip() for item in recorded)
            ):
                chosen = (recorded[0], recorded[1])
            if chosen is None:
                rng = random.Random(f"{seed_final}:{int(iteration)}")
                population = [(provider, model) for provider, model, _weight in entries]
                chosen = rng.choices(
                    population=population,
                    weights=[weight for _provider, _model, weight in entries],
                    k=1,
                )[0]
                choices[key] = [chosen[0], chosen[1]]
            payload = {
                "version": 1,
                "seed": seed_final,
                "choices": dict(sorted(choices.items())),
            }
            write_text_atomic(
                state_path,
                json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            )
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
    result: list[tuple[str, str]] = [chosen]
    seen = {chosen}
    for pair in base_chain:
        if pair not in seen:
            seen.add(pair)
            result.append(pair)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="model_alloy.py")
    sub = parser.add_subparsers(dest="command", required=True)
    chain_parser = sub.add_parser("chain")
    chain_parser.add_argument("--campaign", required=True)
    chain_parser.add_argument("--iteration", type=int, required=True)
    chain_parser.add_argument("--default-provider", required=True)
    chain_parser.add_argument("--default-model", required=True)
    chain_parser.add_argument("--raw", default=None)
    args = parser.parse_args(argv)
    if args.command != "chain":
        return 2
    raw = (
        args.raw
        if args.raw is not None
        else os.environ.get("TALOS_MODEL_ALLOY", "")
    )
    try:
        base_chain = llm_chain.build_chain(
            args.default_provider, args.default_model
        )
        result = chain_for_iteration(
            Path(args.campaign),
            args.iteration,
            raw,
            base_chain,
            args.default_provider,
        )
    except (ValueError, OSError) as exc:
        print(f"ERROR model_alloy: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write("".join(f"{provider}\t{model}\n" for provider, model in result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
