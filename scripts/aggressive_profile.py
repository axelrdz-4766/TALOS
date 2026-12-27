#!/usr/bin/env python3
"""Single source of truth for the TALOS aggression profile (levels 1..10).

Usage:
    aggressive_profile.py resolve [--campaign DIR] [--cli-level N]
        [--save] [--format json|tsv]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import write_text_atomic  # noqa: E402


@dataclass(frozen=True)
class AggressiveProfile:
    level: int
    max_tool_calls: int
    tool_warn_at: int
    bash_timeout: int
    no_progress_warn: int
    no_progress_block: int
    family_fails: int
    family_fail_mode: str
    family_exhaust_action: str
    noprog_exhaust_action: str
    recon_auto_rps: float
    hypothesis_max_age: int
    llm_idle_timeout: int
    transient_retries: int
    pivot_max: int


LEGACY_ENV_KEYS = frozenset(
    {
        "TALOS_MAX_TOOL_CALLS",
        "TALOS_TOOL_WARN_AT",
        "TALOS_BASH_TIMEOUT",
        "TALOS_NO_PROGRESS_WARN",
        "TALOS_NO_PROGRESS_BLOCK",
        "TALOS_FAMILY_FAILS",
        "TALOS_RECON_AUTO_RPS",
    }
)
NEW_KNOB_ENV_KEYS = frozenset(
    {
        "TALOS_FAMILY_FAIL_MODE",
        "TALOS_FAMILY_EXHAUST_ACTION",
        "TALOS_NOPROG_EXHAUST_ACTION",
        "TALOS_HYPOTHESIS_MAX_AGE",
        "TALOS_LLM_IDLE_TIMEOUT",
        "TALOS_TRANSIENT_RETRIES",
        "TALOS_PIVOT_MAX",
    }
)
ENV_BY_FIELD = {
    "max_tool_calls": "TALOS_MAX_TOOL_CALLS",
    "tool_warn_at": "TALOS_TOOL_WARN_AT",
    "bash_timeout": "TALOS_BASH_TIMEOUT",
    "no_progress_warn": "TALOS_NO_PROGRESS_WARN",
    "no_progress_block": "TALOS_NO_PROGRESS_BLOCK",
    "family_fails": "TALOS_FAMILY_FAILS",
    "family_fail_mode": "TALOS_FAMILY_FAIL_MODE",
    "family_exhaust_action": "TALOS_FAMILY_EXHAUST_ACTION",
    "noprog_exhaust_action": "TALOS_NOPROG_EXHAUST_ACTION",
    "recon_auto_rps": "TALOS_RECON_AUTO_RPS",
    "hypothesis_max_age": "TALOS_HYPOTHESIS_MAX_AGE",
    "llm_idle_timeout": "TALOS_LLM_IDLE_TIMEOUT",
    "transient_retries": "TALOS_TRANSIENT_RETRIES",
    "pivot_max": "TALOS_PIVOT_MAX",
}

# Literal rows indexed by level; do not derive them from level 5.
_TABLE: dict[int, dict] = {
    1: dict(
        max_tool_calls=8, tool_warn_at=6, bash_timeout=240,
        no_progress_warn=6, no_progress_block=12, family_fails=7,
        family_fail_mode="legacy", family_exhaust_action="block",
        noprog_exhaust_action="block", recon_auto_rps=1.0,
        hypothesis_max_age=0, llm_idle_timeout=0, transient_retries=0,
        pivot_max=3,
    ),
    2: dict(
        max_tool_calls=10, tool_warn_at=8, bash_timeout=220,
        no_progress_warn=6, no_progress_block=12, family_fails=7,
        family_fail_mode="legacy", family_exhaust_action="block",
        noprog_exhaust_action="block", recon_auto_rps=1.0,
        hypothesis_max_age=0, llm_idle_timeout=0, transient_retries=0,
        pivot_max=3,
    ),
    3: dict(
        max_tool_calls=12, tool_warn_at=9, bash_timeout=200,
        no_progress_warn=5, no_progress_block=10, family_fails=6,
        family_fail_mode="legacy", family_exhaust_action="block",
        noprog_exhaust_action="block", recon_auto_rps=1.0,
        hypothesis_max_age=0, llm_idle_timeout=0, transient_retries=0,
        pivot_max=3,
    ),
    4: dict(
        max_tool_calls=14, tool_warn_at=11, bash_timeout=190,
        no_progress_warn=5, no_progress_block=10, family_fails=6,
        family_fail_mode="legacy", family_exhaust_action="block",
        noprog_exhaust_action="block", recon_auto_rps=1.0,
        hypothesis_max_age=0, llm_idle_timeout=0, transient_retries=0,
        pivot_max=3,
    ),
    5: dict(
        max_tool_calls=16, tool_warn_at=12, bash_timeout=180,
        no_progress_warn=4, no_progress_block=8, family_fails=5,
        family_fail_mode="legacy", family_exhaust_action="block",
        noprog_exhaust_action="block", recon_auto_rps=1.0,
        hypothesis_max_age=0, llm_idle_timeout=0, transient_retries=0,
        pivot_max=3,
    ),
    6: dict(
        max_tool_calls=20, tool_warn_at=15, bash_timeout=180,
        no_progress_warn=4, no_progress_block=8, family_fails=4,
        family_fail_mode="strict", family_exhaust_action="pivot",
        noprog_exhaust_action="block", recon_auto_rps=2.0,
        hypothesis_max_age=5, llm_idle_timeout=300, transient_retries=2,
        pivot_max=3,
    ),
    7: dict(
        max_tool_calls=24, tool_warn_at=18, bash_timeout=170,
        no_progress_warn=3, no_progress_block=7, family_fails=4,
        family_fail_mode="strict", family_exhaust_action="pivot",
        noprog_exhaust_action="block", recon_auto_rps=3.0,
        hypothesis_max_age=4, llm_idle_timeout=240, transient_retries=2,
        pivot_max=3,
    ),
    8: dict(
        max_tool_calls=28, tool_warn_at=22, bash_timeout=150,
        no_progress_warn=3, no_progress_block=6, family_fails=3,
        family_fail_mode="strict", family_exhaust_action="pivot",
        noprog_exhaust_action="pivot", recon_auto_rps=5.0,
        hypothesis_max_age=3, llm_idle_timeout=240, transient_retries=2,
        pivot_max=3,
    ),
    9: dict(
        max_tool_calls=32, tool_warn_at=26, bash_timeout=140,
        no_progress_warn=3, no_progress_block=6, family_fails=3,
        family_fail_mode="strict", family_exhaust_action="pivot",
        noprog_exhaust_action="pivot", recon_auto_rps=8.0,
        hypothesis_max_age=2, llm_idle_timeout=180, transient_retries=2,
        pivot_max=3,
    ),
    10: dict(
        max_tool_calls=40, tool_warn_at=32, bash_timeout=120,
        no_progress_warn=2, no_progress_block=5, family_fails=3,
        family_fail_mode="strict", family_exhaust_action="pivot",
        noprog_exhaust_action="pivot", recon_auto_rps=10.0,
        hypothesis_max_age=2, llm_idle_timeout=150, transient_retries=2,
        pivot_max=3,
    ),
}

_INTEGER_RE = re.compile(r"[+-]?\d+")


def parse_level(raw: str | int | None, default: int = 5) -> int:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        if isinstance(default, bool) or not isinstance(default, int):
            raise ValueError("default debe ser un entero entre 1 y 10")
        if not (1 <= default <= 10):
            raise ValueError("default debe ser un entero entre 1 y 10")
        return default
    if isinstance(raw, bool):
        raise ValueError("aggressive debe ser un entero entre 1 y 10 (bool no válido)")
    if isinstance(raw, str):
        text = raw.strip()
        if not _INTEGER_RE.fullmatch(text):
            raise ValueError("aggressive debe ser un entero entre 1 y 10")
        value = int(text)
    elif isinstance(raw, int):
        value = raw
    else:
        raise ValueError("aggressive debe ser un entero entre 1 y 10")
    if not (1 <= value <= 10):
        raise ValueError("aggressive debe ser un entero entre 1 y 10")
    return value


def resolve_profile(level: int) -> AggressiveProfile:
    parsed = parse_level(level)
    return AggressiveProfile(level=parsed, **_TABLE[parsed])


def env_overrides(profile: AggressiveProfile) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for field, env_key in ENV_BY_FIELD.items():
        overrides[env_key] = str(getattr(profile, field))
    overrides["TALOS_AGGRESSIVE"] = str(profile.level)
    if profile.level == 5:
        for key in LEGACY_ENV_KEYS:
            overrides.pop(key, None)
    return overrides


def resolve_level(
    campaign: Path | None,
    cli_level: int | None,
    environ: Mapping[str, str],
    default_level: int = 5,
) -> tuple[int, str]:
    if cli_level is not None:
        return parse_level(cli_level), "cli"
    raw_env = environ.get("TALOS_AGGRESSIVE")
    if raw_env is not None and str(raw_env).strip() != "":
        return parse_level(raw_env), "env"
    if campaign is not None:
        try:
            data = json.loads(
                (campaign / "logs" / "aggressive.json").read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict) and "level" in data:
            try:
                return parse_level(data["level"]), "resume"
            except ValueError:
                pass
    return parse_level(default_level), "default"


def save_level(campaign: Path, level: int, source: str) -> None:
    parsed = parse_level(level)
    logs = campaign / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    payload = {
        "level": parsed,
        "source": source,
        "updated": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    write_text_atomic(logs / "aggressive.json", json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Perfil de agresión de TALOS")
    top = parser.add_subparsers(dest="command", required=True)
    resolve = top.add_parser("resolve")
    resolve.add_argument("--campaign", default=".")
    resolve.add_argument("--cli-level", default=None)
    resolve.add_argument("--default-level", default=5, type=int)
    resolve.add_argument("--save", action="store_true")
    resolve.add_argument("--format", choices=["json", "tsv"], default="json")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.command != "resolve":
        return 2
    campaign = Path(args.campaign).resolve()
    if not campaign.is_dir():
        print(f"no existe {campaign}", file=sys.stderr)
        return 2
    try:
        level, source = resolve_level(
            campaign,
            args.cli_level,
            os.environ,
            default_level=args.default_level,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    profile = resolve_profile(level)
    env_map = env_overrides(profile)
    if args.save:
        try:
            save_level(campaign, level, source)
        except OSError as exc:
            print(f"AVISO: no se pudo guardar aggressive.json: {exc}", file=sys.stderr)
    if args.format == "json":
        print(
            json.dumps(
                {"level": level, "source": source, "env": env_map},
                ensure_ascii=False,
            )
        )
        return 0
    for key, value in sorted(env_map.items()):
        print(f"{key}\t{value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
