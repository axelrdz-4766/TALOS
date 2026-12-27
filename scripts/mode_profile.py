#!/usr/bin/env python3
"""Per-campaign execution mode: standard or fast ctf profile."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import write_text_atomic  # noqa: E402

VALID_MODES = ("standard", "ctf")
MODE_FILE = "logs/mode-profile.json"


def resolve_mode(
    cli_mode: str | None,
    environ: Mapping[str, str],
    campaign: Path | None = None,
) -> tuple[str, str]:
    cli = str(cli_mode or "").strip()
    if cli:
        if cli not in VALID_MODES:
            raise ValueError("--mode debe ser standard o ctf")
        return cli, "cli"
    env_mode = str(environ.get("TALOS_MODE", "") or "").strip()
    if env_mode:
        if env_mode not in VALID_MODES:
            raise ValueError("--mode debe ser standard o ctf")
        return env_mode, "env"
    if campaign is not None:
        try:
            data = json.loads(
                (Path(campaign) / MODE_FILE).read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict):
            mode = str(data.get("mode", "") or "").strip()
            if mode in VALID_MODES:
                return mode, "resume"
    return "standard", "default"


def overrides_for_mode(mode: str) -> dict[str, str]:
    if mode == "standard":
        return {}
    if mode == "ctf":
        return {"TALOS_PROOF_GATE": "enforce", "TALOS_ROOT_SVC_GATE": "warn"}
    raise ValueError("--mode debe ser standard o ctf")


def default_aggressive_level(mode: str) -> int:
    if mode == "standard":
        return 5
    if mode == "ctf":
        return 6
    raise ValueError("--mode debe ser standard o ctf")


def save_mode(campaign: Path, mode: str, source: str) -> None:
    if mode not in VALID_MODES:
        raise ValueError("--mode debe ser standard o ctf")
    logs = Path(campaign) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    payload = {
        "mode": mode,
        "source": source,
        "updated": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    write_text_atomic(
        logs / "mode-profile.json",
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    )


def build_prompt_banner(mode: str, repo_root: Path) -> str:
    if mode == "standard":
        return ""
    if mode != "ctf":
        raise ValueError("--mode debe ser standard o ctf")
    path = Path(repo_root) / "framework" / "MODE_CTF.md"
    try:
        content = path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    if not content:
        return ""
    return "# MODO CTF ACTIVO (ritmo rápido de laboratorio)\n\n" + content + "\n\n---\n\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mode_profile.py")
    top = parser.add_subparsers(dest="command", required=True)
    resolve = top.add_parser("resolve")
    resolve.add_argument("--campaign", default=None)
    resolve.add_argument("--cli-mode", default=None)
    resolve.add_argument("--save", action="store_true")
    resolve.add_argument("--format", choices=["json", "tsv"], default="json")
    overrides = top.add_parser("overrides")
    overrides.add_argument("--mode", required=True)
    overrides.add_argument("--format", choices=["json", "tsv"], default="tsv")
    default_agg = top.add_parser("default-aggressive")
    default_agg.add_argument("--mode", required=True)
    banner = top.add_parser("banner")
    banner.add_argument("--mode", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "resolve":
            campaign = Path(args.campaign).resolve() if args.campaign else None
            mode, source = resolve_mode(args.cli_mode, os.environ, campaign)
            if args.save and campaign is not None:
                save_mode(campaign, mode, source)
            if args.format == "tsv":
                sys.stdout.write(f"{mode}\t{source}\n")
            else:
                print(
                    json.dumps(
                        {"mode": mode, "source": source}, ensure_ascii=False
                    )
                )
            return 0
        if args.command == "overrides":
            values = overrides_for_mode(args.mode)
            if args.format == "json":
                print(json.dumps(values, ensure_ascii=False))
            else:
                for key, value in sorted(values.items()):
                    sys.stdout.write(f"{key}\t{value}\n")
            return 0
        if args.command == "default-aggressive":
            print(default_aggressive_level(args.mode))
            return 0
        if args.command == "banner":
            repo_root = Path(__file__).resolve().parent.parent
            sys.stdout.write(build_prompt_banner(args.mode, repo_root))
            return 0
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
