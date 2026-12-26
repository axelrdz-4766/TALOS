#!/usr/bin/env python3
"""Parse the ordered provider/model chain for Pi failover.

Environment:
    TALOS_LLM_CHAIN  full chain: "provider:model,provider2:model2"
    PI_FALLBACKS     fallbacks appended after PI_PROVIDER/PI_MODEL

Entries use `provider:model` (recommended; the model may contain `/` or `:`),
`provider/model` (first slash separates), or a bare model that inherits the
default provider. Empty/invalid entries are ignored, order is preserved and
duplicates are removed. With no chain configured the primary profile is used.

Usage:
    llm_chain.py [--default-provider P] [--default-model M] [--format lines|json]

`lines` prints one `provider<TAB>model` per attempt for run.sh.
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def parse_entries(raw: str, default_provider: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for chunk in (raw or "").split(","):
        text = chunk.strip()
        if not text:
            continue
        if ":" in text:
            provider, model = text.split(":", 1)
        elif "/" in text:
            provider, model = text.split("/", 1)
        else:
            provider, model = default_provider, text
        provider = provider.strip()
        model = model.strip()
        if not provider or not model:
            continue
        if any(char in provider + model for char in "\t\r\n"):
            continue
        entries.append((provider, model))
    return entries


def build_chain(default_provider: str, default_model: str) -> list[tuple[str, str]]:
    chain_raw = os.environ.get("TALOS_LLM_CHAIN", "").strip()
    fallbacks_raw = os.environ.get("PI_FALLBACKS", "").strip()
    if chain_raw:
        entries = parse_entries(chain_raw, default_provider)
    elif fallbacks_raw:
        entries = [(default_provider, default_model)]
        entries.extend(parse_entries(fallbacks_raw, default_provider))
    else:
        entries = [(default_provider, default_model)]
    result: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        if entry not in seen:
            seen.add(entry)
            result.append(entry)
    if not result:
        result = [(default_provider, default_model)]
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="TALOS ordered LLM failover chain")
    parser.add_argument("--default-provider", default=os.environ.get("PI_PROVIDER", "deepseek"))
    parser.add_argument("--default-model", default=os.environ.get("PI_MODEL", ""))
    parser.add_argument("--format", choices=["lines", "json"], default="lines")
    args = parser.parse_args()
    chain = build_chain(args.default_provider, args.default_model)
    if args.format == "json":
        print(
            json.dumps(
                [{"provider": provider, "model": model} for provider, model in chain],
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        for provider, model in chain:
            print(f"{provider}\t{model}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
