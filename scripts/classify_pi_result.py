#!/usr/bin/env python3
"""Classify a Pi run summary into a single failure/success reason.

This is the only source of truth for the reason strings consumed by run.sh:
all model-chain failover and transient-retry decisions derive from it.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping

REASON_AUTH = "API_AUTH"
REASON_BUDGET = "API_BUDGET"
REASON_STALL = "MODEL_STALL"
REASON_TIMEOUT = "TIMEOUT"
REASON_TRANSIENT = "API_TRANSIENT"
REASON_PI_ERROR = "PI_ERROR"
REASON_OK = ""

AUTH_RE = re.compile(
    r"no api key found|authentication fails|authentication failed|unauthorized|http 401|\b401\b",
    re.I,
)
BUDGET_RE = re.compile(r"insufficient|quota|credit limit|http 402", re.I)
PI_ERROR_RE = re.compile(r"unknown option|no models available", re.I)
TRANSIENT_RE = re.compile(
    r"connection error|eai_again|econnreset|econnrefused|etimedout|socket hang up|"
    r"overloaded|rate limit|http 429|http 502|http 503|http 504|\b429\b|\b502\b|\b503\b|\b504\b",
    re.I,
)


def classify(summary: Mapping[str, Any], raw_tail: str | None = None) -> str:
    text = "\n".join(
        [
            str(summary.get("raw_tail") or ""),
            raw_tail or "",
            str(summary.get("error") or ""),
        ]
    )
    try:
        rc = int(summary.get("rc", 1))
    except (TypeError, ValueError):
        rc = 1
    if AUTH_RE.search(text):
        return REASON_AUTH
    if BUDGET_RE.search(text):
        return REASON_BUDGET
    if summary.get("stalled") is True:
        return REASON_STALL
    if bool(summary.get("timed_out")) or rc == 124:
        return REASON_TIMEOUT
    if PI_ERROR_RE.search(text):
        return REASON_PI_ERROR
    if TRANSIENT_RE.search(text) and (rc != 0 or "PI_ERROR:" in text):
        return REASON_TRANSIENT
    if rc != 0:
        return REASON_PI_ERROR
    return REASON_OK


def is_transient(reason: str) -> bool:
    return reason in {REASON_STALL, REASON_TIMEOUT, REASON_TRANSIENT}


def main() -> int:
    parser = argparse.ArgumentParser(description="Clasifica el resultado de Pi")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--summary", help="archivo JSON de summary de pi_runner")
    group.add_argument("--is-transient", help="evaluar si una razón es transitoria")
    args = parser.parse_args()

    if args.is_transient is not None:
        return 0 if is_transient(args.is_transient) else 1

    try:
        data = json.loads(Path(args.summary).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: no se pudo leer summary: {exc}", file=sys.stderr)
        return 2
    if not isinstance(data, dict):
        print("ERROR: el summary no es un objeto JSON", file=sys.stderr)
        return 2
    print(classify(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
