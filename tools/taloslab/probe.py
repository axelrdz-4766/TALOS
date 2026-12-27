"""Structured probe result contract (controls + existing artifacts required)."""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from . import ensure_scripts_path, load_script_module

VALID_VERDICTS = frozenset({"CONFIRMED", "INCONCLUSIVE", "REFUTED"})


def _clean_tag(tag: str) -> str:
    value = re.sub(r"[^a-z0-9-]+", "-", str(tag or "").lower())
    value = re.sub(r"-{2,}", "-", value).strip("-")[:32]
    return value or "probe"


def build_result(
    *,
    tag: str,
    verdict: str,
    observed: str,
    controls: list[str],
    artifacts: list[str],
    campaign: Path | None = None,
    metrics: dict | None = None,
) -> dict:
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"verdict inválido: {verdict}")
    cleaned_controls = [
        str(item).strip() for item in (controls or []) if str(item).strip()
    ]
    if len(cleaned_controls) < 1:
        raise ValueError("probe requiere al menos un control o baseline")
    if verdict == "CONFIRMED":
        if len(cleaned_controls) < 2:
            raise ValueError(
                "CONFIRMED requiere al menos 2 controles (baseline y comprobación)"
            )
        if not str(observed or "").strip():
            raise ValueError("CONFIRMED requiere observed no vacío")
    base = Path(campaign) if campaign is not None else Path.cwd()
    invalid: list[str] = []
    for artifact in artifacts or []:
        path = Path(artifact)
        resolved = path if path.is_absolute() else base / path
        try:
            ok = resolved.is_file() and resolved.stat().st_size > 0
        except OSError:
            ok = False
        if not ok:
            invalid.append(str(artifact))
    if invalid:
        raise ValueError(
            "artefactos inexistentes o vacíos: " + ", ".join(invalid)
        )
    ensure_scripts_path()
    from campaign_lib import clean_untrusted_inline

    return {
        "schema_version": 1,
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "tag": _clean_tag(tag),
        "verdict": verdict,
        "observed": clean_untrusted_inline(observed, 2000),
        "controls": [clean_untrusted_inline(item, 500) for item in cleaned_controls],
        "artifacts": [str(Path(item)) for item in (artifacts or [])],
        "metrics": metrics or {},
    }


def write_result(path: Path, **kwargs) -> dict:
    data = build_result(**kwargs)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lib = load_script_module("_talos_campaign_lib_probe", "campaign_lib.py")
    lib.write_text_atomic(
        target, json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    )
    return data
