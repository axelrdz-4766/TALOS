#!/usr/bin/env python3
"""Gate for exploit-effect evidence (PROOF: marker) at F5/F6 and closure.

The gate is not a formal verifier. It requires that claims of access, root or
flags carry a ``PROOF:`` line and a non-empty artifact, verifies HTTP evidence
bundles with ``evidence.py`` and re-opens DONE when the configured mode is
enforce and required proof is missing.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence import verify_record  # noqa: E402
from state_set import set_field  # noqa: E402
from validate import load  # noqa: E402

PROOF_RE = re.compile(r"\bPROOF\s*:", re.I)
ROOT_RE = re.compile(
    r"(?:\buid\s*=\s*0\b|\beuid\s*=\s*0\b|\bwhoami\b[^.;\n]*\broot\b|"
    r"\bNT\s+AUTHORITY\\SYSTEM\b|\bSYSTEM\b)",
    re.I,
)
FLAG_RE = re.compile(r"\b(?:flag|user\.txt|root\.txt)\b", re.I)
PHASE_RE = re.compile(r"F\d+", re.I)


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


def objective_wants_root(campaign: Path) -> bool:
    path = campaign / "OBJECTIVE.md"
    if not path.is_file():
        return False
    text = path.read_text(encoding="utf-8", errors="replace")
    return bool(re.search(r"\b(?:root|SYSTEM|flags?|administrator)\b", text, re.I))


def proof_text(fact: dict) -> str:
    return str(fact.get("hecho", "") or "")


def proof_after_marker(text: str) -> str:
    match = PROOF_RE.search(text)
    return text[match.end():].strip() if match else ""


def artifact_valid(campaign: Path, raw: str) -> tuple[bool, str]:
    paths = artifact_paths(campaign, raw)
    if not paths:
        return False, "sin artefacto"
    errors: list[str] = []
    for path in paths:
        if not path.is_file():
            errors.append(f"{path.name}: no existe")
            continue
        if path.name == "record.json":
            verify_errors = verify_record(path.parent)
            if verify_errors:
                errors.extend(verify_errors[:2])
                continue
        try:
            if path.stat().st_size == 0:
                errors.append(f"{path.name}: vacío")
                continue
        except OSError as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        return True, ""
    return False, "; ".join(errors[:3]) or "artefacto inválido"


def evaluate(campaign: Path, mode: str | None = None) -> dict:
    mode = (mode or os.environ.get("TALOS_PROOF_GATE", "warn") or "warn").strip().lower()
    if mode not in {"warn", "enforce", "off"}:
        mode = "warn"
    result = load(campaign)
    state = result.get("state", {})
    phase = phase_key(str(state.get("PHASE", "") or ""))
    status = str(state.get("STATUS", "") or "").upper()
    foothold = str(state.get("FOOTHOLD", "") or "").strip().lower()
    foothold_yes = foothold in {"yes", "true", "1", "si", "sí"}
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
        data["reason"] = "gate desactivado (TALOS_PROOF_GATE=off)"
        return data
    if result.get("errors"):
        data["reason"] = "campaña inválida; validate.py debe corregirse primero"
        return data
    if status.startswith("BLOCKED"):
        data["reason"] = "campaña BLOCKED; el gate de prueba no interviene"
        return data
    if phase not in {"F5", "F6", "F7", "F8", "F9"} and not status.startswith("DONE"):
        data["reason"] = "la fase actual no requiere prueba de efecto"
        return data
    if not (foothold_yes or status.startswith("DONE")):
        data["reason"] = "sin FOOTHOLD: yes; gate de prueba no aplicable"
        return data

    data["applicable"] = True
    blockers: list[str] = data["blockers"]
    warnings: list[str] = data["warnings"]
    facts = result.get("facts", {})
    proof_facts = [
        fact
        for fact in facts.values()
        if fact.get("tag") == "VERIFIED" and PROOF_RE.search(proof_text(fact))
    ]
    valid: list[tuple[str, str]] = []
    for fact in proof_facts:
        fid = str(fact.get("id", "?"))
        text = proof_text(fact)
        after = proof_after_marker(text)
        if not after:
            blockers.append(f"{fid}: PROOF: vacío")
        ok, reason = artifact_valid(campaign, str(fact.get("artefacto", "") or ""))
        if not ok:
            blockers.append(f"{fid}: PROOF sin artefacto válido ({reason})")
            continue
        if not re.search(r"\b(?:check|comprobacion|comprobación|second|segunda)\b", text, re.I):
            warnings.append(
                f"{fid}: PROOF sin `check=`/comprobación independiente; agregá la segunda vía"
            )
        if after:
            valid.append((fid, text))

    if not proof_facts:
        blockers.append(
            "F5/F6: falta un hecho VERIFIED con `PROOF:` y artefacto; "
            "el gate no acepta un exploit sólo por rc=0"
        )
    plans_root = objective_wants_root(campaign)
    wants_foothold = foothold_yes
    if wants_foothold:
        if not any(not ROOT_RE.search(text) and not FLAG_RE.search(text) for _, text in valid):
            blockers.append(
                "F5/F6: falta un PROOF válido del foothold (acceso inicial; no root/flag)"
            )
    if plans_root and (phase in {"F6", "F7", "F8", "F9"} or status.startswith("DONE")):
        if not any(ROOT_RE.search(text) or FLAG_RE.search(text) for _, text in valid):
            blockers.append(
                "F6/cierre: falta un PROOF válido de root/SYSTEM o flag "
                "(con artefacto verificado)"
            )
    data["metrics"] = {
        "proof_facts": len(proof_facts),
        "valid_proofs": len(valid),
        "objective_root": plans_root,
    }
    return data


def review_text(data: dict) -> str:
    lines = [
        "# PRUEBA DE EFECTO INCOMPLETA",
        "",
        "TALOS no encontró la prueba de efecto que exige el cierre "
        f"(fase {data.get('phase') or '—'}, estado {data.get('status') or '—'}, modo {data.get('mode')}).",
    ]
    if data.get("phase_adjusted_to"):
        lines.append(f"La fase fue revertida a {data['phase_adjusted_to']}.")
    if data.get("status_reopened"):
        lines.append("El cierre se reabrió para completar la prueba.")
    lines += [
        "",
        "## Cómo cerrar",
        "",
        "- Registrá el efecto como hecho VERIFIED con `PROOF:` en `hecho`.",
        "- El artefacto debe existir y no estar vacío; si es HTTP, debe ser un "
        "`notes/evidence/E-####/record.json` que pase `evidence.py verify`.",
        "- Incluí efecto observado y comprobación independiente, por ejemplo: "
        "`PROOF: efecto=uid=0; check=id vía shell; second=flag root por md5`.",
        "- No uses sólo el exit code de un exploit como prueba.",
    ]
    if data.get("blockers"):
        lines += ["", "## Bloqueos", ""] + [f"- {item}" for item in data["blockers"]]
    return "\n".join(lines) + "\n"


def apply_state(data: dict, campaign: Path) -> None:
    if data.get("mode") != "enforce" or not data.get("blockers"):
        return
    if data.get("phase") == "F7":
        set_field(campaign / "STATE.md", "PHASE", "F6")
        data["phase_adjusted_to"] = "F6"
    if data.get("status", "").startswith("DONE"):
        set_field(campaign / "STATE.md", "STATUS", "RUNNING")
        data["status_reopened"] = True


def write_review(campaign: Path, data: dict) -> Path:
    path = campaign / "logs" / "PROOF_REVIEW.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(review_text(data), encoding="utf-8")
    return path


def summary_text(data: dict) -> str:
    if not data.get("applicable"):
        return f"Gate de prueba de efecto: no aplicable ({data.get('reason', 'sin datos')})."
    metrics = data.get("metrics", {})
    return (
        f"- Prueba de efecto · fase {data.get('phase')} · estado {data.get('status')} · "
        f"gate {len(data.get('blockers', []))} bloqueo(s) · "
        f"PROOF válidos {metrics.get('valid_proofs', 0)}/{metrics.get('proof_facts', 0)}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Gate de prueba de efecto PROOF:")
    parser.add_argument("campaign", nargs="?", default=".")
    parser.add_argument("--mode", choices=["warn", "enforce", "off"], default=None)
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
    else:
        print(summary_text(data))
        if not args.summary:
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
