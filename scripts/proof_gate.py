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
from campaign_lib import artifact_paths  # noqa: E402
from evidence import verify_record  # noqa: E402
from state_set import set_field  # noqa: E402
from validate import load  # noqa: E402

PROOF_RE = re.compile(r"\bPROOF\s*:", re.I)
ROOT_RE = re.compile(
    r"(?:\buid\s*=\s*0\b|\beuid\s*=\s*0\b|\bwhoami\b[^.;\n]*\broot\b|"
    r"\bNT\s+AUTHORITY\\SYSTEM\b|\bSYSTEM\b)",
    re.I,
)
ROOT_EVIDENCE_RE = re.compile(
    r"(?:\b(?:uid|euid)\s*=\s*0\b|\bNT\s+AUTHORITY\\SYSTEM\b)", re.I
)
ROOT_NEGATIVE_RE = re.compile(
    r"(?:access\s+is\s+denied|access\s+denied|permission\s+denied|"
    r"\bdenied\b|no\s+obtenid[oa]s?|no\s+se\s+obtuvo|no\s+se\s+pudo|"
    r"existen\s+pero|\bsin\s+root\b|\bno\s+root\b)",
    re.I,
)
FLAG_RE = re.compile(r"\b(?:flag|user\.txt|root\.txt)\b", re.I)
PHASE_RE = re.compile(r"F\d+", re.I)


def phase_key(value: str) -> str:
    match = PHASE_RE.search(value or "")
    return match.group(0).upper() if match else (value or "").strip().upper()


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


def positive_root_text(text: str, require_proof: bool = True) -> bool:
    """True only for observed root/SYSTEM evidence, never a mere mention.

    The caller can still cite the fact's ``PROOF:`` marker; this helper rejects
    negative contexts such as "root.txt ... Access is denied" and accepts
    explicit uid=0/euid=0 or NT AUTHORITY\\SYSTEM output.
    """
    value = str(text or "")
    if not value.strip():
        return False
    if require_proof and not PROOF_RE.search(value):
        return False
    if ROOT_NEGATIVE_RE.search(value):
        return False
    return bool(ROOT_EVIDENCE_RE.search(value))


def root_artifact_positive(campaign: Path, relative: str) -> bool:
    """True if a known root-proof artifact exists and contains positive evidence."""
    path = Path(campaign) / relative
    try:
        if not path.is_file() or path.stat().st_size <= 0:
            return False
        data = path.read_bytes()[: 4 * 1024 * 1024]
    except OSError:
        return False
    return positive_root_text(data.decode("utf-8", errors="replace"), require_proof=False)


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


def _strict_fact_check(campaign: Path, fact: dict) -> tuple[bool, list[str]]:
    fid = str(fact.get("id", "?"))
    text = proof_text(fact)
    raw_artifacts = str(fact.get("artefacto", "") or "")
    paths = artifact_paths(campaign, raw_artifacts)
    blockers: list[str] = []
    if not paths:
        return False, [f"{fid}: strict PROOF cita artefactos inexistentes/vacíos: sin artefactos"]
    bad = []
    for path in paths:
        try:
            ok = path.is_file() and path.stat().st_size > 0
        except OSError:
            ok = False
        if not ok:
            bad.append(path.name)
    if bad:
        return False, [
            f"{fid}: strict PROOF cita artefactos inexistentes/vacíos: {', '.join(bad)}"
        ]
    blob_parts: list[str] = []
    reproduction = False
    proof_check_ok = False
    xss_ok = False
    for path in paths:
        try:
            data = path.read_bytes()[: 4 * 1024 * 1024]
            blob_parts.append(data.decode("utf-8", errors="replace"))
        except OSError:
            continue
        if path.suffix.lower() in {".py", ".sh", ".ps1", ".rb", ".pl"}:
            reproduction = True
        if path.name == "record.json":
            try:
                if not verify_record(path.parent):
                    reproduction = True
            except Exception:
                pass
            body = path.parent / "response.body"
            if body.is_file():
                try:
                    blob_parts.append(
                        body.read_bytes()[: 4 * 1024 * 1024].decode(
                            "utf-8", errors="replace"
                        )
                    )
                except OSError:
                    pass
        if path.suffix.lower() == ".json":
            try:
                payload = json.loads(
                    path.read_text(encoding="utf-8", errors="replace")
                )
            except (OSError, ValueError):
                payload = None
            if isinstance(payload, dict):
                if payload.get("tool") == "proof_check.py":
                    try:
                        from proof_check import verify_summary_file

                        summary_ok = (
                            payload.get("verdict") == "CONFIRMED"
                            and verify_summary_file(path, campaign)[0]
                        )
                    except Exception:
                        summary_ok = False
                    if summary_ok:
                        reproduction = True
                        proof_check_ok = True
                    for observation in payload.get("observations") or []:
                        if not isinstance(observation, dict):
                            continue
                        ev_dir = Path(str(observation.get("evidence_dir", "")))
                        if not ev_dir.is_absolute():
                            ev_dir = campaign / ev_dir
                        body_path = ev_dir / "response.body"
                        if body_path.is_file():
                            try:
                                blob_parts.append(
                                    body_path.read_bytes()[: 4 * 1024 * 1024].decode(
                                        "utf-8", errors="replace"
                                    )
                                )
                            except OSError:
                                pass
                if (
                    payload.get("mode") == "xss"
                    and payload.get("executed") is True
                    and str(payload.get("channel", "")) in {"dialog", "window-var"}
                ):
                    xss_ok = True
    blob = "\n".join(blob_parts)
    root_claim = bool(ROOT_RE.search(text))
    root_txt_claim = bool(re.search(r"\broot\.txt\b", text, re.I))
    user_txt_claim = bool(re.search(r"\buser\.txt\b", text, re.I))
    xss_claim = bool(re.search(r"\bXSS\b|cross-site scripting", text, re.I))
    if root_claim:
        if not (
            re.search(r"\b[eu]id=0\(", blob)
            or re.search(r"NT AUTHORITY\\SYSTEM", blob, re.I)
        ):
            blockers.append(
                f"{fid}: strict PROOF afirma root pero ningún artefacto contiene uid=0( o SYSTEM"
            )
    if root_txt_claim:
        flag_path = campaign / "loot" / "root.txt"
        flag_value = ""
        try:
            if flag_path.is_file():
                flag_value = flag_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            flag_value = ""
        if not flag_value:
            blockers.append(f"{fid}: strict PROOF root.txt sin flag en loot/root.txt")
        elif flag_value not in blob:
            blockers.append(
                f"{fid}: strict PROOF root.txt no aparece literalmente en los artefactos citados"
            )
    if user_txt_claim:
        flag_path = campaign / "loot" / "user.txt"
        flag_value = ""
        try:
            if flag_path.is_file():
                flag_value = flag_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            flag_value = ""
        if not flag_value:
            blockers.append(f"{fid}: strict PROOF user.txt sin flag en loot/user.txt")
        elif flag_value not in blob:
            blockers.append(
                f"{fid}: strict PROOF user.txt no aparece literalmente en los artefactos citados"
            )
    if xss_claim and not (root_claim or root_txt_claim or user_txt_claim):
        if not xss_ok:
            blockers.append(
                f"{fid}: strict PROOF XSS requiere xss-evidence.json con executed=true "
                "y canal dialog/window-var"
            )
    if not reproduction:
        blockers.append(
            f"{fid}: strict exige script PoC reproducible, expediente E1 o proof_check válido citado"
        )
    return not blockers, blockers


def evaluate(campaign: Path, mode: str | None = None) -> dict:
    mode = (mode or os.environ.get("TALOS_PROOF_GATE", "warn") or "warn").strip().lower()
    if mode not in {"warn", "enforce", "strict", "off"}:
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
    strict_valid: list[tuple[str, str]] = []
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
            if mode == "strict":
                strict_ok, strict_blockers = _strict_fact_check(campaign, fact)
                if strict_ok:
                    strict_valid.append((fid, text))
                else:
                    blockers.extend(strict_blockers)

    if not proof_facts:
        blockers.append(
            "F5/F6: falta un hecho VERIFIED con `PROOF:` y artefacto; "
            "el gate no acepta un exploit sólo por rc=0"
        )
    plans_root = objective_wants_root(campaign)
    aggregate_valid = strict_valid if mode == "strict" else valid
    wants_foothold = foothold_yes
    if wants_foothold:
        if not any(
            not ROOT_RE.search(text) and not FLAG_RE.search(text)
            for _, text in aggregate_valid
        ):
            blockers.append(
                "F5/F6: falta un PROOF válido del foothold (acceso inicial; no root/flag)"
            )
    if plans_root and (phase in {"F6", "F7", "F8", "F9"} or status.startswith("DONE")):
        if mode == "strict":
            root_proof_ok = any(
                ROOT_RE.search(text) or re.search(r"\broot\.txt\b", text, re.I)
                for _, text in strict_valid
            )
        else:
            root_proof_ok = any(
                ROOT_RE.search(text) or FLAG_RE.search(text) for _, text in valid
            )
        if not root_proof_ok:
            blockers.append(
                "F6/cierre: falta un PROOF válido de root/SYSTEM o flag "
                "(con artefacto verificado)"
            )
    if mode == "strict":
        if str(os.environ.get("TALOS_DECOY_STRICT_BLOCK", "0") or "0").strip() == "1":
            try:
                import decoy_guard

                decoy_res = decoy_guard.evaluate(campaign)
                direct_kinds = {"catch_all_200", "generic_success_only"}
                valid_ids = {fid for fid, _text in strict_valid}
                for alert in decoy_res.get("alerts", []):
                    if alert.get("kind") not in direct_kinds:
                        continue
                    for fid in alert.get("fact_ids", []):
                        if fid in valid_ids:
                            strict_valid[:] = [
                                item for item in strict_valid if item[0] != fid
                            ]
                            valid_ids.discard(fid)
                            blockers.append(
                                f"strict anti-decoy {fid}: "
                                + str(alert.get("summary", ""))[:200]
                            )
                    if alert.get("kind") == "catch_all_200":
                        evidence_ids = set(alert.get("evidence_ids", []) or [])
                        if not evidence_ids:
                            continue
                        kept = []
                        for fid, text in strict_valid:
                            fact = next(
                                (
                                    item
                                    for item in proof_facts
                                    if str(item.get("id", "")) == fid
                                ),
                                {},
                            )
                            raw_art = str(fact.get("artefacto", "") or "")
                            haystack = raw_art + " " + str(fact.get("comando", "") or "")
                            cited = set(re.findall(r"\bE-\d{3,}\b", haystack))
                            for path in artifact_paths(campaign, raw_art):
                                for part in path.parts:
                                    if re.fullmatch(r"E-\d{3,}", part):
                                        cited.add(part)
                            if evidence_ids & cited:
                                valid_ids.discard(fid)
                                blockers.append(
                                    f"strict anti-decoy {fid}: expediente E-### citado "
                                    "forma parte de un grupo catch-all 200 sin diferencial"
                                )
                            else:
                                kept.append((fid, text))
                        strict_valid[:] = kept
            except Exception:
                warnings.append("decoy_guard strict check error")
        if (
            os.environ.get("TALOS_PROOF_RETEST", "0").strip() == "1"
            and plans_root
            and (phase in {"F6", "F7", "F8", "F9"} or status.startswith("DONE"))
        ):
            clean_room_verdict = "none"
            clean_room_ok = False
            try:
                from clean_room import run_spec as clean_room_run_spec

                for fact in proof_facts:
                    fid = str(fact.get("id", "?"))
                    if fid not in {item[0] for item in strict_valid}:
                        continue
                    haystack = (
                        str(fact.get("artefacto", "") or "")
                        + " "
                        + str(fact.get("comando", "") or "")
                    )
                    tokens = re.findall(
                        r"[A-Za-z0-9_./-]*clean-room\.json", haystack
                    )
                    for token in tokens:
                        spec_path = Path(token)
                        if not spec_path.is_absolute():
                            spec_path = campaign / spec_path
                        if not spec_path.is_file():
                            continue
                        try:
                            outcome = clean_room_run_spec(campaign, spec_path)
                        except Exception:
                            continue
                        clean_room_verdict = str(outcome.get("verdict", "invalid_spec"))
                        if clean_room_verdict == "reproduced":
                            clean_room_ok = True
                            break
                    if clean_room_ok:
                        break
            except Exception:
                clean_room_ok = False
            data.setdefault("metrics", {})["clean_room_verdict"] = clean_room_verdict
            if not clean_room_ok:
                blockers.append(
                    "strict clean-room: ningún PROOF pasó la re-ejecución independiente "
                    "con control negativo (TALOS_PROOF_RETEST=1)"
                )
    data["metrics"] = {
        "proof_facts": len(proof_facts),
        "valid_proofs": len(valid),
        "objective_root": plans_root,
        **(
            {"strict_valid_proofs": len(strict_valid)}
            if mode == "strict"
            else {}
        ),
        **(
            {"clean_room_verdict": data.get("metrics", {}).get("clean_room_verdict")}
            if "clean_room_verdict" in data.get("metrics", {})
            else {}
        ),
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
    if data.get("mode") not in {"enforce", "strict"} or not data.get("blockers"):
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
    parser.add_argument(
        "--mode", choices=["warn", "enforce", "strict", "off"], default=None
    )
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
