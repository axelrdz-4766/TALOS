#!/usr/bin/env python3
"""Shadow curation of playbook lessons; never writes to framework/playbooks."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
from campaign_lib import (  # noqa: E402
    FACT_COLUMNS,
    artifact_paths,
    clean_untrusted_inline,
    read_table,
    render_table,
    write_text_atomic,
)
from playbook_index import (  # noqa: E402
    GENERIC_FORBIDDEN_TAGS,
    parse_playbook_meta,
    suggest_playbooks,
)

STATUSES = ("candidate", "withdrawn", "validated-shadow", "rejected-shadow")
MIN_CASES_FOR_VALIDATION = 4
MAX_CASES_FOR_VALIDATION = 200
DEFAULT_OUT_SUBDIR = "notes/proposed-playbooks"
MAX_TAGS_PER_LESSON = 5
LESSON_ID_RE = re.compile(r"^(?:les|avo)-[0-9a-f]{10}$")
_STOPWORDS = frozenset(
    {
        "para", "como", "esta", "este", "con", "sin", "por", "que", "del",
        "las", "los", "una", "uno", "http", "https", "root", "user", "comando",
        "archivo", "servicio", "desde", "entre", "sobre", "cuando", "donde",
        "tambien", "pero", "solo", "todo", "todos", "esta", "ese", "esa",
        "the", "and", "with", "from", "that", "this", "have", "were", "will",
        "into", "then", "when", "where", "which", "using", "used",
    }
)
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}")


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def sanitize_for_playbook(text: str) -> str:
    lines = str(text or "").splitlines()
    value = "\n".join(clean_untrusted_inline(line, 600) for line in lines)
    value = re.sub(r"\b[0-9a-fA-F]{32}\b", "<hash>", value)
    value = re.sub(r"[A-Za-z0-9_-]+\.htb\b", "vhost.example.test", value, flags=re.I)
    value = re.sub(r"\b10\.(?:129|10)\.\d{1,3}\.\d{1,3}\b", "<IP>", value)
    value = re.sub(r"/home/[A-Za-z0-9_-]+", "<HOME>", value)
    value = re.sub(
        r"(?i)(password|passwd|pwd)[:=]\s*[A-Za-z0-9!@#$%^&*()+_-]{6,}",
        r"\1=<redactado>",
        value,
    )
    value = re.sub(
        r"\beyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+){1,2}", "<token>", value
    )
    value = re.sub(r"\bsk-[A-Za-z0-9_-]{16,}", "<key>", value)
    bad_tokens = ("ven" + "ice", "un" + "restricted", "un" + "censored")
    for token in bad_tokens:
        value = re.sub(re.escape(token), "<redactado>", value, flags=re.I)
    return value


def _content_sha(cand: dict) -> str:
    payload = {
        "kind": cand.get("kind", "lesson"),
        "cue_tags": list(cand.get("cue_tags", []) or []),
        "support_facts": list(cand.get("support_facts", []) or []),
        "action_steps": list(cand.get("action_steps", []) or []),
    }
    return hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _collect_hex64(obj) -> set[str]:
    found: set[str] = set()
    if isinstance(obj, str):
        if _HEX64_RE.fullmatch(obj):
            found.add(obj.lower())
    elif isinstance(obj, dict):
        for value in obj.values():
            found |= _collect_hex64(value)
    elif isinstance(obj, list):
        for value in obj:
            found |= _collect_hex64(value)
    return found


def _quarantined_hashes(campaign: Path) -> set[str]:
    path = Path(campaign) / "logs" / "quarantine.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return _collect_hex64(data)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _table_rows(path: Path) -> tuple[dict[str, int], list[list[str]]]:
    try:
        header, rows = read_table(path)
    except Exception:
        return {}, []
    return {str(name).strip().lower(): i for i, name in enumerate(header)}, rows


def _cell(row: list[str], index: dict[str, int], name: str) -> str:
    position = index.get(name)
    if position is None or position >= len(row):
        return ""
    return str(row[position]).strip()


def _cue_tags(text: str) -> list[str]:
    counts: dict[str, int] = {}
    for word in re.findall(r"[a-z][a-z0-9-]{2,18}", str(text or "").lower()):
        if word in _STOPWORDS or word in GENERIC_FORBIDDEN_TAGS:
            continue
        counts[word] = counts.get(word, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [word for word, _count in ordered[:MAX_TAGS_PER_LESSON]]


def _suggest_target_playbook(cue_tags: list[str]) -> str | None:
    playbooks = REPO_ROOT / "framework" / "playbooks"
    if not playbooks.is_dir() or not cue_tags:
        return None
    wanted = set(cue_tags)
    best_name = None
    best_score = 0
    for path in sorted(playbooks.glob("*.md")):
        if path.name == "README.md":
            continue
        try:
            tags, _title = parse_playbook_meta(path.read_text(encoding="utf-8"))
        except OSError:
            continue
        score = len(wanted & set(tags))
        if score > best_score or (score == best_score and score > 0 and best_name and path.name < best_name):
            best_score = score
            best_name = path.name
    return best_name if best_score > 0 else None


def extract_candidate_lessons(campaign: Path) -> list[dict]:
    campaign = Path(campaign)
    f_index, fact_rows = _table_rows(campaign / "FACTS.md")
    i_index, intent_rows = _table_rows(campaign / "INTENTS.md")
    d_index, dead_rows = _table_rows(campaign / "DEADENDS.md")
    intents: dict[str, dict] = {}
    for row in intent_rows:
        iid = _cell(row, i_index, "id")
        if not iid:
            continue
        intents[iid] = {
            "familia": _cell(row, i_index, "familia") or "general",
            "estado": _cell(row, i_index, "estado").upper(),
            "accion": _cell(row, i_index, "accion"),
        }
    grouped: dict[str, list[dict]] = {}
    for row in fact_rows:
        if _cell(row, f_index, "tag") != "VERIFIED":
            continue
        padre = _cell(row, f_index, "padre")
        intent = intents.get(padre)
        if not intent or intent["estado"] != "DONE":
            continue
        familia = intent["familia"] or "general"
        hecho = _cell(row, f_index, "hecho")
        if familia == "general" and "PROOF:" not in hecho:
            continue
        grouped.setdefault(familia, []).append(
            {
                "id": _cell(row, f_index, "id"),
                "hecho": hecho,
                "artefacto": _cell(row, f_index, "artefacto"),
                "accion": intent["accion"],
            }
        )
    candidates: list[dict] = []
    for familia, facts in sorted(grouped.items()):
        if len(facts) < 2 or not any("PROOF:" in item["hecho"] for item in facts):
            continue
        ordered = sorted(
            facts,
            key=lambda item: (
                0 if "PROOF:" in item["hecho"] else 1,
                int(item["id"].split("-", 1)[1])
                if item["id"].startswith("F-") and item["id"][2:].isdigit()
                else 9999,
            ),
        )
        support = [item["id"] for item in ordered[:8]]
        artifact_hashes: dict[str, str] = {}
        for item in ordered:
            count = 0
            for path in artifact_paths(campaign, item["artefacto"]):
                try:
                    if not path.is_file():
                        continue
                    rel = path.resolve().relative_to(campaign.resolve()).as_posix()
                    artifact_hashes[rel] = _sha256_file(path)
                    count += 1
                except (OSError, ValueError):
                    continue
                if count >= 3:
                    break
        tags = _cue_tags(
            "\n".join(item["hecho"] + " " + item["accion"] for item in ordered)
        )
        if not tags:
            continue
        steps = []
        for item in ordered:
            step = clean_untrusted_inline(item["accion"], 140)
            if step and step not in steps:
                steps.append(step)
            if len(steps) >= 4:
                break
        base_key = (
            f"{campaign.resolve().name}|{familia}|" + "|".join(support[:4])
        )
        lesson_id = "les-" + hashlib.sha256(base_key.encode()).hexdigest()[:10]
        candidates.append(
            {
                "lesson_id": lesson_id,
                "kind": "lesson",
                "family": familia,
                "status": "candidate",
                "cue_tags": tags,
                "support_facts": support,
                "artifact_sha256": artifact_hashes,
                "action_steps": [sanitize_for_playbook(step) for step in steps],
                "target_playbook": _suggest_target_playbook(tags),
                "source_campaign": str(campaign.resolve()),
                "withdrawn_at": "",
                "withdraw_reason": "",
                "shadow_validation": None,
            }
        )
    dead_by_family: dict[str, list[dict]] = {}
    for row in dead_rows:
        item = {
            "primitiva": _cell(row, d_index, "primitiva"),
            "motivo": _cell(row, d_index, "motivo"),
            "cambio": _cell(row, d_index, "cambio"),
            "familia": _cell(row, d_index, "familia") or "general",
        }
        dead_by_family.setdefault(item["familia"], []).append(item)
    for familia, rows in sorted(dead_by_family.items()):
        if len(rows) < 3:
            continue
        has_verified = any(
            intent["familia"] == familia and intent["estado"] == "DONE"
            for intent in intents.values()
        ) and any(
            _cell(row, f_index, "tag") == "VERIFIED"
            and intents.get(_cell(row, f_index, "padre"), {}).get("familia") == familia
            for row in fact_rows
        )
        if has_verified:
            continue
        tags = _cue_tags(
            "\n".join(item["motivo"] + " " + item["primitiva"] for item in rows)
        )
        if not tags:
            continue
        reasons = []
        changes = []
        for item in rows:
            reason = sanitize_for_playbook(item["motivo"])[:120]
            change = sanitize_for_playbook(item["cambio"])[:140]
            if reason and reason not in reasons:
                reasons.append(reason)
            if change and change not in changes:
                changes.append(change)
            if len(reasons) >= 4 and len(changes) >= 3:
                break
        base_key = f"{campaign.resolve().name}|{familia}|avoid|" + "|".join(
            sorted(item["motivo"] for item in rows)[:4]
        )
        lesson_id = "avo-" + hashlib.sha256(base_key.encode()).hexdigest()[:10]
        candidates.append(
            {
                "lesson_id": lesson_id,
                "kind": "avoid",
                "family": familia,
                "status": "candidate",
                "cue_tags": tags,
                "support_facts": [],
                "artifact_sha256": {},
                "action_steps": changes[:3],
                "reasons": reasons[:4],
                "target_playbook": _suggest_target_playbook(tags),
                "source_campaign": str(campaign.resolve()),
                "withdrawn_at": "",
                "withdraw_reason": "",
                "shadow_validation": None,
            }
        )
    return candidates


def render_draft_markdown(cand: dict, for_export: bool = False) -> str:
    tags = cand.get("cue_tags", []) or []
    lines = [f"<!-- talos-playbook tags: {','.join(str(tag) for tag in tags)} -->", ""]
    if for_export:
        title = "Lecciones de laboratorio: " + ", ".join(str(t) for t in tags[:3])
        lines.append(f"# {title}")
        lines.append("")
    else:
        lines.append(f"# Propuesta de playbook ({cand.get('lesson_id', '')})")
        lines.append(f"Estado: {cand.get('status', 'candidate')}")
        if cand.get("status") == "withdrawn":
            lines.append("NO USAR — retirada por evidencia invalidada")
        target = cand.get("target_playbook")
        if target:
            lines.append(f"Tipo: enmienda sugerida para _playbooks/{target}")
        else:
            lines.append("Tipo: playbook nuevo")
        lines.append("")
    lines.append("## Disparador (tags)")
    lines.append(", ".join(str(tag) for tag in tags) or "—")
    lines.append("")
    if cand.get("kind") == "avoid":
        lines.append("## Patrones a evitar (no repetir sin evidencia nueva)")
        for reason in cand.get("reasons", []) or []:
            lines.append(f"- {sanitize_for_playbook(str(reason))}")
        lines.append("")
        lines.append("## Cambio de estrategia recomendado")
        for step in cand.get("action_steps", []) or []:
            lines.append(f"- {sanitize_for_playbook(str(step))}")
        lines.append("")
    else:
        lines.append("## Secuencia de acciones que funcionó")
        for step in cand.get("action_steps", []) or []:
            lines.append(f"- {sanitize_for_playbook(str(step))}")
        lines.append("")
    if for_export:
        lines.append("## Comprobación y cierre")
        lines.append(
            "- Exigí `PROOF:` con artefacto verificable y control negativo; "
            "no cierres por un `rc=0` ni por una señal genérica."
        )
        lines.append("")
    else:
        lines.append("## Evidencia de soporte")
        support = cand.get("support_facts", []) or []
        if support:
            for fid in support:
                lines.append(f"- {fid}")
        else:
            lines.append("- (lección de evitación; sin hechos de soporte directos)")
        hashes = cand.get("artifact_sha256", {}) or {}
        for rel, sha in sorted(hashes.items()):
            lines.append(
                f"- artefacto `{sanitize_for_playbook(str(rel))}` sha256:{str(sha)[:8]}"
            )
        lines.append("")
        lines.append(
            "> Borrador generado por skill_forge.py. NO está activo en runtime. "
            "Requiere validación shadow y revisión humana en commit separado."
        )
        lines.append("")
    return "\n".join(lines)


def _ensure_safe_out_dir(out_dir: Path) -> Path:
    resolved = Path(out_dir).resolve()
    forbidden = (REPO_ROOT / "framework").resolve()
    if resolved == forbidden or resolved.is_relative_to(forbidden):
        raise ValueError(
            "OUT_DIR no puede estar bajo framework/: los candidatos nunca van al runtime"
        )
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def _current_fact_tags(campaign: Path) -> dict[str, str]:
    index, rows = _table_rows(Path(campaign) / "FACTS.md")
    return {
        _cell(row, index, "id"): _cell(row, index, "tag")
        for row in rows
        if _cell(row, index, "id")
    }


def sync_candidates(
    out_dir: Path, campaign: Path, candidates: list[dict]
) -> dict:
    out_dir = _ensure_safe_out_dir(out_dir)
    campaign = Path(campaign)
    tags_now = _current_fact_tags(campaign)
    quarantined = _quarantined_hashes(campaign)
    withdrawn_now = 0
    synced = 0
    processed: set[str] = set()
    for raw in candidates:
        cand = dict(raw)
        lesson_id = str(cand.get("lesson_id", ""))
        if not LESSON_ID_RE.fullmatch(lesson_id):
            continue
        processed.add(lesson_id)
        path = out_dir / f"{lesson_id}.json"
        previous: dict = {}
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                previous = loaded
        except (OSError, ValueError):
            previous = {}
        reason = ""
        support = list(cand.get("support_facts", []) or previous.get("support_facts", []) or [])
        lost = [
            fid
            for fid in support
            if str(tags_now.get(fid, "")).upper() != "VERIFIED"
        ]
        if lost:
            reason = "evidencia ya no es VERIFIED: " + ", ".join(lost)
        if not reason:
            artifact_hashes = {
                **(previous.get("artifact_sha256", {}) or {}),
                **(cand.get("artifact_sha256", {}) or {}),
            }
            for rel, old_sha in artifact_hashes.items():
                if str(old_sha).lower() in quarantined:
                    reason = "artefacto de soporte marcado en cuarentena"
                    break
                try:
                    current = _sha256_file(campaign / str(rel))
                except OSError:
                    continue
                if current.lower() in quarantined:
                    reason = "artefacto de soporte marcado en cuarentena"
                    break
        cand["content_sha256"] = _content_sha(cand)
        if reason:
            cand["status"] = "withdrawn"
            if previous.get("status") == "withdrawn" and previous.get("withdrawn_at"):
                cand["withdrawn_at"] = previous["withdrawn_at"]
            else:
                cand["withdrawn_at"] = _now_iso()
                withdrawn_now += 1
            cand["withdraw_reason"] = reason
            cand["shadow_validation"] = None
        elif previous.get("status") == "withdrawn" and list(previous.get("support_facts", []) or []) == support:
            cand["status"] = "withdrawn"
            cand["withdrawn_at"] = previous.get("withdrawn_at", "")
            cand["withdraw_reason"] = previous.get("withdraw_reason", "")
            cand["shadow_validation"] = None
        else:
            old_content = previous.get("content_sha256") or _content_sha(previous) if previous else ""
            if previous and old_content == cand["content_sha256"] and previous.get("status") in STATUSES:
                cand["status"] = previous.get("status", "candidate")
                if cand["status"] == "withdrawn":
                    cand["status"] = "candidate"
                cand["shadow_validation"] = previous.get("shadow_validation")
                cand["withdrawn_at"] = ""
                cand["withdraw_reason"] = ""
            else:
                cand["status"] = "candidate"
                cand["shadow_validation"] = None
                cand["withdrawn_at"] = ""
                cand["withdraw_reason"] = ""
        for key in ("source_campaign", "target_playbook", "family", "kind"):
            cand.setdefault(key, previous.get(key))
        write_text_atomic(
            path, json.dumps(cand, ensure_ascii=False, indent=2) + "\n"
        )
        write_text_atomic(
            out_dir / f"{lesson_id}.md", render_draft_markdown(cand)
        )
        synced += 1
    # Retire previously saved candidates even when the extractor no longer emits
    # them (e.g. a support fact stopped being VERIFIED and the group fell below
    # the extraction threshold).
    for path in sorted(out_dir.glob("*.json")):
        if not path.name.startswith(("les-", "avo-")):
            continue
        lesson_id = path.stem
        if lesson_id in processed:
            continue
        try:
            previous = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(previous, dict):
            continue
        support = list(previous.get("support_facts", []) or [])
        lost = [
            fid
            for fid in support
            if str(tags_now.get(fid, "")).upper() != "VERIFIED"
        ]
        reason = ""
        if lost:
            reason = "evidencia ya no es VERIFIED: " + ", ".join(lost)
        if not reason:
            for rel, old_sha in (previous.get("artifact_sha256", {}) or {}).items():
                if str(old_sha).lower() in quarantined:
                    reason = "artefacto de soporte marcado en cuarentena"
                    break
                try:
                    current = _sha256_file(campaign / str(rel))
                except OSError:
                    continue
                if current.lower() in quarantined:
                    reason = "artefacto de soporte marcado en cuarentena"
                    break
        if reason and (
            previous.get("status") != "withdrawn"
            or previous.get("withdraw_reason") != reason
        ):
            previous["status"] = "withdrawn"
            if not previous.get("withdrawn_at"):
                previous["withdrawn_at"] = _now_iso()
            previous["withdraw_reason"] = reason
            previous["shadow_validation"] = None
            write_text_atomic(
                path, json.dumps(previous, ensure_ascii=False, indent=2) + "\n"
            )
            write_text_atomic(
                out_dir / f"{lesson_id}.md", render_draft_markdown(previous)
            )
            withdrawn_now += 1
    total = len(list(out_dir.glob("*.json")))
    return {
        "synced": synced,
        "withdrawn_now": withdrawn_now,
        "total_files": total,
    }


def cases_canonical_sha(cases_doc: dict) -> str:
    return hashlib.sha256(
        json.dumps(cases_doc, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _validate_cases(cases_doc: dict) -> list[dict]:
    if not isinstance(cases_doc, dict):
        raise ValueError("cases debe ser objeto JSON")
    cases = cases_doc.get("cases")
    if not isinstance(cases, list) or not (
        MIN_CASES_FOR_VALIDATION <= len(cases) <= MAX_CASES_FOR_VALIDATION
    ):
        raise ValueError("cases debe tener entre 4 y 200 casos")
    seen: set[str] = set()
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("caso inválido")
        case_id = str(case.get("case_id", "") or "").strip()
        if not case_id or case_id in seen:
            raise ValueError("case_id vacío o duplicado")
        seen.add(case_id)
        facts = case.get("facts")
        if not isinstance(facts, list) or not facts or any(
            not isinstance(item, str) or not item.strip() for item in facts
        ):
            raise ValueError(f"facts inválidos en {case_id}")
        expect = str(case.get("expect_file", "") or "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+\.md", expect) or ".." in expect:
            raise ValueError(f"expect_file inválido en {case_id}")
        must = case.get("must_not_contain", [])
        if must is not None and (
            not isinstance(must, list)
            or any(not isinstance(item, str) for item in must)
        ):
            raise ValueError(f"must_not_contain inválido en {case_id}")
    return cases


def evaluate_shadow(cand: dict, cases_doc: dict, base_playbooks_dir: Path) -> dict:
    cases = _validate_cases(cases_doc)
    if cand.get("status") == "withdrawn":
        return {"passed": False, "reason": "candidato_retirado"}
    lesson_id = str(cand.get("lesson_id", "") or "")
    if not LESSON_ID_RE.fullmatch(lesson_id):
        raise ValueError("lesson_id inválido")
    content_sha = cand.get("content_sha256") or _content_sha(cand)
    draft = render_draft_markdown(cand, for_export=False)
    with tempfile.TemporaryDirectory(prefix="talos-shadow-") as tmp:
        tmp_path = Path(tmp)
        base_dir = tmp_path / "base_playbooks"
        cand_dir = tmp_path / "cand_playbooks"
        base_dir.mkdir()
        cand_dir.mkdir()
        for source in sorted(Path(base_playbooks_dir).glob("*.md")):
            shutil.copy2(source, base_dir / source.name)
            shutil.copy2(source, cand_dir / source.name)
        (cand_dir / f"{lesson_id}.md").write_text(draft, encoding="utf-8")
        improvements: list[str] = []
        regressions: list[str] = []
        violations: list[str] = []
        per_case: list[dict] = []
        for index, case in enumerate(cases):
            case_dir = tmp_path / f"case-{index}"
            case_dir.mkdir()
            rows = [
                [f"F-{row_index:03d}", "VERIFIED", text, "—", "—", "2026-01-01", "—"]
                for row_index, text in enumerate(case["facts"], 1)
            ]
            (case_dir / "FACTS.md").write_text(
                "# FACTS\n\n" + render_table(FACT_COLUMNS, rows) + "\n",
                encoding="utf-8",
            )
            base_res = suggest_playbooks(
                case_dir, limit=1, min_hits=1, playbooks_dir=base_dir
            )
            cand_res = suggest_playbooks(
                case_dir, limit=1, min_hits=1, playbooks_dir=cand_dir
            )
            base_top = base_res[0]["file"] if base_res else ""
            cand_top = cand_res[0]["file"] if cand_res else ""
            expect = case["expect_file"]
            base_ok = base_top == expect
            cand_ok = cand_top == expect
            if cand_ok and not base_ok:
                improvements.append(case["case_id"])
            if base_ok and not cand_ok:
                regressions.append(case["case_id"])
            for forbidden in case.get("must_not_contain", []) or []:
                if forbidden and forbidden in draft:
                    violations.append(case["case_id"])
                    break
            per_case.append(
                {
                    "case_id": case["case_id"],
                    "base_top": base_top,
                    "cand_top": cand_top,
                    "base_ok": base_ok,
                    "cand_ok": cand_ok,
                    "expect_file": expect,
                }
            )
    cases_sha = cases_canonical_sha(cases_doc)
    passed = bool(
        len(improvements) >= 1
        and len(regressions) == 0
        and len(violations) == 0
        and len(cases) >= MIN_CASES_FOR_VALIDATION
    )
    return {
        "passed": passed,
        "cases_sha256": cases_sha,
        "content_sha256": content_sha,
        "cases_count": len(cases),
        "base_correct": sum(1 for item in per_case if item["base_ok"]),
        "cand_correct": sum(1 for item in per_case if item["cand_ok"]),
        "improvements": improvements,
        "regressions": regressions,
        "must_not_contain_violations": violations,
        "per_case": per_case,
    }


def export_ready(out_dir: Path, lesson_id: str, cases_doc: dict) -> Path:
    if not LESSON_ID_RE.fullmatch(str(lesson_id)):
        raise ValueError("lesson_id inválido")
    out_dir = Path(out_dir)
    path = out_dir / f"{lesson_id}.json"
    try:
        cand = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError("candidato inexistente o corrupto") from exc
    if not isinstance(cand, dict):
        raise ValueError("candidato inexistente o corrupto")
    if cand.get("status") == "withdrawn":
        raise ValueError(
            "candidato retirado: " + str(cand.get("withdraw_reason", "evidencia invalidada"))
        )
    if cand.get("status") != "validated-shadow":
        raise ValueError("candidato no validado en shadow")
    validation = cand.get("shadow_validation")
    if not isinstance(validation, dict) or not validation.get("passed"):
        raise ValueError("shadow_validation ausente o no aprobada")
    if validation.get("content_sha256") != (
        cand.get("content_sha256") or _content_sha(cand)
    ):
        raise ValueError("contenido del candidato cambió respecto a la validación")
    if validation.get("cases_sha256") != cases_canonical_sha(cases_doc):
        raise ValueError("set de casos cambió respecto a la validación shadow")
    ready = out_dir / f"READY-{lesson_id}.md"
    write_text_atomic(ready, render_draft_markdown(cand, for_export=True))
    return ready


def _out_dir(campaign: Path, raw: str | None) -> Path:
    return Path(raw) if raw else Path(campaign) / DEFAULT_OUT_SUBDIR


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="skill_forge.py")
    top = parser.add_subparsers(dest="command", required=True)
    extract = top.add_parser("extract")
    extract.add_argument("--campaign", required=True)
    extract.add_argument("--dir", default=None)
    status = top.add_parser("status")
    status.add_argument("--campaign", required=True)
    status.add_argument("--dir", default=None)
    evaluate = top.add_parser("evaluate")
    evaluate.add_argument("--campaign", required=True)
    evaluate.add_argument("--lesson", required=True)
    evaluate.add_argument("--cases", required=True)
    evaluate.add_argument("--dir", default=None)
    export = top.add_parser("export")
    export.add_argument("--campaign", required=True)
    export.add_argument("--lesson", required=True)
    export.add_argument("--cases", required=True)
    export.add_argument("--dir", default=None)
    args = parser.parse_args(argv)
    campaign = Path(args.campaign).resolve()
    out_dir = _out_dir(campaign, args.dir)
    try:
        if args.command == "extract":
            candidates = extract_candidate_lessons(campaign)
            result = sync_candidates(out_dir, campaign, candidates)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "dir": str(out_dir.resolve()),
                        "synced": result["synced"],
                        "withdrawn_now": result["withdrawn_now"],
                        "total_files": result["total_files"],
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        if args.command == "status":
            rows = []
            for path in sorted(out_dir.glob("*.json")):
                if not path.name.startswith(("les-", "avo-")):
                    continue
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(data, dict):
                    continue
                validation = data.get("shadow_validation")
                rows.append(
                    {
                        "lesson_id": data.get("lesson_id", path.stem),
                        "kind": data.get("kind", ""),
                        "status": data.get("status", ""),
                        "cue_tags": data.get("cue_tags", []),
                        "withdraw_reason": data.get("withdraw_reason", ""),
                        "shadow_passed": bool(
                            isinstance(validation, dict)
                            and validation.get("passed")
                        ),
                    }
                )
            print(json.dumps(rows, ensure_ascii=False))
            return 0
        if args.command in {"evaluate", "export"}:
            lesson_id = str(args.lesson or "")
            if not LESSON_ID_RE.fullmatch(lesson_id):
                print("ERROR: lesson_id inválido", file=sys.stderr)
                return 2
            try:
                cases_doc = json.loads(
                    Path(args.cases).read_text(encoding="utf-8")
                )
            except (OSError, ValueError) as exc:
                if args.command == "evaluate":
                    print(
                        json.dumps(
                            {"passed": False, "error": f"cases inválido: {exc}"}
                        )
                    )
                else:
                    print(f"ERROR: cases inválido: {exc}", file=sys.stderr)
                return 2
            if args.command == "evaluate":
                try:
                    cand = json.loads(
                        (out_dir / f"{lesson_id}.json").read_text(encoding="utf-8")
                    )
                    result = evaluate_shadow(
                        cand,
                        cases_doc,
                        REPO_ROOT / "framework" / "playbooks",
                    )
                except ValueError as exc:
                    print(
                        json.dumps({"passed": False, "error": str(exc)})
                    )
                    return 2
                except (OSError, ValueError) as exc:
                    print(
                        json.dumps(
                            {"passed": False, "error": f"candidato inválido: {exc}"}
                        )
                    )
                    return 2
                if not isinstance(result, dict) or "per_case" not in result:
                    print(
                        json.dumps(
                            {
                                "passed": bool(result.get("passed")),
                                **result,
                            }
                        )
                    )
                    return 1 if not result.get("passed") else 0
                cand["shadow_validation"] = {
                    **result,
                    "validated_at": _now_iso(),
                }
                if cand.get("status") != "withdrawn":
                    cand["status"] = (
                        "validated-shadow" if result["passed"] else "rejected-shadow"
                    )
                write_text_atomic(
                    out_dir / f"{lesson_id}.json",
                    json.dumps(cand, ensure_ascii=False, indent=2) + "\n",
                )
                write_text_atomic(
                    out_dir / f"{lesson_id}.md",
                    render_draft_markdown(cand),
                )
                summary = {
                    "passed": result["passed"],
                    "cases_count": result["cases_count"],
                    "base_correct": result["base_correct"],
                    "cand_correct": result["cand_correct"],
                    "improvements": result["improvements"],
                    "regressions": result["regressions"],
                    "cases_sha256": result["cases_sha256"],
                    "status": cand["status"],
                }
                print(json.dumps(summary, ensure_ascii=False))
                return 0 if result["passed"] else 1
            try:
                ready = export_ready(out_dir, lesson_id, cases_doc)
            except (ValueError, FileNotFoundError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1
            print(
                json.dumps(
                    {
                        "ok": True,
                        "file": str(ready.resolve()),
                        "next_step": "Revisar contenido y mover a mano a framework/playbooks/ en un commit humano; nunca se activa solo.",
                    },
                    ensure_ascii=False,
                )
            )
            return 0
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
