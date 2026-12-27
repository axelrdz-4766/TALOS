#!/usr/bin/env python3
"""Serial adjudicated merge of branch results into the canonical blackboard."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import campaign_batch  # noqa: E402
from campaign_lib import artifact_paths, read_table  # noqa: E402
from state_integrity import snapshot as integrity_snapshot  # noqa: E402
from validate import load as validate_load  # noqa: E402

STATE_FILES = (
    "FACTS.md",
    "INTENTS.md",
    "DEADENDS.md",
    "ASSETS.md",
    "HYPOTHESES.md",
    "STATE.md",
    "logs/state-manifest.json",
)
MERGE_LOCK_NAME = ".merge.lock"


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _snapshot_files(campaign: Path, rel_paths: list[str]) -> dict[str, bytes | None]:
    snap: dict[str, bytes | None] = {}
    for rel in rel_paths:
        path = Path(campaign) / rel
        try:
            snap[rel] = path.read_bytes() if path.is_file() else None
        except OSError:
            snap[rel] = None
    return snap


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=str(path.parent), delete=False) as handle:
        handle.write(data)
        tmp = handle.name
    os.replace(tmp, path)


def _restore_snapshot(campaign: Path, snap: dict[str, bytes | None]) -> None:
    for rel, data in snap.items():
        path = Path(campaign) / rel
        if data is None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        else:
            _write_bytes_atomic(path, data)


def _cell(row: list[str], index: int | None) -> str:
    if index is None or index >= len(row):
        return ""
    return str(row[index]).strip()


def _norm(text: str) -> str:
    return " ".join(str(text or "").lower().split())


def _existing_fact_norms(campaign: Path) -> set[str]:
    try:
        header, rows = read_table(Path(campaign) / "FACTS.md")
    except Exception:
        return set()
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    hecho_i = index.get("hecho")
    if hecho_i is None:
        return set()
    return {_norm(_cell(row, hecho_i)) for row in rows if _cell(row, hecho_i)}


def _deadend_key(row: dict) -> str:
    params = str(row.get("params_hash", "") or "").strip()
    if params and params not in {"—", "-"}:
        return "hash:" + params
    return "texto:" + _norm(row.get("primitiva", "")) + "|" + _norm(
        row.get("motivo", "")
    )[:120]


def _existing_deadend_keys(campaign: Path) -> set[str]:
    try:
        header, rows = read_table(Path(campaign) / "DEADENDS.md")
    except Exception:
        return set()
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    keys: set[str] = set()
    for row in rows:
        item = {
            "primitiva": _cell(row, index.get("primitiva")),
            "params_hash": _cell(row, index.get("params_hash")),
            "motivo": _cell(row, index.get("motivo")),
        }
        keys.add(_deadend_key(item))
    return keys


def evaluate_branch_for_merge(
    canonical: Path,
    branch_dir: Path,
    res: dict,
    *,
    existing_fact_norms: set[str] | None = None,
    existing_deadend_keys: set[str] | None = None,
    seen_norms: set[str] | None = None,
    seen_deadends: set[str] | None = None,
    batch_id: str | None = None,
    branch_id: str | None = None,
) -> dict:
    if not res.get("finished") or res.get("scope_tampered"):
        return {
            "accept": False,
            "reason": "rama incompleta o scope_tampered",
            "facts": [],
            "deadends": [],
            "skipped": [],
        }
    canonical = Path(canonical)
    branch_dir = Path(branch_dir)
    batch_id = str(batch_id or res.get("batch_id") or "batch")
    branch_id = str(branch_id or res.get("branch_id") or "B-00")
    if existing_fact_norms is None:
        existing_fact_norms = _existing_fact_norms(canonical)
    if existing_deadend_keys is None:
        existing_deadend_keys = _existing_deadend_keys(canonical)
    if seen_norms is None:
        seen_norms = set()
    if seen_deadends is None:
        seen_deadends = set()
    accepted_facts: list[dict] = []
    accepted_deadends: list[dict] = []
    skipped: list[dict] = []
    try:
        header, rows = read_table(branch_dir / "FACTS.md")
    except Exception:
        header, rows = [], []
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    used_dests: set[str] = set()
    for order, row in enumerate(rows, 1):
        fid = _cell(row, index.get("id")) or f"F-row-{order}"
        tag = _cell(row, index.get("tag"))
        if tag != "VERIFIED":
            continue
        hecho = _cell(row, index.get("hecho"))
        norm = _norm(hecho)
        if not norm or norm in existing_fact_norms or norm in seen_norms:
            skipped.append({"id": fid, "motivo": "hecho duplicado o vacio"})
            continue
        raw_art = _cell(row, index.get("artefacto"))
        valid: list[Path] = []
        branch_root = branch_dir.resolve()
        for path in artifact_paths(branch_dir, raw_art):
            try:
                if not path.is_file() or path.stat().st_size == 0:
                    continue
                resolved = path.resolve()
                rel = resolved.relative_to(branch_root)
            except (OSError, ValueError):
                continue
            if not rel.parts or rel.parts[0] not in {"notes", "loot"}:
                continue
            valid.append(path)
        if not valid:
            skipped.append(
                {"id": fid, "motivo": "sin artefactos validos dentro de la rama"}
            )
            continue
        dest_paths: list[str] = []
        source_for_dest: dict[str, Path] = {}
        for artifact in valid:
            name = artifact.name
            dest = Path("notes") / "branches" / batch_id / branch_id / name
            counter = 1
            while str(dest) in used_dests:
                counter += 1
                dest = Path("notes") / "branches" / batch_id / branch_id / f"{counter}-{name}"
            used_dests.add(str(dest))
            dest_paths.append(dest.as_posix())
            source_for_dest[dest.as_posix()] = artifact
        accepted_facts.append(
            {
                "id": fid,
                "hecho": " ".join(hecho.split())[:400],
                "comando": _cell(row, index.get("comando")),
                "artefacto": ";".join(dest_paths),
                "source_for_dest": source_for_dest,
                "norm": norm,
            }
        )
        seen_norms.add(norm)
    try:
        d_header, d_rows = read_table(branch_dir / "DEADENDS.md")
    except Exception:
        d_header, d_rows = [], []
    d_index = {str(name).strip().lower(): i for i, name in enumerate(d_header)}
    for row in d_rows:
        item = {
            "primitiva": _cell(row, d_index.get("primitiva")),
            "params_hash": _cell(row, d_index.get("params_hash")),
            "motivo": _cell(row, d_index.get("motivo")),
            "cambio": _cell(row, d_index.get("cambio")),
            "familia": _cell(row, d_index.get("familia")),
            "fase": _cell(row, d_index.get("fase")),
            "fecha": _cell(row, d_index.get("fecha")),
        }
        key = _deadend_key(item)
        if key in existing_deadend_keys or key in seen_deadends:
            continue
        if not item["primitiva"] or not item["motivo"]:
            continue
        seen_deadends.add(key)
        op: dict = {
            "op": "deadend_add",
            "primitiva": " ".join(item["primitiva"].split())[:120],
            "motivo": " ".join(item["motivo"].split())[:300],
            "fase": item["fase"] if item["fase"] not in {"", "—", "-"} else "F2",
            "cambio": item["cambio"]
            if item["cambio"] not in {"", "—", "-"}
            else "Revisar primitiva",
            "familia": item["familia"]
            if item["familia"] not in {"", "—", "-"}
            else "general",
        }
        if item["params_hash"] not in {"", "—", "-"}:
            op["params_hash"] = item["params_hash"]
        if item["fecha"] not in {"", "—", "-"}:
            op["fecha"] = item["fecha"]
        accepted_deadends.append(op)
    return {
        "accept": True,
        "reason": "",
        "facts": accepted_facts,
        "deadends": accepted_deadends,
        "skipped": skipped,
    }


def _cleanup_created(
    campaign: Path,
    copied_files: list[Path],
    notes_dir: Path,
    notes_existed: bool,
) -> None:
    for path in copied_files:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    if notes_dir.exists():
        if not notes_existed:
            shutil.rmtree(notes_dir, ignore_errors=True)
        else:
            for path in sorted(notes_dir.rglob("*"), reverse=True):
                try:
                    if path.is_dir():
                        path.rmdir()
                    else:
                        path.unlink(missing_ok=True)
                except OSError:
                    pass


def merge_batch(canonical: Path, batch_dir: Path, dry_run: bool = False) -> dict:
    canonical = Path(canonical).resolve()
    batch_dir = Path(batch_dir).resolve()
    summary_path = batch_dir / "batch-summary.json"
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"ok": False, "error": "batch-summary.json ausente (batch no terminado)"}
    if not isinstance(summary, dict):
        return {"ok": False, "error": "batch-summary.json inválido"}
    canonical_target = canonical / "TARGET.md"
    target_sha = (
        hashlib.sha256(canonical_target.read_bytes()).hexdigest()
        if canonical_target.is_file()
        else ""
    )
    recorded_target = str(summary.get("canonical_target_sha256", "") or "")
    if recorded_target and target_sha and recorded_target != target_sha:
        return {"ok": False, "error": "TARGET.md canónico cambió durante el batch"}
    lock_path = canonical / "logs" / MERGE_LOCK_NAME
    lock_handle = None
    if not dry_run:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_handle = open(lock_path, "a+", encoding="utf-8")
        fcntl.flock(lock_handle, fcntl.LOCK_EX)
    batch_id = str(summary.get("batch_id") or batch_dir.name)
    notes_dir = canonical / "notes" / "branches" / batch_id
    before_loot = {
        path.name for path in (canonical / "loot").glob("*.txt") if path.is_file()
    }
    notes_existed = notes_dir.exists()
    snap = _snapshot_files(canonical, list(STATE_FILES))
    copied_files: list[Path] = []
    merge_markers: list[Path] = []
    totals = {
        "imported_facts": 0,
        "imported_intents": 0,
        "imported_deadends": 0,
        "skipped_already_merged": 0,
    }
    skipped_candidates: list[dict] = []
    conflicts: list[str] = []
    try:
        branch_rows = summary.get("branches") or []
        branch_rows = sorted(
            [item for item in branch_rows if isinstance(item, dict)],
            key=lambda item: str(item.get("branch_id", "")),
        )
        existing_norms = _existing_fact_norms(canonical)
        existing_deadends = _existing_deadend_keys(canonical)
        seen_norms: set[str] = set()
        seen_deadends: set[str] = set()
        for res in branch_rows:
            branch_dir = Path(str(res.get("branch_dir", "")))
            if not str(branch_dir) or not branch_dir.is_absolute():
                branch_dir = batch_dir / Path(str(res.get("branch_id", "")))
            try:
                branch_dir.resolve().relative_to(batch_dir.resolve())
            except ValueError:
                skipped_candidates.append(
                    {"branch_id": res.get("branch_id"), "motivo": "branch_dir fuera del batch"}
                )
                continue
            if not (branch_dir / "branch-result.json").is_file():
                skipped_candidates.append(
                    {"branch_id": res.get("branch_id"), "motivo": "sin branch-result.json"}
                )
                continue
            if (branch_dir / "merge.json").is_file():
                totals["skipped_already_merged"] += 1
                continue
            evaluation = evaluate_branch_for_merge(
                canonical,
                branch_dir,
                res,
                existing_fact_norms=existing_norms,
                existing_deadend_keys=existing_deadends,
                seen_norms=seen_norms,
                seen_deadends=seen_deadends,
                batch_id=batch_id,
                branch_id=str(res.get("branch_id", "")),
            )
            skipped_candidates.extend(
                {"branch_id": res.get("branch_id", ""), **item}
                for item in evaluation.get("skipped", [])
            )
            if not evaluation.get("accept"):
                continue
            facts = evaluation.get("facts", [])
            deadends = evaluation.get("deadends", [])
            if not facts and not deadends:
                if not dry_run:
                    (branch_dir / "merge.json").write_text(
                        json.dumps(
                            {
                                "merged": False,
                                "imported_facts": 0,
                                "imported_deadends": 0,
                                "reason": "sin candidatos nuevos validos",
                                "ts": _now(),
                            },
                            ensure_ascii=False,
                            indent=2,
                        )
                        + "\n",
                        encoding="utf-8",
                    )
                    merge_markers.append(branch_dir / "merge.json")
                continue
            if dry_run:
                totals["imported_facts"] += len(facts)
                totals["imported_deadends"] += len(deadends)
                totals["imported_intents"] += 1 if facts else 0
                continue
            for fact in facts:
                for dest_rel, source in fact.get("source_for_dest", {}).items():
                    dest = canonical / dest_rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, dest)
                    copied_files.append(dest)
            intent_id = ""
            if facts:
                hyp = res.get("hyp") or {}
                sources = str(hyp.get("fuentes", "") or "").strip()
                if not sources:
                    raise RuntimeError("hipótesis sin fuentes para intent_add")
                hipotesis = " ".join(str(hyp.get("hipotesis", "")).split())[:160]
                prediccion = " ".join(
                    str(hyp.get("prediccion", "") or "").split()
                )[:160]
                ops_a = [
                    {
                        "op": "intent_add",
                        "sources": sources,
                        "accion": f"Rama {res.get('branch_id','')} ({hyp.get('id','')}): {hipotesis}",
                        "cmd": f"Validar y cerrar trabajo de {res.get('branch_id','')}",
                        "effect": prediccion or "Confirmar hipotesis",
                        "gate": "no",
                        "alineacion": "Directa desde blackboard merge",
                        "familia": f"branch-merge-{str(hyp.get('id','')).lower()}",
                        "creada": "",
                    }
                ]
                results_a = campaign_batch.apply_batch(
                    canonical, {"version": 1, "ops": ops_a}
                )
                intent_id = str(results_a[0]) if results_a else ""
                if not intent_id:
                    raise RuntimeError("intent_add no devolvió ID")
                totals["imported_intents"] += 1
            batch_b_ops: list[dict] = []
            for fact in facts:
                op = {
                    "op": "fact_add",
                    "tag": "VERIFIED",
                    "hecho": fact["hecho"],
                    "artefacto": fact["artefacto"],
                    "padre": intent_id,
                }
                if fact.get("comando"):
                    op["comando"] = " ".join(str(fact["comando"]).split())[:200]
                batch_b_ops.append(op)
            batch_b_ops.extend(deadends)
            for start in range(0, len(batch_b_ops), 25):
                campaign_batch.apply_batch(
                    canonical,
                    {"version": 1, "ops": batch_b_ops[start : start + 25]},
                )
            if intent_id:
                close_op = {
                    "op": "intent_done" if facts else "intent_drop",
                    "id": intent_id,
                }
                campaign_batch.apply_batch(
                    canonical, {"version": 1, "ops": [close_op]}
                )
            for source in sorted((branch_dir / "loot").glob("*.txt")):
                try:
                    if not source.is_file() or source.stat().st_size == 0:
                        continue
                    dest = canonical / "loot" / source.name
                    if not dest.exists():
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(source, dest)
                        copied_files.append(dest)
                    elif dest.read_bytes() != source.read_bytes():
                        conflicts.append(
                            f"loot/{source.name} conflicto de contenido en rama {res.get('branch_id','')} (no sobrescrito)"
                        )
                except OSError:
                    continue
            totals["imported_facts"] += len(facts)
            totals["imported_deadends"] += len(deadends)
            (branch_dir / "merge.json").write_text(
                json.dumps(
                    {
                        "merged": True,
                        "imported_facts": len(facts),
                        "imported_deadends": len(deadends),
                        "intent_id": intent_id,
                        "ts": _now(),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            merge_markers.append(branch_dir / "merge.json")
        if not dry_run:
            val = validate_load(canonical)
            if val.get("errors"):
                raise RuntimeError("validación canónica falló: " + "; ".join(val["errors"][:3]))
            integrity_snapshot(canonical)
            val_after = validate_load(canonical)
            if val_after.get("errors"):
                raise RuntimeError(
                    "validación canónica post-snapshot falló: "
                    + "; ".join(val_after["errors"][:3])
                )
        report = {
            "ok": True,
            "batch_id": batch_id,
            **totals,
            "skipped_candidates": skipped_candidates,
            "conflicts": conflicts,
            "dry_run": bool(dry_run),
            "ts": _now(),
        }
        if not dry_run:
            (batch_dir / "merge-report.json").write_text(
                json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        return report
    except Exception as exc:  # noqa: BLE001
        if not dry_run:
            _restore_snapshot(canonical, snap)
            _cleanup_created(canonical, copied_files, notes_dir, notes_existed)
            for marker in merge_markers:
                try:
                    marker.unlink(missing_ok=True)
                except OSError:
                    pass
            try:
                validate_load(canonical)
            except Exception:
                pass
            report = {
                "ok": False,
                "error": str(exc)[:300],
                "rolled_back": True,
                "batch_id": batch_id,
                "ts": _now(),
            }
            try:
                (batch_dir / "merge-report.json").write_text(
                    json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
            except OSError:
                pass
            return report
        raise
    finally:
        if lock_handle is not None:
            try:
                fcntl.flock(lock_handle, fcntl.LOCK_UN)
            finally:
                lock_handle.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="branch_merge.py")
    sub = parser.add_subparsers(dest="command", required=True)
    merge = sub.add_parser("merge")
    merge.add_argument("--campaign", required=True)
    merge.add_argument("--batch-dir", required=True)
    merge.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.command != "merge":
        return 2
    result = merge_batch(
        Path(args.campaign), Path(args.batch_dir), dry_run=args.dry_run
    )
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
