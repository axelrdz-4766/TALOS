#!/usr/bin/env python3
"""Reproducible A/B benchmark runner with isolated HOME and paired statistics."""
from __future__ import annotations

import argparse
import itertools
import json
import math
import os
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
from campaign_lib import read_state, read_table  # noqa: E402

SPEC_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
ARM_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,30}$")
PROFILE_ENV_KEYS = (
    "TALOS_AGGRESSIVE",
    "TALOS_MODEL_ALLOY",
    "TALOS_STAGNATION_MODEL",
    "TALOS_STAGNATION_SWAP",
    "TALOS_BRANCHES",
    "TALOS_LANDLOCK",
    "TALOS_TARGET_HEALTH",
    "TALOS_PROOF_GATE",
    "TALOS_LLM_CHAIN",
    "PI_FALLBACKS",
    "TALOS_MODE",
    "TALOS_PY_EXEC",
    "TALOS_NET_SCOPE_PROXY",
)
INFRA_FAILURE_CLASSES = frozenset(
    {"infra_integrity", "target_unhealthy", "llm_api_blocked"}
)
ACTIVE_PGID: int | None = None


def _is_secret_key(key: str) -> bool:
    upper = str(key).upper()
    if upper.endswith("API_KEY") or "SECRET" in upper:
        return True
    if upper.endswith("TOKEN") or upper.endswith("TOKENS") is False and "_TOKEN" in upper:
        return True
    return False


def validate_spec(spec: dict) -> dict:
    if not isinstance(spec, dict):
        raise ValueError("spec debe ser objeto JSON")
    out: dict = {}
    name = str(spec.get("name", "") or "").strip()
    if not name or len(name) > 60:
        raise ValueError("name obligatorio (<=60)")
    out["name"] = name
    targets_raw = spec.get("targets")
    if not isinstance(targets_raw, list) or not targets_raw:
        raise ValueError("targets debe ser lista no vacía")
    targets: list[dict] = []
    slugs: set[str] = set()
    for item in targets_raw:
        if not isinstance(item, dict):
            raise ValueError("target inválido")
        slug = str(item.get("slug", "") or "").strip()
        ip = str(item.get("ip", "") or "").strip()
        if not SPEC_SLUG_RE.fullmatch(slug):
            raise ValueError(f"slug inválido: {slug}")
        if not ip:
            raise ValueError(f"ip vacía para {slug}")
        if slug in slugs:
            raise ValueError(f"slug duplicado: {slug}")
        slugs.add(slug)
        targets.append({"slug": slug, "ip": ip})
    out["targets"] = targets
    repeats = spec.get("repeats")
    if isinstance(repeats, bool) or not isinstance(repeats, int) or repeats < 1:
        raise ValueError("repeats debe ser entero >=1")
    out["repeats"] = repeats
    budget = spec.get("budget_tokens")
    if isinstance(budget, bool) or not isinstance(budget, int) or budget <= 0:
        raise ValueError("budget_tokens debe ser entero >0")
    out["budget_tokens"] = budget
    arms_raw = spec.get("arms")
    if not isinstance(arms_raw, list) or not arms_raw:
        raise ValueError("arms debe ser lista no vacía")
    arms: list[dict] = []
    arm_names: set[str] = set()
    for item in arms_raw:
        if not isinstance(item, dict):
            raise ValueError("brazo inválido")
        arm_name = str(item.get("name", "") or "").strip()
        if not ARM_NAME_RE.fullmatch(arm_name):
            raise ValueError(f"nombre de brazo inválido: {arm_name}")
        if arm_name in arm_names:
            raise ValueError(f"brazo duplicado: {arm_name}")
        arm_names.add(arm_name)
        env_raw = item.get("env", {})
        if not isinstance(env_raw, dict):
            raise ValueError(f"env inválido en brazo {arm_name}")
        arm_env: dict[str, str] = {}
        for key, value in env_raw.items():
            key_text = str(key)
            if _is_secret_key(key_text):
                raise ValueError(f"clave sensible rechazada en arm.env: {key_text}")
            arm_env[key_text] = str(value)
        baseline = bool(item.get("baseline_pi_minimal", False))
        arms.append(
            {"name": arm_name, "env": arm_env, "baseline_pi_minimal": baseline}
        )
    out["arms"] = arms
    out["model_provider"] = str(spec.get("model_provider", "") or "")
    out["model_name"] = str(spec.get("model_name", "") or "")
    out["thinking"] = str(spec.get("thinking", "medium") or "medium")
    out["yolo"] = bool(spec.get("yolo", True))
    out["v1"] = bool(spec.get("v1", False))
    max_iters = spec.get("max_iters", 60)
    iter_timeout = spec.get("iter_timeout", 900)
    for label, value in (("max_iters", max_iters), ("iter_timeout", iter_timeout)):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{label} debe ser entero >0")
    out["max_iters"] = max_iters
    out["iter_timeout"] = iter_timeout
    run_timeout = spec.get("run_timeout_s", 0)
    if isinstance(run_timeout, bool) or not isinstance(run_timeout, int):
        raise ValueError("run_timeout_s inválido")
    if run_timeout == 0:
        run_timeout = max_iters * iter_timeout + 1800
    if run_timeout < 1:
        raise ValueError("run_timeout_s debe ser >=1 o 0")
    out["run_timeout_s"] = run_timeout
    out["order_seed"] = str(spec.get("order_seed", "talos-bench") or "talos-bench")
    order_mode = str(spec.get("order_mode", "paired-random") or "paired-random")
    if order_mode not in {"paired-random", "abba"}:
        raise ValueError("order_mode debe ser paired-random o abba")
    out["order_mode"] = order_mode
    reset_argv = spec.get("reset_argv", [])
    if not isinstance(reset_argv, list) or any(
        not isinstance(item, str) for item in reset_argv
    ):
        raise ValueError("reset_argv debe ser lista de strings")
    out["reset_argv"] = list(reset_argv)
    out["branch_flag"] = bool(spec.get("branch_flag", True))
    return out


def _sanitized_arm_env(arm_env: dict) -> dict:
    result = {}
    for key, value in arm_env.items():
        if "KEY" in str(key).upper() or "TOKEN" in str(key).upper() or "SECRET" in str(key).upper():
            result[str(key)] = "***"
        else:
            result[str(key)] = str(value)
    return result


def prepare_run_env(
    workdir: Path, run_id: str, arm_env: dict, spec: dict
) -> tuple[dict, Path]:
    workdir = Path(workdir)
    run_dir = workdir / "runs" / run_id
    camp_root = run_dir / "campaigns"
    camp_root.mkdir(parents=True, exist_ok=True)
    iso_home = run_dir / "home"
    pi_dir = iso_home / ".pi" / "agent"
    pi_dir.mkdir(parents=True, exist_ok=True)
    real_agent = Path.home() / ".pi" / "agent"
    for name in ("models.json", "settings.json"):
        source = real_agent / name
        if source.is_file():
            shutil.copy2(source, pi_dir / name)
    env = dict(os.environ)
    for key in PROFILE_ENV_KEYS:
        env.pop(key, None)
    env.update(
        {
            "HOME": str(iso_home),
            "CAMPAIGNS_DIR": str(camp_root),
            "PI_THINKING": str(spec.get("thinking", "medium")),
            "TALOS_CAMPAIGN_BUDGET_TOKENS": str(spec.get("budget_tokens", 0)),
            "MAX_ITERS": str(spec.get("max_iters", 60)),
            "ITER_TIMEOUT": str(spec.get("iter_timeout", 900)),
        }
    )
    if str(spec.get("model_provider", "") or ""):
        env["PI_PROVIDER"] = str(spec["model_provider"])
    if str(spec.get("model_name", "") or ""):
        env["PI_MODEL"] = str(spec["model_name"])
    env.update({str(k): str(v) for k, v in (arm_env or {}).items()})
    return env, iso_home


def build_execution_order(spec: dict) -> list[dict]:
    normalized = validate_spec(spec) if not _looks_normalized(spec) else spec
    arms = normalized["arms"]
    targets = normalized["targets"]
    repeats = int(normalized["repeats"])
    orders: list[dict] = []
    seq = 0
    block_index = 0
    for target in targets:
        for repeat in range(1, repeats + 1):
            if normalized.get("order_mode") == "abba":
                arm_order = list(arms) if block_index % 2 == 0 else list(reversed(arms))
            else:
                arm_order = list(arms)
                rng = random.Random(
                    f"{normalized.get('order_seed', 'talos-bench')}:{target['slug']}:{repeat}"
                )
                rng.shuffle(arm_order)
            for arm in arm_order:
                seq += 1
                run_id = f"{seq:04d}-{arm['name']}-{target['slug']}-r{repeat}"
                orders.append(
                    {
                        "seq": seq,
                        "run_id": run_id,
                        "arm": arm["name"],
                        "arm_env": dict(arm.get("env", {})),
                        "baseline_pi_minimal": bool(
                            arm.get("baseline_pi_minimal", False)
                        ),
                        "target_slug": target["slug"],
                        "target_ip": target["ip"],
                        "repeat_idx": repeat,
                        "block": block_index,
                    }
                )
            block_index += 1
    return orders


def _looks_normalized(spec: dict) -> bool:
    return bool(
        isinstance(spec, dict)
        and "@normalized" in spec
        and spec.get("@normalized")
    )


def complete_results_with_missing(
    plan_list: list[dict], completed_rows: list[dict]
) -> list[dict]:
    by_run = {
        str(row.get("run_id")): row
        for row in completed_rows
        if isinstance(row, dict) and row.get("run_id")
    }
    out: list[dict] = []
    for plan in plan_list:
        run_id = str(plan.get("run_id"))
        row = by_run.get(run_id)
        if row is None:
            row = {
                "run_id": run_id,
                "planned_missing": True,
                "done_closed_ok": False,
                "user_flag_ok": False,
                "root_flag_ok": False,
                "total_tokens": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_read_tokens": 0,
                "cost_usd": 0.0,
                "wall_seconds": 0.0,
                "iterations": 0,
                "failure_class": "incomplete_run",
                "status_final": "",
            }
        merged = dict(row)
        for key in (
            "seq",
            "arm",
            "target_slug",
            "target_ip",
            "repeat_idx",
        ):
            if key not in merged or merged.get(key) in (None, ""):
                merged[key] = plan.get(key)
        out.append(merged)
    return out


def _proof_first_ts(campaign: Path, predicate) -> float | None:
    from proof_gate import PROOF_RE

    try:
        header, rows = read_table(campaign / "FACTS.md")
    except Exception:
        return None
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    hecho_i = index.get("hecho")
    tag_i = index.get("tag")
    ts_i = index.get("ts")
    if hecho_i is None or tag_i is None or ts_i is None:
        return None
    best: float | None = None
    for row in rows:
        if max(hecho_i, tag_i, ts_i) >= len(row):
            continue
        if str(row[tag_i]).strip() != "VERIFIED":
            continue
        text = str(row[hecho_i]).strip()
        if not PROOF_RE.search(text) or not predicate(text):
            continue
        try:
            stamp = datetime.fromisoformat(str(row[ts_i]).strip()).timestamp()
        except ValueError:
            continue
        if best is None or stamp < best:
            best = stamp
    return best


def score_campaign(
    campaign: Path,
    started_epoch: float | None = None,
    ended_epoch: float | None = None,
) -> dict:
    campaign = Path(campaign)
    from analyze import scan_run_windows
    from campaign_lib import read_state as _read_state
    from metrics_close import first_run_start
    from proof_gate import (
        FLAG_RE,
        PROOF_RE,
        ROOT_RE,
        evaluate as pg_evaluate,
    )

    try:
        state = _read_state(campaign / "STATE.md")
    except Exception:
        state = {}
    status_final = str(state.get("STATUS", "") or "")
    phase_final = str(state.get("PHASE", "") or "")
    blockers = str(state.get("BLOCKERS", "") or "")
    loot_dir = campaign / "loot"
    user_path = loot_dir / "user.txt"
    root_path = loot_dir / "root.txt"
    user_present = user_path.is_file() and user_path.stat().st_size > 0
    root_present = root_path.is_file() and root_path.stat().st_size > 0
    now = time.time()
    end_limit = ended_epoch if ended_epoch is not None else now
    provenance_ok = True
    if started_epoch is not None:
        for path, present in ((user_path, user_present), (root_path, root_present)):
            if not present:
                continue
            try:
                mtime = path.stat().st_mtime
            except OSError:
                provenance_ok = False
                continue
            if mtime < started_epoch - 5 or mtime > end_limit + 5:
                provenance_ok = False
    try:
        pg = pg_evaluate(campaign, "enforce")
        proof_gate_ok = len(pg.get("blockers") or []) == 0
    except Exception:
        proof_gate_ok = False
    try:
        validate_proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "validate.py"), str(campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        validate_rc = int(validate_proc.returncode)
    except (OSError, subprocess.SubprocessError):
        validate_rc = 1
    try:
        _h_header, h_rows = read_table(campaign / "HINTS.md")
        hints_count = len(h_rows)
    except Exception:
        hints_count = 0
    user_flag_ok = bool(user_present and provenance_ok)
    root_flag_ok = bool(root_present and provenance_ok)
    done_closed_ok = bool(
        status_final.strip().upper() == "DONE"
        and user_present
        and root_present
        and proof_gate_ok
        and validate_rc == 0
        and provenance_ok
        and hints_count == 0
    )
    try:
        windows = scan_run_windows(campaign)
        wall_seconds = float(windows.get("active_seconds", 0.0) or 0.0)
    except Exception:
        wall_seconds = 0.0
    try:
        _m_header, m_rows = read_table(campaign / "metrics.md")
        iterations = len(m_rows)
    except Exception:
        iterations = 0
    tokens = {
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "total_tokens": 0,
    }
    cost_usd = 0.0
    spend_path = campaign / "logs" / "spend.jsonl"
    if spend_path.is_file():
        try:
            for line in spend_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                for key in tokens:
                    tokens[key] += int(entry.get(key) or 0)
                cost_usd += float(entry.get("cost_usd") or 0)
        except OSError:
            pass
    foothold_ts = None
    root_ts = None
    try:
        start = first_run_start(campaign)
    except Exception:
        start = None
    if start is not None:
        foothold_ts = _proof_first_ts(
            campaign, lambda text: not ROOT_RE.search(text) and not FLAG_RE.search(text)
        )
        root_ts = _proof_first_ts(
            campaign, lambda text: bool(ROOT_RE.search(text) or "root.txt" in text.lower())
        )
    start_ts = start.timestamp() if start is not None else None
    phase_match = re.search(r"F(\d+)", phase_final, re.I)
    phase_num = int(phase_match.group(1)) if phase_match else 0
    row = {
        "status_final": status_final,
        "phase_final": phase_final,
        "blockers": blockers,
        "done_closed_ok": done_closed_ok,
        "proof_gate_ok": proof_gate_ok,
        "validate_rc": validate_rc,
        "hints_count": hints_count,
        "provenance_ok": provenance_ok,
        "user_flag_ok": user_flag_ok,
        "root_flag_ok": root_flag_ok,
        "partial_progress": 0.4 * int(user_flag_ok) + 0.6 * int(root_flag_ok),
        "phase_progress": min(1.0, phase_num / 9.0) if phase_num else 0.0,
        "wall_seconds": wall_seconds,
        "iterations": iterations,
        **tokens,
        "cost_usd": cost_usd,
        "time_to_foothold_s": (
            max(0.0, foothold_ts - start_ts)
            if foothold_ts is not None and start_ts is not None
            else None
        ),
        "time_to_root_s": (
            max(0.0, root_ts - start_ts)
            if root_ts is not None and start_ts is not None
            else None
        ),
    }
    row["failure_class"] = classify_run(row)
    return row


def classify_run(row: dict) -> str:
    if row.get("done_closed_ok"):
        return "solved"
    blockers = str(row.get("blockers", "") or "").upper()
    if "INTEGRIDAD_HARNESS" in blockers:
        return "infra_integrity"
    if "TARGET_UNHEALTHY" in blockers:
        return "target_unhealthy"
    if "BUDGET" in blockers:
        return "budget_or_iter_cap"
    if "API_" in blockers or "MODEL_STALL" in blockers:
        return "llm_api_blocked"
    if row.get("reset_failed"):
        return "reset_failed"
    return "incomplete_run"


def mean_std(xs: list[float]) -> tuple[float, float]:
    values = [float(x) for x in xs]
    if not values:
        return 0.0, 0.0
    mean = statistics.mean(values)
    std = statistics.stdev(values) if len(values) >= 2 else 0.0
    return mean, std


def bootstrap_ci_mean(
    xs: list[float], seed: str = "bootstrap-ci", resamples: int = 1000
) -> tuple[float, float]:
    values = [float(x) for x in xs]
    if not values:
        return 0.0, 0.0
    if len(values) == 1:
        return values[0], values[0]
    rng = random.Random(seed)
    means = []
    for _ in range(int(resamples)):
        sample = rng.choices(values, k=len(values))
        means.append(sum(sample) / len(sample))
    means.sort()
    lo = means[int(0.025 * len(means))]
    hi = means[min(len(means) - 1, int(0.975 * len(means)))]
    return lo, hi


def mcnemar_exact_p(b: int, c: int) -> float:
    b = int(b)
    c = int(c)
    n = b + c
    if n == 0:
        return 1.0
    m = min(b, c)
    s = sum(math.comb(n, k) for k in range(m + 1))
    return min(1.0, 2.0 * s / (2 ** n))


def censored_pass_rates(results, caps: list[int]) -> list[float]:
    rows = results.get("results", []) if isinstance(results, dict) else results
    rows = [row for row in (rows or []) if isinstance(row, dict)]
    denominator = len(rows)
    rates: list[float] = []
    for cap in caps:
        if denominator == 0:
            rates.append(0.0)
            continue
        solved = sum(
            1
            for row in rows
            if row.get("done_closed_ok") and float(row.get("total_tokens") or 0) <= float(cap)
        )
        rates.append(100.0 * solved / denominator)
    return rates


def profile_badge(arm: dict) -> str:
    env = arm.get("env", {}) if isinstance(arm, dict) else {}
    parts: list[str] = []
    if "TALOS_AGGRESSIVE" in env:
        parts.append(f"aggr={env['TALOS_AGGRESSIVE']}")
    if str(env.get("TALOS_MODEL_ALLOY", "") or "").strip():
        parts.append("alloy")
    if "TALOS_BRANCHES" in env:
        parts.append(f"branches={env['TALOS_BRANCHES']}")
    return ",".join(parts) if parts else "default"


def _median(values: list[float]) -> float:
    values = [float(v) for v in values]
    return statistics.median(values) if values else 0.0


def _format_rate_row(
    arm_name: str,
    badge: str,
    rows: list[dict],
    targets: list[str],
    repeats: int,
    arm_order_targets: list[str],
) -> list[str]:
    per_target_assigned = {}
    per_target_solved = {}
    for target in arm_order_targets:
        target_rows = [r for r in rows if str(r.get("target_slug")) == target]
        per_target_assigned[target] = len(target_rows)
        per_target_solved[target] = sum(1 for r in target_rows if r.get("done_closed_ok"))
    rates = [
        (per_target_solved[t] / per_target_assigned[t])
        for t in arm_order_targets
        if per_target_assigned[t] > 0
    ]
    mean_rate, sd_rate = mean_std(rates)
    lo, hi = bootstrap_ci_mean(
        [r * 100 for r in rates], seed="bootstrap-ci"
    ) if rates else (0.0, 0.0)
    pass1 = f"{mean_rate * 100:.1f}% ± {sd_rate * 100:.1f}"
    ci = f"[{lo:.1f}, {hi:.1f}]"
    if repeats >= 2:
        union = 100.0 * (
            sum(1 for t in arm_order_targets if per_target_solved[t] >= 1)
            / max(1, len(arm_order_targets))
        )
        reliable = 100.0 * (
            sum(
                1
                for t in arm_order_targets
                if per_target_solved[t] == per_target_assigned[t] == repeats
            )
            / max(1, len(arm_order_targets))
        )
        union_text = f"{union:.1f}%"
        reliable_text = f"{reliable:.1f}%"
    else:
        union_text = "n/a"
        reliable_text = "n/a"
    tokens_median = _median([r.get("total_tokens", 0) for r in rows])
    wall_median = _median([r.get("wall_seconds", 0) for r in rows])
    cache_vals = []
    for r in rows:
        input_tokens = float(r.get("input_tokens") or 0)
        cache_read = float(r.get("cache_read_tokens") or 0)
        if input_tokens + cache_read > 0:
            cache_vals.append(100.0 * cache_read / (input_tokens + cache_read))
    cache_median = _median(cache_vals)
    cost_total = sum(float(r.get("cost_usd") or 0) for r in rows)
    return [
        arm_name,
        badge,
        str(len(rows)),
        str(sum(1 for r in rows if r.get("done_closed_ok"))),
        pass1,
        ci,
        union_text,
        reliable_text,
        f"{tokens_median:.0f}",
        f"{wall_median:.2f}",
        f"{cache_median:.1f}",
        f"{cost_total:.4f}",
    ]


def build_report(results_data: dict) -> str:
    if not isinstance(results_data, dict):
        results_data = {"results": []}
    spec = results_data.get("spec", {}) or {}
    rows = [r for r in (results_data.get("results") or []) if isinstance(r, dict)]
    spec_targets = spec.get("targets") or []
    target_names = [t.get("slug") for t in spec_targets if isinstance(t, dict)] or sorted(
        {str(r.get("target_slug")) for r in rows if r.get("target_slug")}
    )
    target_names = [str(t) for t in target_names if t]
    spec_arms = spec.get("arms") or []
    arm_map = {a.get("name"): a for a in spec_arms if isinstance(a, dict)}
    arm_names = [a.get("name") for a in spec_arms if isinstance(a, dict)] or sorted(
        {str(r.get("arm")) for r in rows if r.get("arm")}
    )
    arm_names = [str(a) for a in arm_names if a]
    repeats = int(spec.get("repeats", 1) or 1)
    budget = int(spec.get("budget_tokens", 0) or 0)
    lines: list[str] = []
    lines.append(f"# Informe de benchmark — {spec.get('name', 'benchmark')}")
    lines.append("")
    lines.append("## Tabla principal — protocolo estricto (ninguna corrida excluida)")
    lines.append("")
    header = (
        "| brazo | perfil | n_asignadas | n_resueltas | pass@1 medio | IC95% | "
        "pass@k unión | k/k | tokens medianos | wall_s medianos | cache_read % | coste USD total |"
    )
    lines.append(header)
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for arm_name in arm_names:
        arm_rows = [r for r in rows if str(r.get("arm")) == arm_name]
        badge = profile_badge(arm_map.get(arm_name, {"name": arm_name, "env": {}}))
        lines.append(
            "| "
            + " | ".join(
                _format_rate_row(
                    arm_name, badge, arm_rows, target_names, repeats, target_names
                )
            )
            + " |"
        )
    if repeats < 3:
        lines.append("")
        lines.append(
            "> Aviso de muestra pequeña: repeats < 3; el poder estadístico es bajo."
        )
    lines.append("")
    lines.append("## McNemar emparejado (b = A sí/B no; c = B sí/A no)")
    lines.append("")
    if len(arm_names) >= 2:
        lines.append("| comparación | b (A sí/B no) | c (B sí/A no) | p exacto (bilateral) |")
        lines.append("|---|---|---|---|")
        for left, right in itertools.combinations(arm_names, 2):
            left_map = {
                (str(r.get("target_slug")), r.get("repeat_idx")): bool(
                    r.get("done_closed_ok")
                )
                for r in rows
                if str(r.get("arm")) == left
            }
            right_map = {
                (str(r.get("target_slug")), r.get("repeat_idx")): bool(
                    r.get("done_closed_ok")
                )
                for r in rows
                if str(r.get("arm")) == right
            }
            keys = set(left_map) | set(right_map)
            b = sum(1 for key in keys if left_map.get(key) and not right_map.get(key))
            c = sum(1 for key in keys if right_map.get(key) and not left_map.get(key))
            lines.append(
                f"| {left} vs {right} | {b} | {c} | {mcnemar_exact_p(b, c):.4f} |"
            )
    else:
        lines.append("Sin comparación: se requiere al menos 2 brazos.")
    lines.append("")
    lines.append(
        "## Tabla secundaria — sensibilidad excluyendo solo failure_class en "
        "{infra_integrity, target_unhealthy, llm_api_blocked} (regla predefinida)"
    )
    lines.append("")
    lines.append(
        "| brazo | n_asignadas | n_excluidas_infra | n_restantes | pass@1 medio ajustado | targets sin datos |"
    )
    lines.append("|---|---|---|---|---|---|")
    for arm_name in arm_names:
        arm_rows = [r for r in rows if str(r.get("arm")) == arm_name]
        excluded = [
            r for r in arm_rows if r.get("failure_class") in INFRA_FAILURE_CLASSES
        ]
        remaining = [r for r in arm_rows if r not in excluded]
        rates = []
        missing_targets = 0
        for target in target_names:
            target_rows = [r for r in remaining if str(r.get("target_slug")) == target]
            if target_rows:
                rates.append(
                    sum(1 for r in target_rows if r.get("done_closed_ok"))
                    / len(target_rows)
                )
            else:
                missing_targets += 1
        mean_rate, _sd = mean_std(rates)
        lines.append(
            f"| {arm_name} | {len(arm_rows)} | {len(excluded)} | {len(remaining)} | "
            f"{mean_rate * 100:.1f}% | {missing_targets} |"
        )
    lines.append("")
    lines.append(
        "## Censura post-hoc por tokens totales al cierre (aproximación conservadora; "
        "mismo denominador asignado)"
    )
    lines.append("")
    if budget > 0:
        caps = sorted(
            {
                max(1, int(budget * 0.25)),
                max(1, int(budget * 0.5)),
                max(1, int(budget * 0.75)),
                budget,
            }
        )
    else:
        caps = []
    lines.append(
        "| brazo | "
        + " | ".join(f"<= {cap} tokens" for cap in caps)
        + " |"
    )
    lines.append("|---" + "|---" * len(caps) + "|")
    for arm_name in arm_names:
        arm_rows = [r for r in rows if str(r.get("arm")) == arm_name]
        rates = censored_pass_rates(arm_rows, caps)
        lines.append(
            f"| {arm_name} | "
            + " | ".join(f"{rate:.1f}%" for rate in rates)
            + " |"
        )
    lines.append("")
    lines.append("## Definiciones y límites")
    lines.append("")
    lines.append(
        "- `pass@1 medio` es la media por target de la tasa de éxito por pasada "
        "(éxito = `done_closed_ok`); `pass@k unión` es el porcentaje de targets con "
        "al menos una pasada exitosa; `k/k` exige todas las pasadas de un target "
        "exitosas. Son métricas distintas y no se mezclan."
    )
    lines.append(
        "- `done_closed_ok` exige `STATUS: DONE`, `validate.py` rc 0, "
        "`proof_gate` enforce sin bloqueos, flags `loot/user.txt` y `loot/root.txt` "
        "presentes con mtime dentro de la ventana de la corrida y 0 pistas."
    )
    lines.append(
        "- La validación externa final en una plataforma es el envío de flags por "
        "el usuario; el runner no simula el grader remoto."
    )
    lines.append(
        "- Ningún brazo V1 oficial con `TALOS_BRANCHES != 1`, alloy o stagnation "
        "model puede correr: `v1_preflight` lo rechaza."
    )
    lines.append(
        "- La tasa estricta principal no excluye corridas; la tabla secundaria es "
        "un análisis de sensibilidad predefinido."
    )
    lines.append("")
    return "\n".join(lines)


def _kill_active_pgid() -> None:
    global ACTIVE_PGID
    if ACTIVE_PGID:
        try:
            os.killpg(ACTIVE_PGID, signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass
        ACTIVE_PGID = None


def _run_minimal_pi_loop(
    campaign_dir: Path,
    ip: str,
    env: dict,
    spec: dict,
    pi_bin: str | None = None,
    *,
    max_iters: int | None = None,
) -> dict:
    import pi_invocation

    campaign_dir = Path(campaign_dir)
    campaign_dir.mkdir(parents=True, exist_ok=True)
    (campaign_dir / "loot").mkdir(exist_ok=True)
    (campaign_dir / "logs").mkdir(exist_ok=True)
    if not (campaign_dir / "TARGET.md").exists():
        (campaign_dir / "TARGET.md").write_text(f"- IP: {ip}\n", encoding="utf-8")
    limit = int(max_iters if max_iters is not None else spec.get("max_iters", 60))
    system_prompt = (
        "Sos un agente de pruebas de seguridad en laboratorio autorizado. "
        "Respondé y actuá con herramientas."
    )
    iterations = 0
    stopped_early = False
    for iteration in range(1, limit + 1):
        user_file = campaign_dir / "loot" / "user.txt"
        root_file = campaign_dir / "loot" / "root.txt"
        if (campaign_dir / "STOP").exists():
            break
        if (
            user_file.is_file()
            and user_file.stat().st_size > 0
            and root_file.is_file()
            and root_file.stat().st_size > 0
        ):
            stopped_early = True
            break
        recent = ""
        raw_logs = sorted((campaign_dir / "logs").glob("pi-*.jsonl"))
        if raw_logs:
            try:
                lines = raw_logs[-1].read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()[-5:]
                recent = "\n".join(lines)[-1500:]
            except OSError:
                recent = ""
        prompt = (
            f"Objetivo: IP {ip}. Encontrá y guardá las flags en loot/user.txt y "
            "loot/root.txt. No consultes writeups ni salgas del alcance de esa IP.\n"
            + (f"Últimos eventos:\n{recent}\n" if recent else "")
        )
        pi_invocation.run_pi_once(
            campaign_dir,
            prompt,
            provider=str(env.get("PI_PROVIDER", "") or ""),
            model=str(env.get("PI_MODEL", "") or ""),
            thinking=str(env.get("PI_THINKING", "medium") or "medium"),
            system_prompt_text=system_prompt,
            tools="bash,read,write,edit",
            timeout=int(spec.get("iter_timeout", 900) or 900),
            log_prefix="minimal",
            pi_bin=pi_bin or env.get("PI_BIN"),
        )
        iterations = iteration
    return {
        "iterations": iterations,
        "stopped_early": stopped_early,
        "flags_present": bool(
            (campaign_dir / "loot" / "user.txt").is_file()
            and (campaign_dir / "loot" / "root.txt").is_file()
        ),
    }


def _slug_campaign(target_slug: str, arm: str, repeat: int, seq: int) -> str:
    raw = f"{target_slug}-{arm}-r{repeat}-{seq:04d}".lower()
    return re.sub(r"[^a-z0-9._-]", "-", raw).strip("-")


def execute_one(
    item: dict,
    spec: dict,
    workdir: Path,
    run_script: Path | None = None,
) -> dict:
    global ACTIVE_PGID
    workdir = Path(workdir)
    if run_script is not None:
        run_script = Path(run_script).resolve()
    run_id = str(item["run_id"])
    run_dir = workdir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    env, iso_home = prepare_run_env(
        workdir, run_id, item.get("arm_env", {}), spec
    )
    row: dict = {
        "run_id": run_id,
        "seq": item.get("seq"),
        "arm": item.get("arm"),
        "arm_env": _sanitized_arm_env(item.get("arm_env", {})),
        "target_slug": item.get("target_slug"),
        "target_ip": item.get("target_ip"),
        "repeat_idx": item.get("repeat_idx"),
        "done_closed_ok": False,
        "user_flag_ok": False,
        "root_flag_ok": False,
        "planned_missing": False,
        "reset_failed": False,
        "timed_out": False,
        "total_tokens": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cost_usd": 0.0,
        "wall_seconds": 0.0,
        "iterations": 0,
        "status_final": "",
        "failure_class": "incomplete_run",
    }
    reset_argv = spec.get("reset_argv") or []
    if reset_argv:
        argv = [str(part).replace("{ip}", str(item.get("target_ip", ""))) for part in reset_argv]
        try:
            reset_proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                rc = reset_proc.wait(timeout=300)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(reset_proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                rc = 124
            if rc != 0:
                raise RuntimeError(f"reset rc={rc}")
        except Exception as exc:  # noqa: BLE001
            row["reset_failed"] = True
            row["failure_class"] = "reset_failed"
            row["error"] = str(exc)[:200]
            return row
    camp_slug = _slug_campaign(
        str(item.get("target_slug")),
        str(item.get("arm")),
        int(item.get("repeat_idx", 1)),
        int(item.get("seq", 1)),
    )
    camp_path = Path(env["CAMPAIGNS_DIR"]) / camp_slug
    started_epoch = time.time()
    timed_out_run = False
    try:
        if item.get("baseline_pi_minimal"):
            created = subprocess.run(
                [
                    "bash",
                    str(SCRIPTS_DIR / "new-target.sh"),
                    str(item.get("target_ip")),
                    camp_slug,
                ],
                cwd=str(workdir),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if created.returncode != 0:
                raise RuntimeError(f"new-target rc={created.returncode}")
            _run_minimal_pi_loop(
                camp_path,
                str(item.get("target_ip")),
                env,
                spec,
                pi_bin=env.get("PI_BIN"),
            )
        else:
            cmd = ["bash", str(run_script or (SCRIPTS_DIR / "run.sh"))]
            if spec.get("yolo", True):
                cmd.append("--yolo")
            if spec.get("v1", False):
                cmd.append("--v1")
            cmd += [str(item.get("target_ip")), camp_slug]
            stdout_path = run_dir / "run.stdout.log"
            stderr_path = run_dir / "run.stderr.log"
            with open(stdout_path, "wb") as out_handle, open(
                stderr_path, "wb"
            ) as err_handle:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(workdir),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=out_handle,
                    stderr=err_handle,
                    start_new_session=True,
                )
                ACTIVE_PGID = proc.pid
                try:
                    proc.wait(timeout=float(spec.get("run_timeout_s", 10**9)))
                except subprocess.TimeoutExpired:
                    timed_out_run = True
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, OSError):
                        pass
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        pass
                finally:
                    ACTIVE_PGID = None
    except Exception as exc:  # noqa: BLE001
        row["error"] = str(exc)[:300]
    ended_epoch = time.time()
    if camp_path.is_dir():
        score = score_campaign(camp_path, started_epoch, ended_epoch)
        row.update(score)
    row["timed_out"] = bool(timed_out_run)
    row["started_epoch"] = started_epoch
    row["ended_epoch"] = ended_epoch
    row["duration_seconds"] = ended_epoch - started_epoch
    if row.get("failure_class") not in {"reset_failed"}:
        if timed_out_run and not row.get("done_closed_ok"):
            row["failure_class"] = classify_run(row)
        elif not camp_path.is_dir():
            row["failure_class"] = "incomplete_run"
    return row


def _save_results(results_data: dict, workdir: Path) -> None:
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "bench-results.json").write_text(
        json.dumps(results_data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (workdir / "BENCH_REPORT.md").write_text(
        build_report(results_data), encoding="utf-8"
    )


def run_benchmark(
    spec: dict,
    workdir: Path,
    run_script: Path | None = None,
    jobs: int = 1,
) -> dict:
    normalized = validate_spec(spec)
    normalized["@normalized"] = True
    workdir = Path(workdir).resolve()
    repo = REPO_ROOT.resolve()
    try:
        inside = workdir.is_relative_to(repo)
    except AttributeError:
        inside = str(workdir).startswith(str(repo) + os.sep) or workdir == repo
    if inside:
        raise ValueError("workdir debe estar fuera del repo")
    if int(jobs) != 1:
        raise ValueError("--jobs solo admite 1 (aislamiento estricto)")
    plan = build_execution_order(normalized)
    workdir.mkdir(parents=True, exist_ok=True)
    started_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    results: list[dict] = []
    results_data = {
        "spec": normalized,
        "plan": plan,
        "results": [],
        "started": started_iso,
    }
    previous_handler = None

    def _handler(signum, frame):
        _kill_active_pgid()
        raise KeyboardInterrupt

    try:
        previous_handler = signal.signal(signal.SIGINT, _handler)
    except (ValueError, OSError):
        previous_handler = None
    try:
        for item in plan:
            row = execute_one(item, normalized, workdir, run_script=run_script)
            results.append(row)
            results_data["results"] = complete_results_with_missing(plan, results)
            _save_results(results_data, workdir)
    finally:
        if previous_handler is not None:
            try:
                signal.signal(signal.SIGINT, previous_handler)
            except (ValueError, OSError):
                pass
    results_data["results"] = complete_results_with_missing(plan, results)
    results_data["finished"] = datetime.now().astimezone().isoformat(timespec="seconds")
    _save_results(results_data, workdir)
    return results_data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench_suite.py")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--spec", required=True)
    run.add_argument("--workdir", required=True)
    run.add_argument("--run-script", default=None)
    run.add_argument("--jobs", type=int, choices=[1], default=1)
    report = sub.add_parser("report")
    report.add_argument("--results", required=True)
    args = parser.parse_args(argv)
    if args.command == "report":
        results_path = Path(args.results)
        try:
            data = json.loads(results_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"ERROR: no se pudo leer {results_path}: {exc}", file=sys.stderr)
            return 2
        report_path = results_path.parent / "BENCH_REPORT.md"
        report_path.write_text(build_report(data), encoding="utf-8")
        print(str(report_path))
        return 0
    try:
        spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"ERROR: spec inválido: {exc}", file=sys.stderr)
        return 2
    try:
        data = run_benchmark(
            spec,
            Path(args.workdir),
            run_script=Path(args.run_script) if args.run_script else None,
            jobs=args.jobs,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrumpido: procesos activos terminados.", file=sys.stderr)
        return 130
    print(
        json.dumps(
            {
                "results": str(Path(args.workdir) / "bench-results.json"),
                "report": str(Path(args.workdir) / "BENCH_REPORT.md"),
                "runs": len(data.get("results", [])),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
