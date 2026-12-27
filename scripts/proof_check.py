#!/usr/bin/env python3
"""Deterministic proof checks with verified E1 evidence and anti-reflection."""
from __future__ import annotations

import argparse
import difflib
import hashlib
import html
import json
import os
import random
import re
import secrets
import statistics
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urlencode, urlsplit, urlunsplit

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(REPO_ROOT / "tools"))

from campaign_lib import clean_untrusted_inline, write_text_atomic  # noqa: E402
from evidence import verify_record  # noqa: E402
from taloslab import http as lab_http  # noqa: E402

VALID_VERDICTS = {"CONFIRMED", "INCONCLUSIVE", "REFUTED"}
MAX_BODY = 524288


class ScopeBlocked(RuntimeError):
    pass


def escape_variants(text_value: str) -> list[str]:
    value = str(text_value)
    forms = [
        value,
        quote_plus(value),
        quote(value, safe=""),
        html.escape(value, quote=True),
        html.escape(value, quote=False),
        json.dumps(value, ensure_ascii=False)[1:-1],
    ]
    unique = {item for item in forms if item}
    return sorted(unique, key=lambda item: (-len(item), item))


def strip_reflections(response_text: str, sent_values: list[str]) -> str:
    text = str(response_text or "")
    forms: set[str] = set()
    for value in sent_values:
        if value is None or len(str(value)) < 3:
            continue
        forms.update(escape_variants(str(value)))
    for form in sorted(forms, key=len, reverse=True):
        if form:
            text = text.replace(form, "")
    return text


def normalize_text(text: str) -> str:
    value = str(text or "")
    value = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?", "", value)
    value = re.sub(r"[0-9a-fA-F]{16,}", "", value)
    value = re.sub(r"[0-9a-fA-F-]{36}", "", value)
    return " ".join(value.split())


def choose_ssti_operands(
    baseline_text: str, seed: int | None = None
) -> list[tuple[int, int]]:
    rng = random.Random(secrets.randbits(64) if seed is None else seed)
    baseline = str(baseline_text or "")
    pairs: list[tuple[int, int]] = []
    products: set[int] = set()
    attempts = 0
    while len(pairs) < 2 and attempts < 5000:
        attempts += 1
        x = rng.randint(25, 95)
        y = rng.randint(25, 95)
        product = x * y
        if product < 1000 or product in products:
            continue
        if str(product) in baseline:
            continue
        pairs.append((x, y))
        products.add(product)
    if len(pairs) < 2:
        for candidate in ((31, 47), (43, 59)):
            product = candidate[0] * candidate[1]
            if product not in products and str(product) not in baseline:
                pairs.append(candidate)
                products.add(product)
            if len(pairs) >= 2:
                break
    return pairs[:2]


def ssti_payloads(
    engine: str, operands: list[tuple[int, int]] | None = None
) -> list[tuple[str, str, int]]:
    name = str(engine or "").strip().lower()
    if name not in {"jinja2", "twig", "freemarker", "generic_expr"}:
        raise ValueError(f"engine no soportado: {engine}")
    pairs = operands or choose_ssti_operands("")
    out: list[tuple[str, str, int]] = []
    for index, (x, y) in enumerate(pairs[:2], 1):
        if name in {"jinja2", "twig"}:
            payload = f"{{{{ {x}*{y} }}}}"
        elif name == "freemarker":
            payload = f"${{ {x}*{y} }}"
        else:
            payload = f"{x}*{y}"
        out.append((f"p{index}", payload, x * y))
    return out


def evaluate_timing(
    samples: list[tuple[str, float, int]], sleep_short: float, sleep_long: float
) -> tuple[str, dict]:
    ctrl = [float(ms) for role, ms, _status in samples if role == "ctrl"]
    short = [float(ms) for role, ms, _status in samples if role == "short"]
    long = [float(ms) for role, ms, _status in samples if role == "long"]
    if not ctrl or not short or not long:
        return "INCONCLUSIVE", {
            "ctrl_median_ms": 0.0,
            "ctrl_spread_ms": 0.0,
            "short_median_ms": 0.0,
            "long_median_ms": 0.0,
            "detectable_delay_ms": 0.0,
            "reason": "insufficient_samples",
        }
    ctrl_med = statistics.median(ctrl)
    ctrl_spread = max(ctrl) - min(ctrl)
    short_med = statistics.median(short)
    long_med = statistics.median(long)
    metrics = {
        "ctrl_median_ms": round(ctrl_med, 1),
        "ctrl_spread_ms": round(ctrl_spread, 1),
        "short_median_ms": round(short_med, 1),
        "long_median_ms": round(long_med, 1),
        "detectable_delay_ms": round(min(short_med, long_med) - ctrl_med, 1),
    }
    if len(ctrl) < 3 or len(short) < 2 or len(long) < 2:
        metrics["reason"] = "insufficient_samples"
        return "INCONCLUSIVE", metrics
    short_signal = short_med - ctrl_med >= max(
        0.65 * sleep_short * 1000, 1.5 * ctrl_spread + 150
    )
    long_signal = long_med - ctrl_med >= max(
        0.65 * sleep_long * 1000, 1.5 * ctrl_spread + 150
    )
    monotonic = long_med - short_med >= 0.45 * (sleep_long - sleep_short) * 1000
    if short_signal and long_signal and monotonic:
        metrics["reason"] = "dose_response_timing"
        return "CONFIRMED", metrics
    if ctrl_spread > 0.4 * sleep_short * 1000:
        metrics["reason"] = "high_jitter"
        return "INCONCLUSIVE", metrics
    if not short_signal and not long_signal:
        metrics["reason"] = "no_timing_signal"
        return "REFUTED", metrics
    metrics["reason"] = "partial_signal"
    return "INCONCLUSIVE", metrics


def _record_elapsed(entry: dict) -> float | None:
    for candidate in (
        entry.get("time"),
        (entry.get("response") or {}).get("timings", {}).get("total")
        if isinstance(entry.get("response"), dict)
        else None,
    ):
        if isinstance(candidate, (int, float)):
            return float(candidate)
    return None


def _load_observations(campaign: Path, evidence_dir: Path, body_sha: str):
    record_path = evidence_dir / "record.json"
    body_path = evidence_dir / "response.body"
    record_bytes = record_path.read_bytes()
    body_bytes = body_path.read_bytes() if body_path.is_file() else b""
    record = json.loads(record_bytes.decode("utf-8"))
    entries = record.get("log", {}).get("entries") or []
    entry = entries[0] if entries else {}
    try:
        status = int(entry.get("response", {}).get("status", 0) or 0)
    except (TypeError, ValueError, AttributeError):
        status = 0
    elapsed = _record_elapsed(entry)
    return record_bytes, body_bytes, entry, status, elapsed


def _request_observation(
    campaign: Path,
    subcommand: str,
    role: str,
    label: str,
    method: str,
    url: str,
    param: str,
    payload: str,
    timeout: float,
    data_template: str | None,
) -> tuple[dict, str, dict]:
    method = str(method or "GET").upper()
    headers: dict[str, str] = {}
    body = None
    request_url = url
    if method == "GET":
        parts = urlsplit(url)
        pairs = [
            (key, value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
            if key != param
        ]
        pairs.append((param, payload))
        request_url = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment)
        )
    else:
        if data_template:
            body = data_template.replace("{payload}", payload)
            if body.lstrip().startswith(("{", "[")):
                headers["Content-Type"] = "application/json"
            else:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = urlencode({param: payload})
            headers["Content-Type"] = "application/x-www-form-urlencoded"
    response = lab_http.request(
        method,
        request_url,
        campaign=campaign,
        body=body,
        headers=headers,
        timeout=max(1, int(round(timeout))),
        tag="pc-" + subcommand,
        record=True,
        max_chars=20000,
    )
    if not response.get("recorded") and not response.get("ok"):
        error = str(response.get("error", ""))
        if error.startswith("scope_blocked:"):
            raise ScopeBlocked(error)
        raise RuntimeError(error or "http-record no produjo expediente")
    evidence_dir = Path(response["evidence_dir"])
    if not evidence_dir.is_absolute():
        evidence_dir = campaign / evidence_dir
    record_bytes, body_bytes, entry, status, elapsed = _load_observations(
        campaign, evidence_dir, str(response.get("body_sha256", ""))
    )
    body_text = body_bytes.decode("utf-8", errors="replace")
    try:
        ev_rel = str(evidence_dir.relative_to(campaign.resolve()))
    except ValueError:
        ev_rel = str(evidence_dir)
    observation = {
        "role": role,
        "label": label,
        "evidence_id": str(response.get("evidence_id", "")),
        "evidence_dir": ev_rel,
        "record_sha256": hashlib.sha256(record_bytes).hexdigest(),
        "body_sha256": hashlib.sha256(body_bytes).hexdigest(),
        "status": status,
        "elapsed_ms": int(round(elapsed)) if elapsed is not None else int(response.get("elapsed_ms", 0) or 0),
        "matched": False,
        "sent_value": payload,
        "excerpt": clean_untrusted_inline(body_text, 60),
    }
    return observation, body_text[:MAX_BODY], entry


def _ratio(a: str, b: str) -> float:
    return difflib.SequenceMatcher(
        None, normalize_text(a)[:20000], normalize_text(b)[:20000]
    ).ratio()


def _match_expect(text: str, expect: str) -> bool:
    if expect.startswith("re:"):
        try:
            return re.search(expect[3:], text) is not None
        except re.error:
            return False
    return expect in text


def _product_in(text: str, product: int) -> bool:
    return re.search(r"(?<!\d)" + str(product) + r"(?!\d)", text) is not None


def recompute_verdict(summary_dict: dict, bodies: list[str]) -> str:
    observations = summary_dict.get("observations") or []
    rule = summary_dict.get("proof_rule") or {}
    kind = str(rule.get("kind") or summary_dict.get("subcommand") or "")
    by_label: dict[str, tuple[dict, str]] = {}
    for index, observation in enumerate(observations):
        if isinstance(observation, dict) and index < len(bodies):
            by_label[str(observation.get("label", ""))] = (observation, bodies[index])
    if kind == "ssti":
        needed = ("baseline1", "baseline2", "p1", "literal", "p2", "p1_repeat")
        if any(name not in by_label for name in needed):
            return "INCONCLUSIVE"
        b1 = by_label["baseline1"][1]
        b2 = by_label["baseline2"][1]
        if _ratio(b1, b2) < 0.85:
            return "INCONCLUSIVE"
        literal_body = by_label["literal"][1]
        literal_marker = str(rule.get("literal_marker", ""))
        if not literal_marker or literal_marker not in literal_body:
            return "INCONCLUSIVE"
        prod1 = int(rule.get("prod1", 0))
        prod2 = int(rule.get("prod2", 0))
        hits = {}
        for label in ("p1", "p1_repeat", "p2"):
            observation, body = by_label[label]
            cleaned = strip_reflections(body, [str(observation.get("sent_value", ""))])
            product = prod1 if label in {"p1", "p1_repeat"} else prod2
            hits[label] = _product_in(cleaned, product)
        if hits["p1"] and hits["p1_repeat"] and hits["p2"]:
            return "CONFIRMED"
        if not hits["p1"] and not hits["p1_repeat"] and not hits["p2"]:
            return "REFUTED"
        return "INCONCLUSIVE"
    if kind == "timing":
        samples = [
            (str(obs.get("role", "")), float(obs.get("elapsed_ms", 0) or 0), int(obs.get("status", 0) or 0))
            for obs in observations
            if isinstance(obs, dict)
        ]
        verdict, _metrics = evaluate_timing(
            samples,
            float(rule.get("sleep_short", 2.0)),
            float(rule.get("sleep_long", 5.0)),
        )
        return verdict
    if kind == "lfi":
        needed = ("baseline1", "proof1", "baseline2", "proof2")
        if any(name not in by_label for name in needed):
            return "INCONCLUSIVE"
        expect = str(rule.get("expect_contains", ""))
        matches = {}
        cleaned_bodies = {}
        for label in needed:
            observation, body = by_label[label]
            cleaned = strip_reflections(body, [str(observation.get("sent_value", ""))])
            cleaned_bodies[label] = cleaned
            matches[label] = _match_expect(cleaned, expect)
        if (
            matches["proof1"]
            and matches["proof2"]
            and not matches["baseline1"]
            and not matches["baseline2"]
        ):
            return "CONFIRMED"
        if (matches["proof1"] or matches["proof2"]) and (
            matches["baseline1"] or matches["baseline2"]
        ):
            return "INCONCLUSIVE"
        if (
            not matches["proof1"]
            and not matches["proof2"]
            and not matches["baseline1"]
            and not matches["baseline2"]
            and normalize_text(cleaned_bodies["proof1"])
            == normalize_text(cleaned_bodies["baseline1"])
            and normalize_text(cleaned_bodies["proof2"])
            == normalize_text(cleaned_bodies["baseline2"])
        ):
            return "REFUTED"
        return "INCONCLUSIVE"
    return "INCONCLUSIVE"


def _verify_observations(
    summary: dict, campaign: Path
) -> tuple[bool, str, list[str], list[dict]]:
    observations = summary.get("observations")
    if not isinstance(observations, list) or not observations:
        return False, "sin observaciones", [], []
    bodies: list[str] = []
    refreshed: list[dict] = []
    for index, observation in enumerate(observations):
        if not isinstance(observation, dict):
            return False, f"observación {index} inválida", [], []
        evidence_dir = Path(str(observation.get("evidence_dir", "")))
        if not evidence_dir.is_absolute():
            evidence_dir = campaign / evidence_dir
        record_path = evidence_dir / "record.json"
        body_path = evidence_dir / "response.body"
        if not record_path.is_file():
            return False, f"observación {index}: falta record.json", [], []
        if not body_path.is_file():
            return False, f"observación {index}: falta response.body", [], []
        try:
            record_bytes = record_path.read_bytes()
            body_bytes = body_path.read_bytes()
        except OSError as exc:
            return False, f"observación {index}: {exc}", [], []
        if hashlib.sha256(record_bytes).hexdigest() != observation.get("record_sha256"):
            return False, f"observación {index}: record_sha256 no coincide", [], []
        if hashlib.sha256(body_bytes).hexdigest() != observation.get("body_sha256"):
            return False, f"observación {index}: body_sha256 no coincide", [], []
        errors = verify_record(evidence_dir)
        if errors:
            return False, f"observación {index}: verify_record falló: {errors[0]}", [], []
        record = json.loads(record_bytes.decode("utf-8"))
        entries = record.get("log", {}).get("entries") or []
        entry = entries[0] if entries else {}
        request = entry.get("request") or {}
        texts: list[str] = []
        url = str(request.get("url", ""))
        texts.extend([url, unquote(url)])
        post_data = request.get("postData") or {}
        if isinstance(post_data, dict):
            text = str(post_data.get("text", "") or "")
            texts.extend([text, unquote(text)])
            if post_data.get("_talos_body_file"):
                try:
                    raw_body = (evidence_dir / str(post_data["_talos_body_file"])).read_text(encoding="utf-8", errors="replace")
                    texts.extend([raw_body, unquote(raw_body)])
                except OSError:
                    pass
        sent_value = str(observation.get("sent_value", ""))
        if sent_value and not any(
            sent_value in text
            or quote_plus(sent_value) in text
            or quote(sent_value, safe="") in text
            or html.escape(sent_value, quote=True) in text
            for text in texts
        ):
            return False, f"observación {index}: sent_value no está en el request", [], []
        refreshed_observation = dict(observation)
        try:
            refreshed_observation["status"] = int(
                entry.get("response", {}).get("status", 0) or 0
            )
        except (TypeError, ValueError, AttributeError):
            pass
        elapsed = _record_elapsed(entry)
        if elapsed is not None:
            refreshed_observation["elapsed_ms"] = int(round(elapsed))
        bodies.append(body_bytes.decode("utf-8", errors="replace")[:MAX_BODY])
        refreshed.append(refreshed_observation)
    return True, "ok", bodies, refreshed


def verify_summary_file(
    summary_path: Path, campaign: Path | None = None
) -> tuple[bool, str]:
    campaign = Path(campaign) if campaign is not None else Path.cwd()
    try:
        summary = json.loads(Path(summary_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, f"summary ilegible: {exc}"
    if not isinstance(summary, dict):
        return False, "summary no es objeto"
    if summary.get("schema_version") != 1:
        return False, "schema_version inválido"
    if summary.get("tool") != "proof_check.py":
        return False, "tool inválido"
    verdict = summary.get("verdict")
    if verdict not in VALID_VERDICTS:
        return False, "verdict inválido"
    ok, reason, bodies, refreshed = _verify_observations(summary, campaign)
    if not ok:
        return False, reason
    effective = dict(summary)
    effective["observations"] = refreshed
    try:
        recalculated = recompute_verdict(effective, bodies)
    except Exception as exc:  # noqa: BLE001
        return False, f"recompute falló: {exc}"
    if recalculated != verdict:
        return False, f"verdict recalculado {recalculated} != {verdict}"
    return True, "ok"


def _finish_summary(
    campaign: Path,
    subcommand: str,
    url: str,
    method: str,
    param: str,
    verdict: str,
    reason: str,
    metrics: dict,
    rule_params: dict,
    observations: list[dict],
    out_path: Path | None,
) -> tuple[dict, Path]:
    for observation in observations:
        observation["excerpt"] = clean_untrusted_inline(
            observation.get("excerpt", ""), 60
        )
    summary = {
        "schema_version": 1,
        "tool": "proof_check.py",
        "subcommand": subcommand,
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "target": {"url": url, "method": method, "param": param},
        "verdict": verdict,
        "reason": reason,
        "metrics": metrics,
        "proof_rule": {"kind": subcommand, **rule_params},
        "observations": observations,
    }
    ok, why, bodies, refreshed = _verify_observations(summary, campaign)
    if ok:
        effective = dict(summary)
        effective["observations"] = refreshed
        try:
            recalculated = recompute_verdict(effective, bodies)
        except Exception:  # noqa: BLE001
            recalculated = "INCONCLUSIVE"
        if recalculated != summary["verdict"]:
            summary["verdict"] = "INCONCLUSIVE"
            summary["reason"] = "recompute_mismatch"
    else:
        summary["verdict"] = "INCONCLUSIVE"
        summary["reason"] = "evidence_verify_failed"
    if out_path is None:
        stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
        out_path = (
            campaign
            / "notes"
            / "verify"
            / f"{subcommand}-{stamp}-{secrets.token_hex(2)}.json"
        )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(
        out_path, json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    )
    return summary, out_path


def run_ssti(args) -> tuple[dict, Path]:
    campaign = Path(args.campaign).resolve()
    method = str(args.method or "GET").upper()
    timeout = float(getattr(args, "timeout", 15) or 15)
    ctrl_marker = "tesc" + secrets.token_hex(4)
    literal_marker = "lit" + secrets.token_hex(4)
    observations: list[dict] = []
    baseline1, body1, _ = _request_observation(
        campaign, "ssti", "baseline", "baseline1", method, args.url, args.param,
        ctrl_marker, timeout, args.data_template,
    )
    baseline2, body2, _ = _request_observation(
        campaign, "ssti", "baseline", "baseline2", method, args.url, args.param,
        ctrl_marker, timeout, args.data_template,
    )
    observations.extend([baseline1, baseline2])
    ratio = _ratio(body1, body2)
    engine = getattr(args, "engine", "jinja2")
    if ratio < 0.85:
        summary, path = _finish_summary(
            campaign, "ssti", args.url, method, args.param, "INCONCLUSIVE",
            "baseline_unstable", {"baseline_ratio": round(ratio, 4)}, {},
            observations, getattr(args, "out", None),
        )
        return summary, path
    operands = choose_ssti_operands(body1)
    payloads = ssti_payloads(engine, operands)
    payload1, prod1 = payloads[0][1], payloads[0][2]
    payload2, prod2 = payloads[1][1], payloads[1][2]
    p1_obs, p1_body, _ = _request_observation(
        campaign, "ssti", "proof", "p1", method, args.url, args.param,
        payload1, timeout, args.data_template,
    )
    literal_obs, literal_body, _ = _request_observation(
        campaign, "ssti", "ctrl", "literal", method, args.url, args.param,
        literal_marker, timeout, args.data_template,
    )
    p2_obs, p2_body, _ = _request_observation(
        campaign, "ssti", "proof", "p2", method, args.url, args.param,
        payload2, timeout, args.data_template,
    )
    p1r_obs, p1r_body, _ = _request_observation(
        campaign, "ssti", "proof", "p1_repeat", method, args.url, args.param,
        payload1, timeout, args.data_template,
    )
    observations.extend([p1_obs, literal_obs, p2_obs, p1r_obs])
    literal_reflected = literal_marker in literal_body
    hit_p1 = _product_in(strip_reflections(p1_body, [payload1]), prod1)
    hit_p2 = _product_in(strip_reflections(p2_body, [payload2]), prod2)
    hit_p1r = _product_in(strip_reflections(p1r_body, [payload1]), prod1)
    p1_obs["matched"] = hit_p1
    p2_obs["matched"] = hit_p2
    p1r_obs["matched"] = hit_p1r
    literal_obs["matched"] = literal_reflected
    if not literal_reflected:
        verdict, reason = "INCONCLUSIVE", "parameter_not_reflected_in_output"
    elif hit_p1 and hit_p1r and hit_p2:
        verdict, reason = "CONFIRMED", "ssti_executed_twice"
    elif not hit_p1 and not hit_p1r and not hit_p2:
        verdict, reason = "REFUTED", "no_ssti_signal"
    else:
        verdict, reason = "INCONCLUSIVE", "partial_or_not_replicated"
    rule = {
        "engine": engine,
        "prod1": prod1,
        "prod2": prod2,
        "literal_marker": literal_marker,
        "p1_payload": payload1,
        "p2_payload": payload2,
        "p1_repeat_payload": payload1,
        "literal_payload": literal_marker,
    }
    return _finish_summary(
        campaign, "ssti", args.url, method, args.param, verdict, reason,
        {
            "baseline_ratio": round(ratio, 4),
            "literal_reflected": literal_reflected,
            "p1": hit_p1,
            "p1_repeat": hit_p1r,
            "p2": hit_p2,
            "prod1": prod1,
            "prod2": prod2,
        },
        rule, observations, getattr(args, "out", None),
    )


def _timing_sequence(dose_reps: int) -> list[str]:
    sequence = ["ctrl"]
    for _index in range(max(2, min(4, dose_reps))):
        sequence.extend(["short", "ctrl", "long", "ctrl"])
    return sequence


def run_timing(args) -> tuple[dict, Path]:
    campaign = Path(args.campaign).resolve()
    method = str(getattr(args, "method", "GET") or "GET").upper()
    sleep_short = float(getattr(args, "sleep_short", 2.0))
    sleep_long = float(getattr(args, "sleep_long", 5.0))
    timeout = getattr(args, "timeout", None)
    if timeout is None:
        timeout = max(15.0, sleep_long * 3)
    timeout = float(timeout)
    dose_reps = int(getattr(args, "dose_reps", 3) or 3)
    sequence = _timing_sequence(dose_reps)
    observations: list[dict] = []
    for index, role in enumerate(sequence):
        if role == "ctrl":
            delay = "0"
        elif role == "short":
            delay = str(sleep_short)
        else:
            delay = str(sleep_long)
        payload = str(args.payload_template).format(delay=delay)
        observation, _body, _entry = _request_observation(
            campaign, "timing", role, f"{role}{index}", method, args.url,
            args.param, payload, timeout, getattr(args, "data_template", None),
        )
        observations.append(observation)
    samples = [
        (item["role"], float(item["elapsed_ms"]), int(item["status"]))
        for item in observations
    ]
    verdict, metrics = evaluate_timing(samples, sleep_short, sleep_long)
    reason = str(metrics.get("reason", ""))
    for item in observations:
        role = item["role"]
        if role == "ctrl":
            item["matched"] = False
        else:
            expected = sleep_short if role == "short" else sleep_long
            item["matched"] = (
                float(item["elapsed_ms"]) - metrics["ctrl_median_ms"]
                >= 0.65 * expected * 1000
            )
    rule = {
        "sleep_short": sleep_short,
        "sleep_long": sleep_long,
        "payload_template": str(args.payload_template),
        "dose_reps": dose_reps,
    }
    return _finish_summary(
        campaign, "timing", args.url, method, args.param, verdict, reason,
        metrics, rule, observations, getattr(args, "out", None),
    )


def run_lfi(args) -> tuple[dict, Path]:
    campaign = Path(args.campaign).resolve()
    method = str(getattr(args, "method", "GET") or "GET").upper()
    timeout = float(getattr(args, "timeout", 15) or 15)
    expect = str(args.expect_contains)
    observations: list[dict] = []
    bodies: dict[str, str] = {}
    roles = [
        ("baseline1", "baseline", args.baseline_value),
        ("proof1", "proof", args.value),
        ("baseline2", "baseline", args.baseline_value),
        ("proof2", "proof", args.value),
    ]
    for label, role, payload in roles:
        observation, body, _entry = _request_observation(
            campaign, "lfi", role, label, method, args.url, args.param,
            payload, timeout, getattr(args, "data_template", None),
        )
        observations.append(observation)
        bodies[label] = body
    matches = {}
    for observation in observations:
        label = observation["label"]
        cleaned = strip_reflections(
            bodies[label], [str(observation.get("sent_value", ""))]
        )
        matches[label] = _match_expect(cleaned, expect)
        observation["matched"] = matches[label]
    if (
        matches["proof1"]
        and matches["proof2"]
        and not matches["baseline1"]
        and not matches["baseline2"]
    ):
        verdict, reason = "CONFIRMED", "differential_read_confirmed"
    elif (matches["proof1"] or matches["proof2"]) and (
        matches["baseline1"] or matches["baseline2"]
    ):
        verdict, reason = "INCONCLUSIVE", "literal_present_in_baseline"
    elif not any(matches.values()):
        verdict, reason = "REFUTED", "no_differential_signal"
    else:
        verdict, reason = "INCONCLUSIVE", "partial_or_not_replicated"
    rule = {
        "expect_contains": expect,
        "value": args.value,
        "baseline_value": args.baseline_value,
    }
    metrics = {
        "baseline1": matches["baseline1"],
        "baseline2": matches["baseline2"],
        "proof1": matches["proof1"],
        "proof2": matches["proof2"],
    }
    return _finish_summary(
        campaign, "lfi", args.url, method, args.param, verdict, reason,
        metrics, rule, observations, getattr(args, "out", None),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proof_check.py")
    sub = parser.add_subparsers(dest="subcommand", required=True)
    ssti = sub.add_parser("ssti")
    ssti.add_argument("--campaign", default=".")
    ssti.add_argument("--url", required=True)
    ssti.add_argument("--param", required=True)
    ssti.add_argument("--method", default="GET")
    ssti.add_argument("--engine", choices=("jinja2", "twig", "freemarker", "generic_expr"), default="jinja2")
    ssti.add_argument("--data-template", default=None)
    ssti.add_argument("--timeout", type=float, default=15)
    ssti.add_argument("--out", default=None)
    timing = sub.add_parser("timing")
    timing.add_argument("--campaign", default=".")
    timing.add_argument("--url", required=True)
    timing.add_argument("--param", required=True)
    timing.add_argument("--method", default="GET")
    timing.add_argument("--payload-template", required=True)
    timing.add_argument("--sleep-short", type=float, default=2.0)
    timing.add_argument("--sleep-long", type=float, default=5.0)
    timing.add_argument("--timeout", type=float, default=None)
    timing.add_argument("--control-reps", type=int, default=4)
    timing.add_argument("--dose-reps", type=int, default=3)
    timing.add_argument("--data-template", default=None)
    timing.add_argument("--out", default=None)
    lfi = sub.add_parser("lfi")
    lfi.add_argument("--campaign", default=".")
    lfi.add_argument("--url", required=True)
    lfi.add_argument("--param", required=True)
    lfi.add_argument("--value", required=True)
    lfi.add_argument("--baseline-value", required=True)
    lfi.add_argument("--expect-contains", required=True)
    lfi.add_argument("--method", default="GET")
    lfi.add_argument("--data-template", default=None)
    lfi.add_argument("--timeout", type=float, default=15)
    lfi.add_argument("--out", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.subcommand == "ssti":
            summary, path = run_ssti(args)
        elif args.subcommand == "timing":
            if not (2 <= int(args.dose_reps) <= 4):
                print("ERROR: --dose-reps debe estar entre 2 y 4", file=sys.stderr)
                return 2
            summary, path = run_timing(args)
        else:
            summary, path = run_lfi(args)
    except ScopeBlocked as exc:
        print(
            json.dumps(
                {"verdict": "INCONCLUSIVE", "reason": "scope_blocked", "error": str(exc), "summary": ""},
                ensure_ascii=False,
            )
        )
        return 3
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "verdict": summary.get("verdict"),
                "reason": summary.get("reason"),
                "summary": str(path),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
