#!/usr/bin/env python3
"""Clean-room retest of a PoC script with a negative control (no LLM)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import write_text_atomic  # noqa: E402

ALLOWED_SUFFIXES = {"", ".txt", ".json", ".log", ".html", ".out"}


def _invalid(reason: str, campaign: Path | None = None, spec_rel: str = "") -> dict:
    result = {
        "verdict": "invalid_spec",
        "detail": reason,
        "positive_ok": False,
        "control_cleared": False,
        "positive_rc": 1,
        "control_rc": 1,
        "script_sha256": "",
        "spec": spec_rel,
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    if campaign is not None:
        _record(campaign, result)
    return result


def _record(campaign: Path, result: dict) -> None:
    logs = Path(campaign) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_text_atomic(logs / "clean-room-ultimo.json", payload.decode("utf-8"))
    with (logs / "clean-room.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(result, ensure_ascii=False) + "\n")


def _read_edges(path: Path, edge: int = 2 * 1024 * 1024) -> str:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size <= edge * 2:
                data = handle.read()
            else:
                head = handle.read(edge)
                handle.seek(max(0, size - edge))
                tail = handle.read(edge)
                data = head + b"\n" + tail
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


def _run_once(
    script: Path, arg_list: list[str], py_bin: str, timeout_s: float
) -> dict:
    with tempfile.TemporaryDirectory(prefix="talos-cr-") as temp_name:
        tmp = Path(temp_name)
        probe = tmp / "probe.py"
        shutil.copy2(script, probe)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(tmp),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TMPDIR": str(tmp),
        }
        stdout_path = tmp / "stdout.bin"
        stderr_path = tmp / "stderr.bin"
        timed_out = False
        rc = 1
        with open(stdout_path, "wb") as out_handle, open(
            stderr_path, "wb"
        ) as err_handle:
            try:
                proc = subprocess.Popen(
                    [py_bin, "-I", str(probe), *arg_list],
                    cwd=str(tmp),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=out_handle,
                    stderr=err_handle,
                    start_new_session=True,
                )
            except OSError:
                return {"rc": 127, "timed_out": False, "text": "", "bytes_out": 0}
            try:
                rc = proc.wait(timeout=float(timeout_s))
            except subprocess.TimeoutExpired:
                timed_out = True
                rc = 124
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        texts = [_read_edges(stdout_path), _read_edges(stderr_path)]
        bytes_out = 0
        for path in sorted(tmp.iterdir()):
            if path.name in {"stdout.bin", "stderr.bin", "probe.py"}:
                continue
            try:
                if not path.is_file() or path.stat().st_size > 1024 * 1024:
                    continue
                if path.suffix.lower() not in ALLOWED_SUFFIXES:
                    continue
                if bytes_out >= 2 * 1024 * 1024:
                    break
                data = path.read_bytes()[: 2 * 1024 * 1024 - bytes_out]
                bytes_out += len(data)
                texts.append(data.decode("utf-8", errors="replace"))
            except OSError:
                continue
        for path in (stdout_path, stderr_path):
            try:
                bytes_out += path.stat().st_size
            except OSError:
                pass
        return {
            "rc": rc,
            "timed_out": timed_out,
            "text": "\n".join(texts),
            "bytes_out": bytes_out,
        }


def _valid_match(pattern: re.Pattern, text: str, args: list[str]):
    joined = " ".join(str(item) for item in args)
    for match in pattern.finditer(text):
        value = match.group(0)
        if value and value not in joined:
            return match
    return None


def _any_match(pattern: re.Pattern, text: str):
    return pattern.search(text)


def run_spec(campaign: Path, spec_path: Path) -> dict:
    campaign = Path(campaign).resolve()
    spec_path = Path(spec_path)
    try:
        resolved_spec = spec_path.resolve()
        spec_rel = str(resolved_spec.relative_to(campaign))
    except (OSError, ValueError):
        return _invalid("spec fuera de la campaña")
    if not resolved_spec.is_file():
        return _invalid("spec inexistente", campaign, spec_rel)
    try:
        spec = json.loads(resolved_spec.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _invalid(f"spec ilegible: {exc}", campaign, spec_rel)
    if not isinstance(spec, dict):
        return _invalid("spec no es objeto", campaign, spec_rel)
    script_raw = spec.get("script")
    if not isinstance(script_raw, str) or not script_raw.strip():
        return _invalid("script inválido", campaign, spec_rel)
    script_path = Path(script_raw)
    if not script_path.is_absolute():
        script_path = campaign / script_path
    try:
        script_resolved = script_path.resolve()
        script_resolved.relative_to(campaign)
    except (OSError, ValueError):
        return _invalid("script fuera de la campaña", campaign, spec_rel)
    if (
        script_resolved.suffix.lower() != ".py"
        or not script_resolved.is_file()
        or script_path.is_symlink()
    ):
        return _invalid("script debe ser un .py regular dentro de la campaña", campaign, spec_rel)
    args = spec.get("args")
    control_args = spec.get("control_args")
    if not isinstance(args, list) or not isinstance(control_args, list):
        return _invalid("args/control_args deben ser listas", campaign, spec_rel)
    if len(args) > 20 or len(control_args) > 20 or len(args) != len(control_args):
        return _invalid("args/control_args longitud inválida", campaign, spec_rel)
    if any(not isinstance(item, str) or len(item) > 500 for item in args + control_args):
        return _invalid("argumentos inválidos", campaign, spec_rel)
    if args == control_args:
        return _invalid("control_args debe diferir de args", campaign, spec_rel)
    expect_text = spec.get("expect_regex")
    if (
        not isinstance(expect_text, str)
        or len(expect_text) < 4
        or len(expect_text) > 300
    ):
        return _invalid("expect_regex longitud inválida", campaign, spec_rel)
    try:
        pattern = re.compile(expect_text)
    except re.error as exc:
        return _invalid(f"expect_regex inválida: {exc}", campaign, spec_rel)
    timeout_s = spec.get("timeout_s", 60)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        return _invalid("timeout_s inválido", campaign, spec_rel)
    timeout_s = float(timeout_s)
    if not (3 <= timeout_s <= 300):
        return _invalid("timeout_s fuera de rango", campaign, spec_rel)
    py_bin = sys.executable
    if spec.get("python") is not None:
        candidate = spec.get("python")
        if not isinstance(candidate, str) or not candidate.strip():
            return _invalid("python inválido", campaign, spec_rel)
        if not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
            return _invalid("python no existe o no es ejecutable", campaign, spec_rel)
        py_bin = candidate
    try:
        script_bytes = script_resolved.read_bytes()
    except OSError as exc:
        return _invalid(f"script ilegible: {exc}", campaign, spec_rel)
    script_sha = hashlib.sha256(script_bytes).hexdigest()
    positive = _run_once(script_resolved, args, py_bin, timeout_s)
    control = _run_once(script_resolved, control_args, py_bin, timeout_s)
    try:
        after_sha = hashlib.sha256(script_resolved.read_bytes()).hexdigest()
    except OSError:
        after_sha = ""
    if after_sha != script_sha:
        result = {
            "verdict": "not_reproduced",
            "detail": "script_modificado_durante_retest",
            "positive_ok": False,
            "control_cleared": False,
            "positive_rc": positive["rc"],
            "control_rc": control["rc"],
            "script_sha256": script_sha,
            "spec": spec_rel,
            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        }
        _record(campaign, result)
        return result
    pos_match = _valid_match(pattern, positive["text"], args)
    echo_only = (
        pos_match is None
        and _any_match(pattern, positive["text"]) is not None
    )
    positive_ok = (
        positive["rc"] == 0
        and not positive["timed_out"]
        and pos_match is not None
    )
    ctrl_match = _valid_match(pattern, control["text"], control_args)
    control_has_evidence = (
        control["rc"] == 0 and not control["timed_out"] and ctrl_match is not None
    )
    control_cleared = not control_has_evidence
    if positive_ok and control_cleared:
        verdict, detail = "reproduced", "ok"
    elif not positive_ok and echo_only:
        verdict, detail = "not_reproduced", "match_solo_echo_de_args"
    elif positive_ok and not control_cleared:
        verdict, detail = "not_reproduced", "control_negativo_reprodujo_efecto"
    else:
        verdict, detail = "not_reproduced", "positivo_no_reprodujo"
    result = {
        "verdict": verdict,
        "detail": detail,
        "positive_ok": positive_ok,
        "control_cleared": control_cleared,
        "positive_rc": positive["rc"],
        "control_rc": control["rc"],
        "positive_timed_out": positive["timed_out"],
        "control_timed_out": control["timed_out"],
        "script_sha256": script_sha,
        "spec": spec_rel,
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    _record(campaign, result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="clean_room.py")
    sub = parser.add_subparsers(dest="command", required=True)
    run_parser = sub.add_parser("run")
    run_parser.add_argument("campaign")
    run_parser.add_argument("spec_file")
    args = parser.parse_args(argv)
    result = run_spec(Path(args.campaign), Path(args.spec_file))
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("verdict") == "reproduced" else 1


if __name__ == "__main__":
    raise SystemExit(main())
