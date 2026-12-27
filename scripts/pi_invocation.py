#!/usr/bin/env python3
"""Reusable Pi invocation (exact build_pi_args replica plus run helper)."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import uuid
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from classify_pi_result import classify  # noqa: E402


def build_pi_argv(
    provider: str,
    model: str,
    thinking: str,
    system_prompt_text: str,
    tools: str = "bash,read,write,edit",
    pi_bin: str = "pi",
    extension_path: str | Path | None = None,
) -> list[str]:
    if extension_path is None:
        extension = (
            Path(__file__).resolve().parent.parent
            / "framework"
            / "extensions"
            / "bash-guard.ts"
        )
    else:
        extension = Path(extension_path)
    return [
        str(pi_bin),
        "--mode",
        "json",
        "--no-session",
        "--no-context-files",
        "--no-extensions",
        "--no-mcp",
        "--no-skills",
        "--extension",
        str(extension),
        "--tools",
        str(tools),
        "--provider",
        str(provider),
        "--model",
        str(model),
        "--thinking",
        str(thinking),
        "--system-prompt",
        str(system_prompt_text),
    ]


def run_pi_once(
    campaign: Path,
    prompt_text: str,
    provider: str,
    model: str,
    thinking: str,
    system_prompt_text: str,
    *,
    tools: str = "read",
    timeout: int = 900,
    idle_timeout: int = 0,
    log_prefix: str = "role",
    pi_bin: str | None = None,
) -> dict:
    campaign = Path(campaign).resolve()
    logs = campaign / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
    prompt_path = logs / f"{log_prefix}-{stamp}.prompt.md"
    out_log = logs / f"{log_prefix}-{stamp}.log"
    raw_file = logs / f"pi-{stamp}-{log_prefix}.jsonl"
    summary_path = logs / f"{log_prefix}-summary-{stamp}.json"
    prompt_path.write_text(str(prompt_text), encoding="utf-8")
    pi_runner = Path(__file__).resolve().parent / "pi_runner.py"
    argv = [
        sys.executable,
        str(pi_runner),
        "--cwd",
        str(campaign),
        "--prompt-file",
        str(prompt_path),
        "--log-file",
        str(out_log),
        "--summary-file",
        str(summary_path),
        "--raw-file",
        str(raw_file),
        "--timeout",
        str(timeout),
    ]
    if idle_timeout and idle_timeout > 0:
        argv += ["--idle-timeout", str(idle_timeout)]
    argv += ["--"] + build_pi_argv(
        provider,
        model,
        thinking,
        system_prompt_text,
        tools=tools,
        pi_bin=pi_bin or os.environ.get("PI_BIN", "pi"),
    )
    with open(out_log, "wb") as out_handle:
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(campaign),
                stdin=subprocess.DEVNULL,
                stdout=out_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except OSError:
            summary = {}
            return {
                "summary": summary,
                "summary_path": str(summary_path),
                "raw_file": str(raw_file),
                "out_log": str(out_log),
                "reason": "PI_ERROR",
                "final_text": "",
                "rc": 1,
            }
        try:
            proc.communicate(timeout=timeout + 90)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                pass
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        if not isinstance(summary, dict):
            summary = {}
    except (OSError, ValueError):
        summary = {}
    try:
        raw_tail = raw_file.read_text(encoding="utf-8", errors="replace")[-8000:]
    except OSError:
        raw_tail = ""
    reason = classify(summary, raw_tail)
    return {
        "summary": summary,
        "summary_path": str(summary_path),
        "raw_file": str(raw_file),
        "out_log": str(out_log),
        "reason": reason,
        "final_text": str(summary.get("final_text", "") or ""),
        "rc": summary.get("rc", 1),
    }
