#!/usr/bin/env python3
"""Run Pi in JSON event mode, streaming what the agent does to the terminal.

Usage (normally called by run.sh):
    pi_runner.py --cwd DIR --prompt-file F --log-file L --summary-file S \
        --raw-file R --timeout 900 -- pi --mode json [flags...]

The prompt is appended as the final positional argument. The wrapper:
  * streams thinking/text deltas and tool calls live to stdout,
  * saves the full JSONL event stream in --raw-file (private, for analysis),
  * counts tool executions, durations, errors, tokens and cost,
  * writes a human-readable log and a JSON summary for the loop.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

RESET = "\033[0m"
CYAN = "\033[36m"
GREEN = "\033[32m"
RED = "\033[1;31m"
YELLOW = "\033[1;33m"
THINK = "\033[2;36m"


def _short(value, limit: int = 240) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _result_text(result) -> str:
    if not isinstance(result, dict):
        return ""
    content = result.get("content")
    texts: list[str] = []
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                texts.append(str(block.get("text", "")))
    return " ".join(" ".join(texts).split())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--prompt-file", required=True)
    ap.add_argument("--log-file", required=True)
    ap.add_argument("--summary-file", required=True)
    ap.add_argument("--raw-file")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("pi_args", nargs=argparse.REMAINDER)
    args = ap.parse_args()

    pi_args = list(args.pi_args or [])
    if pi_args and pi_args[0] == "--":
        pi_args = pi_args[1:]
    prompt = Path(args.prompt_file).read_text(encoding="utf-8")
    command = pi_args + [prompt]
    tool_output_chars = int(os.environ.get("PI_TOOL_OUTPUT_CHARS", "400") or "0")

    use_color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    if os.environ.get("PI_COLOR") == "1":
        use_color = True
    elif os.environ.get("PI_COLOR") == "0":
        use_color = False

    started = time.monotonic()
    timed_out = False
    events = 0
    tool_calls = 0
    tool_errors = 0
    assistant_messages = 0
    last_assistant_text = ""
    usage = {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "cost": 0.0}
    tool_stats: dict[str, dict] = {}
    raw_lines: list[str] = []
    log_lines: list[str] = []
    stream_buf: list[str] = []
    stream_prefix: str | None = None
    stream_kind: str | None = None
    stream_color = ""
    msg_had_text_delta = False
    msg_had_thinking = False

    def out(text: str, color: str = "") -> None:
        if use_color and color:
            print(f"{color}{text}{RESET}", flush=True)
        else:
            print(text, flush=True)
        log_lines.append(text)

    def flush_stream() -> None:
        nonlocal stream_buf, stream_prefix, stream_kind, stream_color
        if not stream_buf:
            return
        body = "".join(stream_buf).rstrip()
        if body:
            log_lines.append((stream_prefix or "") + body)
        if use_color and stream_color:
            sys.stdout.write(RESET)
        sys.stdout.write("\n")
        sys.stdout.flush()
        stream_buf = []
        stream_prefix = None
        stream_kind = None
        stream_color = ""

    def write_delta(kind: str, prefix: str, color: str, text: str) -> None:
        nonlocal stream_prefix, stream_kind, stream_color
        if not text:
            return
        if stream_kind != kind:
            flush_stream()
            stream_kind = kind
            stream_prefix = prefix
            stream_color = color
            if use_color and color:
                sys.stdout.write(color)
            sys.stdout.write(prefix)
        sys.stdout.write(text)
        sys.stdout.flush()
        stream_buf.append(text)

    raw_handle = None
    if args.raw_file:
        Path(args.raw_file).parent.mkdir(parents=True, exist_ok=True)
        raw_handle = open(args.raw_file, "w", encoding="utf-8")

    try:
        proc = subprocess.Popen(
            command,
            cwd=args.cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        if raw_handle:
            raw_handle.close()
        Path(args.log_file).write_text(f"error al ejecutar pi: {exc}\n", encoding="utf-8")
        Path(args.summary_file).write_text(
            json.dumps(
                {
                    "rc": 127,
                    "timed_out": False,
                    "tool_calls": 0,
                    "seconds": 0,
                    "error": str(exc),
                    "raw_tail": "",
                }
            ),
            encoding="utf-8",
        )
        print(f"error al ejecutar pi: {exc}", flush=True)
        return 0

    def on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            proc.kill()
        except ProcessLookupError:
            pass

    timer = threading.Timer(args.timeout, on_timeout)
    timer.daemon = True
    timer.start()

    try:
        for line in proc.stdout or []:
            if not line.strip():
                continue
            if raw_handle:
                raw_handle.write(line if line.endswith("\n") else line + "\n")
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                raw_lines.append(line.rstrip("\n"))
                out(line.rstrip("\n"), YELLOW)
                continue
            if not isinstance(ev, dict):
                continue
            events += 1
            etype = ev.get("type")

            if etype == "tool_execution_start":
                tool_calls += 1
                name = str(ev.get("toolName", "?"))
                tool_stats.setdefault(name, {"calls": 0, "seconds": 0.0, "errors": 0, "max_seconds": 0.0})
                tool_stats[name]["calls"] += 1
                out(f"[tool] {name}: {_short(ev.get('args', {}))}", CYAN)

            elif etype == "tool_execution_end":
                name = str(ev.get("toolName", "?"))
                dur_ms = ev.get("durationMs")
                dur = float(dur_ms) / 1000.0 if isinstance(dur_ms, (int, float)) else None
                stat = tool_stats.setdefault(name, {"calls": 0, "seconds": 0.0, "errors": 0, "max_seconds": 0.0})
                if dur is not None:
                    stat["seconds"] += dur
                    stat["max_seconds"] = max(stat["max_seconds"], dur)
                if ev.get("isError"):
                    tool_errors += 1
                    stat["errors"] += 1
                    out(f"[tool-error] {name}" + (f" ({dur:.1f}s)" if dur is not None else ""), RED)
                snippet = _result_text(ev.get("result"))
                if snippet and tool_output_chars > 0:
                    limit = tool_output_chars
                    prefix = f"[result {name}" + (f" {dur:.1f}s" if dur is not None else "") + "]"
                    out(f"{prefix} {_short(snippet, limit)}", GREEN)

            elif etype == "message_start":
                msg = ev.get("message") or {}
                if msg.get("role") == "assistant":
                    flush_stream()
                    msg_had_text_delta = False
                    msg_had_thinking = False

            elif etype == "message_update":
                partial = ev.get("assistantMessageEvent") or {}
                ptype = partial.get("type")
                if ptype == "thinking_delta":
                    msg_had_thinking = True
                    write_delta("thinking", "[thinking] ", THINK, str(partial.get("delta", "")))
                elif ptype == "thinking_end":
                    flush_stream()
                elif ptype == "text_delta":
                    msg_had_text_delta = True
                    write_delta("text", "", "", str(partial.get("delta", "")))
                elif ptype == "text_end":
                    flush_stream()

            elif etype == "message_end":
                msg = ev.get("message") or {}
                if msg.get("role") == "assistant":
                    assistant_messages += 1
                    if msg.get("stopReason") == "error" or msg.get("errorMessage"):
                        err = msg.get("errorMessage") or "stopReason=error"
                        raw_lines.append(f"PI_ERROR: {err}")
                        out(f"[pi-error] {err}", RED)
                    flush_stream()
                    content = msg.get("content") or []
                    texts = [
                        str(c.get("text", ""))
                        for c in content
                        if isinstance(c, dict) and c.get("type") == "text"
                    ]
                    final_text = "".join(texts).strip()
                    if final_text:
                        last_assistant_text = final_text
                    if final_text and not msg_had_text_delta:
                        out(final_text)
                    thinking_texts = [
                        str(c.get("thinking", "") or c.get("text", ""))
                        for c in content
                        if isinstance(c, dict) and c.get("type") == "thinking"
                    ]
                    final_thinking = "".join(thinking_texts).strip()
                    if final_thinking and not msg_had_thinking:
                        out(f"[thinking] {final_thinking}", THINK)
                    u = msg.get("usage") or {}
                    for key in ("input", "output", "cacheRead", "cacheWrite"):
                        usage[key] += int(u.get(key) or 0)
                    cost = u.get("cost")
                    if isinstance(cost, dict):
                        usage["cost"] += float(cost.get("total") or 0)
                    elif isinstance(cost, (int, float)):
                        usage["cost"] += float(cost)

            elif etype in {"error", "auto_retry_start", "auto_retry_end"}:
                out(f"[event:{etype}] {_short(ev)}", YELLOW)
    finally:
        timer.cancel()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        if raw_handle:
            raw_handle.close()

    rc = 124 if timed_out else (proc.returncode if proc.returncode is not None else 1)
    seconds = time.monotonic() - started
    flush_stream()
    header = f"[pi_runner] rc={rc} timed_out={timed_out} tool_calls={tool_calls} seconds={seconds:.0f}"
    Path(args.log_file).write_text("\n".join([header] + log_lines) + "\n", encoding="utf-8")

    summary = {
        "rc": rc,
        "timed_out": timed_out,
        "events": events,
        "tool_calls": tool_calls,
        "tool_errors": tool_errors,
        "assistant_messages": assistant_messages,
        "input_tokens": usage["input"],
        "output_tokens": usage["output"],
        "cache_read_tokens": usage["cacheRead"],
        "cache_write_tokens": usage["cacheWrite"],
        "total_tokens": usage["input"] + usage["output"] + usage["cacheRead"] + usage["cacheWrite"],
        "cost_usd": round(usage["cost"], 6),
        "seconds": round(seconds, 1),
        "tool_stats": tool_stats,
        "raw_file": args.raw_file or "",
        "raw_tail": "\n".join(raw_lines[-20:])[:4000],
        "final_text": last_assistant_text,
    }
    Path(args.summary_file).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
