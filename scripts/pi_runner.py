#!/usr/bin/env python3
"""Run Pi in JSON event mode, streaming what the agent does to the terminal.

Usage (normally called by run.sh):
    pi_runner.py --cwd DIR --prompt-file F --log-file L --summary-file S \
        --raw-file R --timeout 900 -- pi --mode json [flags...]

The prompt is appended as the final positional argument. The wrapper:
  * streams thinking/text deltas and tool calls live to stdout,
  * saves the full JSONL event stream in --raw-file (private, for analysis),
  * counts tool executions, durations, errors, tokens and cost,
  * enforces a wall-clock deadline and an idle timeout (no active tools),
  * writes a human-readable log and a JSON summary for the loop.
"""
from __future__ import annotations

import argparse
import json
import os
import selectors
import signal
import subprocess
import sys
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


class EventTracker:
    """Accumulate Pi JSON events without tying them to the display logic."""

    def __init__(self) -> None:
        self.events = 0
        self.tool_calls = 0
        self.tool_errors = 0
        self.assistant_messages = 0
        self.active_tools = 0
        self.last_assistant_text = ""
        self.usage = {
            "input": 0,
            "output": 0,
            "cacheRead": 0,
            "cacheWrite": 0,
            "reasoning": 0,
            "cost": 0.0,
        }
        self.tool_stats: dict[str, dict] = {}
        self.raw_lines: list[str] = []

    def handle_event(self, ev: dict, now_wall: float) -> None:
        self.events += 1
        etype = ev.get("type")
        if etype == "tool_execution_start":
            self.tool_calls += 1
            self.active_tools += 1
            name = str(ev.get("toolName", "?"))
            self.tool_stats.setdefault(
                name, {"calls": 0, "seconds": 0.0, "errors": 0, "max_seconds": 0.0}
            )
            self.tool_stats[name]["calls"] += 1
        elif etype == "tool_execution_end":
            self.active_tools = max(0, self.active_tools - 1)
            name = str(ev.get("toolName", "?"))
            dur_ms = ev.get("durationMs")
            dur = float(dur_ms) / 1000.0 if isinstance(dur_ms, (int, float)) else 0.0
            stat = self.tool_stats.setdefault(
                name, {"calls": 0, "seconds": 0.0, "errors": 0, "max_seconds": 0.0}
            )
            stat["seconds"] += dur
            stat["max_seconds"] = max(stat["max_seconds"], dur)
            if ev.get("isError"):
                self.tool_errors += 1
                stat["errors"] += 1
        elif etype == "message_end":
            msg = ev.get("message") or {}
            if msg.get("role") != "assistant":
                return
            self.assistant_messages += 1
            if msg.get("stopReason") == "error" or msg.get("errorMessage"):
                self.raw_lines.append(
                    f"PI_ERROR: {msg.get('errorMessage') or 'stopReason=error'}"
                )
            content = msg.get("content") or []
            texts = [
                str(c.get("text", ""))
                for c in content
                if isinstance(c, dict) and c.get("type") == "text"
            ]
            final_text = "".join(texts).strip()
            if final_text:
                self.last_assistant_text = final_text
            u = msg.get("usage") or {}
            for key in ("input", "output", "cacheRead", "cacheWrite"):
                self.usage[key] += int(u.get(key) or 0)
            self.usage["reasoning"] += int(u.get("reasoning") or 0)
            cost = u.get("cost")
            if isinstance(cost, dict):
                self.usage["cost"] += float(cost.get("total") or 0)
            elif isinstance(cost, (int, float)):
                self.usage["cost"] += float(cost)

    def summary_fields(self) -> dict:
        return {
            "events": self.events,
            "tool_calls": self.tool_calls,
            "tool_errors": self.tool_errors,
            "assistant_messages": self.assistant_messages,
            "input_tokens": self.usage["input"],
            "output_tokens": self.usage["output"],
            "reasoning_tokens": int(self.usage["reasoning"]),
            "cache_read_tokens": self.usage["cacheRead"],
            "cache_write_tokens": self.usage["cacheWrite"],
            "total_tokens": (
                self.usage["input"]
                + self.usage["output"]
                + self.usage["cacheRead"]
                + self.usage["cacheWrite"]
            ),
            "cost_usd": round(self.usage["cost"], 6),
            "tool_stats": self.tool_stats,
            "raw_tail": "\n".join(self.raw_lines[-20:])[:4000],
        }


def terminate_process_group(proc: subprocess.Popen, grace_seconds: float = 5.0) -> None:
    """SIGKILL the process group led by ``proc`` and wait briefly for it."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--prompt-file", required=True)
    ap.add_argument("--log-file", required=True)
    ap.add_argument("--summary-file", required=True)
    ap.add_argument("--raw-file")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--idle-timeout", type=int, default=None)
    ap.add_argument("pi_args", nargs=argparse.REMAINDER)
    args = ap.parse_args()

    pi_args = list(args.pi_args or [])
    if pi_args and pi_args[0] == "--":
        pi_args = pi_args[1:]
    prompt = Path(args.prompt_file).read_text(encoding="utf-8")
    command = pi_args + [prompt]
    tool_output_chars = int(os.environ.get("PI_TOOL_OUTPUT_CHARS", "400") or "0")

    if args.idle_timeout is None:
        try:
            raw_idle = int(os.environ.get("TALOS_LLM_IDLE_TIMEOUT", "0") or "0")
        except ValueError:
            raw_idle = 0
        idle_timeout = raw_idle
    else:
        idle_timeout = args.idle_timeout
    idle_timeout = max(0, int(idle_timeout))

    use_color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    if os.environ.get("PI_COLOR") == "1":
        use_color = True
    elif os.environ.get("PI_COLOR") == "0":
        use_color = False

    started_wall = time.time()
    started_mono = time.monotonic()
    timed_out = False
    stalled = False
    tracker = EventTracker()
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

    def handle_line(line: str) -> None:
        nonlocal msg_had_text_delta, msg_had_thinking
        if not line.strip():
            return
        if raw_handle is not None:
            raw_handle.write(line if line.endswith("\n") else line + "\n")
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            tracker.raw_lines.append(line.rstrip("\n"))
            out(line.rstrip("\n"), YELLOW)
            return
        if not isinstance(ev, dict):
            return
        tracker.handle_event(ev, time.time())
        etype = ev.get("type")

        if etype == "tool_execution_start":
            name = str(ev.get("toolName", "?"))
            out(f"[tool] {name}: {_short(ev.get('args', {}))}", CYAN)
        elif etype == "tool_execution_end":
            name = str(ev.get("toolName", "?"))
            dur_ms = ev.get("durationMs")
            dur = float(dur_ms) / 1000.0 if isinstance(dur_ms, (int, float)) else None
            if ev.get("isError"):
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
                if msg.get("stopReason") == "error" or msg.get("errorMessage"):
                    err = msg.get("errorMessage") or "stopReason=error"
                    out(f"[pi-error] {err}", RED)
                flush_stream()
                content = msg.get("content") or []
                texts = [
                    str(c.get("text", ""))
                    for c in content
                    if isinstance(c, dict) and c.get("type") == "text"
                ]
                final_text = "".join(texts).strip()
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
        elif etype in {"error", "auto_retry_start", "auto_retry_end"}:
            out(f"[event:{etype}] {_short(ev)}", YELLOW)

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
            bufsize=0,
            start_new_session=True,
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
                    "stalled": False,
                    "events": 0,
                    "tool_calls": 0,
                    "tool_errors": 0,
                    "assistant_messages": 0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "reasoning_tokens": 0,
                    "cache_read_tokens": 0,
                    "cache_write_tokens": 0,
                    "total_tokens": 0,
                    "cost_usd": 0,
                    "seconds": 0,
                    "mono_seconds": 0.0,
                    "tool_stats": {},
                    "raw_file": args.raw_file or "",
                    "raw_tail": "",
                    "final_text": "",
                    "error": str(exc),
                }
            ),
            encoding="utf-8",
        )
        print(f"error al ejecutar pi: {exc}", flush=True)
        return 0

    selector = selectors.DefaultSelector()
    selector.register(proc.stdout, selectors.EVENT_READ)
    last_event_wall = started_wall
    buf = bytearray()
    try:
        while True:
            now_wall = time.time()
            wall_deadline_reached = (now_wall - started_wall) >= args.timeout
            idle_reached = (
                idle_timeout > 0
                and tracker.active_tools == 0
                and (now_wall - last_event_wall) >= idle_timeout
            )
            if wall_deadline_reached or idle_reached:
                timed_out = True
                stalled = bool(idle_reached and not wall_deadline_reached)
                terminate_process_group(proc)
                break
            if (
                proc.poll() is not None
                and tracker.active_tools == 0
                and (now_wall - last_event_wall) >= 2.0
            ):
                break
            ready = selector.select(timeout=1.0)
            if not ready:
                continue
            try:
                chunk = os.read(proc.stdout.fileno(), 65536)
            except OSError:
                chunk = b""
            if not chunk:
                if buf:
                    handle_line(buf.decode("utf-8", errors="replace"))
                    buf.clear()
                break
            buf.extend(chunk)
            while True:
                newline = buf.find(b"\n")
                if newline < 0:
                    break
                raw_line = bytes(buf[:newline])
                del buf[: newline + 1]
                last_event_wall = time.time()
                handle_line(raw_line.decode("utf-8", errors="replace"))
    finally:
        selector.close()
        try:
            if proc.stdout and not proc.stdout.closed:
                proc.stdout.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            terminate_process_group(proc)
        if raw_handle:
            raw_handle.close()

    seconds = round(time.time() - started_wall, 1)
    mono_seconds = round(time.monotonic() - started_mono, 1)
    rc = 124 if timed_out else (proc.returncode if proc.returncode is not None else 1)
    flush_stream()
    header = (
        f"[pi_runner] rc={rc} timed_out={timed_out} "
        f"tool_calls={tracker.tool_calls} seconds={seconds:.0f}"
    )
    if stalled:
        header += " stalled=True"
    Path(args.log_file).write_text("\n".join([header] + log_lines) + "\n", encoding="utf-8")

    summary = tracker.summary_fields()
    summary.update(
        {
            "rc": rc,
            "timed_out": timed_out,
            "stalled": stalled,
            "seconds": seconds,
            "mono_seconds": mono_seconds,
            "raw_file": args.raw_file or "",
            "final_text": tracker.last_assistant_text,
        }
    )
    Path(args.summary_file).write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
