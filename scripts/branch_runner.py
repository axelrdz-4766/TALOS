#!/usr/bin/env python3
"""Run isolated branch Pi sessions with tagged-process reaping."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))
import branch_packet  # noqa: E402
import campaign_budget  # noqa: E402
import pi_invocation  # noqa: E402
from campaign_lib import read_table, write_text_atomic  # noqa: E402
from classify_pi_result import classify  # noqa: E402

BRANCH_TAG_ENV = "TALOS_BRANCH_ID"


def find_tagged_pids(tag_name: str, tag_value: str) -> list[int]:
    proc = Path("/proc")
    if not proc.is_dir():
        return []
    needle = f"{tag_name}={tag_value}".encode("utf-8")
    pids: list[int] = []
    own = os.getpid()
    parent = os.getppid()
    try:
        entries = list(proc.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in {own, parent}:
            continue
        try:
            raw = (entry / "environ").read_bytes()
        except (OSError, PermissionError):
            continue
        if needle in raw.split(b"\x00"):
            pids.append(pid)
    return sorted(set(pids))


def reap_tagged_processes(tag_value: str, grace_s: float = 1.5) -> list[int]:
    if not sys.platform.startswith("linux") or not Path("/proc").is_dir():
        return []
    pids = find_tagged_pids(BRANCH_TAG_ENV, tag_value)
    if not pids:
        return []
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            continue
    deadline = time.monotonic() + max(0.0, float(grace_s))
    while time.monotonic() < deadline:
        if not find_tagged_pids(BRANCH_TAG_ENV, tag_value):
            return pids
        time.sleep(0.1)
    survivors = find_tagged_pids(BRANCH_TAG_ENV, tag_value)
    for pid in survivors:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            continue
    end = time.monotonic() + 1.5
    while time.monotonic() < end and find_tagged_pids(BRANCH_TAG_ENV, tag_value):
        time.sleep(0.1)
    return pids


def _count_rows(path: Path, column: str, value: str) -> int:
    try:
        header, rows = read_table(path)
    except Exception:
        return 0
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    wanted = index.get(column.lower())
    if wanted is None:
        return 0
    return sum(
        1
        for row in rows
        if wanted < len(row) and str(row[wanted]).strip().upper() == value.upper()
    )


def _closed_intents(path: Path) -> int:
    try:
        header, rows = read_table(path)
    except Exception:
        return 0
    index = {str(name).strip().lower(): i for i, name in enumerate(header)}
    wanted = index.get("estado")
    if wanted is None:
        return 0
    return sum(
        1
        for row in rows
        if wanted < len(row) and str(row[wanted]).strip().upper() in {"DONE", "DROPPED"}
    )


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def run_branch(
    branch_dir: Path,
    canonical: Path,
    batch_id: str,
    branch_id: str,
    hyp: dict,
    *,
    pi_bin: str,
    provider: str,
    model: str,
    thinking: str,
    timeout_s: int,
    idle_timeout_s: int,
    max_tool_calls: int,
) -> dict:
    branch_dir = Path(branch_dir)
    canonical = Path(canonical)
    branch_tag = f"{batch_id}-{branch_id}"
    target_path = branch_dir / "TARGET.md"
    try:
        target_sha_before = hashlib.sha256(target_path.read_bytes()).hexdigest()
    except OSError:
        target_sha_before = ""
    raw_file = branch_dir / f"pi-raw-{batch_id}-{branch_id}.jsonl"
    summary_file = branch_dir / "summary.json"
    out_log = branch_dir / "console.log"
    result: dict = {}
    reaped: list[int] = []
    try:
        base_env = {
            key: value
            for key, value in os.environ.items()
            if key not in {BRANCH_TAG_ENV, "TALOS_EXTRA_READ_ROOTS", "TALOS_QUARANTINE_FILE"}
        }
        benv = dict(base_env)
        benv.update(
            {
                BRANCH_TAG_ENV: branch_tag,
                "TALOS_ROOT": str(REPO_ROOT),
                "TALOS_EXTRA_READ_ROOTS": str((canonical / "notes").resolve()),
                "TALOS_QUARANTINE_FILE": str(
                    (canonical / "logs" / "quarantine.json").resolve()
                ),
                "TALOS_MAX_TOOL_CALLS": str(int(max_tool_calls)),
                "TALOS_TOOL_WARN_AT": str(max(1, int(max_tool_calls * 0.75))),
                "TALOS_CAMPAIGN_ROOT": str(canonical.resolve()),
            }
        )
        agent_path = canonical / "AGENT.md"
        if not agent_path.is_file():
            agent_path = REPO_ROOT / "framework" / "AGENT.md"
        system_prompt = agent_path.read_text(encoding="utf-8")
        pi_argv = pi_invocation.build_pi_argv(
            provider,
            model,
            thinking,
            system_prompt,
            tools="bash,read,write,edit",
            pi_bin=pi_bin,
            extension_path=REPO_ROOT / "framework" / "extensions" / "bash-guard.ts",
        )
        prompt_file = branch_dir / "PROMPT.md"
        cmd = [
            sys.executable,
            str(REPO_ROOT / "scripts" / "pi_runner.py"),
            "--cwd",
            str(branch_dir),
            "--prompt-file",
            str(prompt_file),
            "--log-file",
            str(out_log),
            "--summary-file",
            str(summary_file),
            "--raw-file",
            str(raw_file),
            "--timeout",
            str(int(timeout_s)),
        ]
        if idle_timeout_s and idle_timeout_s > 0:
            cmd += ["--idle-timeout", str(int(idle_timeout_s))]
        cmd += ["--"] + pi_argv
        stdout_path = branch_dir / "runner-stdout.log"
        stderr_path = branch_dir / "runner-stderr.log"
        hard_timed_out = False
        with open(stdout_path, "wb") as out_handle, open(
            stderr_path, "wb"
        ) as err_handle:
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(branch_dir),
                    env=benv,
                    stdin=subprocess.DEVNULL,
                    stdout=out_handle,
                    stderr=err_handle,
                    start_new_session=True,
                )
            finally:
                out_handle.close()
                err_handle.close()
            try:
                proc.wait(timeout=float(timeout_s) + 60)
            except subprocess.TimeoutExpired:
                hard_timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    pass
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        summary = _read_json(summary_file)
        try:
            raw_tail = raw_file.read_text(encoding="utf-8", errors="replace")[-8000:]
        except OSError:
            raw_tail = ""
        reason = classify(summary, raw_tail)
        try:
            target_sha_after = hashlib.sha256(target_path.read_bytes()).hexdigest()
        except OSError:
            target_sha_after = ""
        verified_count = _count_rows(branch_dir / "FACTS.md", "tag", "VERIFIED")
        open_intents = _count_rows(branch_dir / "INTENTS.md", "estado", "OPEN")
        closed_intents = _closed_intents(branch_dir / "INTENTS.md")
        result = {
            "branch_id": branch_id,
            "batch_id": batch_id,
            "hyp_id": hyp.get("id", ""),
            "hyp": hyp,
            "branch_dir": str(branch_dir),
            "rc": summary.get("rc", 1),
            "reason": reason,
            "timed_out": bool(summary.get("timed_out") or hard_timed_out),
            "verified_count": verified_count,
            "open_intents": open_intents,
            "closed_intents": closed_intents,
            "scope_tampered": target_sha_after != target_sha_before,
            "raw_file": str(raw_file),
            "summary_file": str(summary_file),
            "provider": provider,
            "model": model,
            "finished": True,
            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        }
    except Exception as exc:  # noqa: BLE001
        result = {
            "branch_id": branch_id,
            "batch_id": batch_id,
            "hyp_id": hyp.get("id", ""),
            "hyp": hyp,
            "branch_dir": str(branch_dir),
            "rc": 1,
            "reason": "BRANCH_ERROR",
            "timed_out": False,
            "verified_count": 0,
            "open_intents": 0,
            "closed_intents": 0,
            "scope_tampered": False,
            "raw_file": str(raw_file),
            "summary_file": str(summary_file),
            "provider": provider,
            "model": model,
            "finished": False,
            "error": str(exc),
            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        }
    finally:
        reaped = reap_tagged_processes(branch_tag, grace_s=1.5)
    result["reaped_pids_count"] = len(reaped)
    try:
        write_text_atomic(
            branch_dir / "branch-result.json",
            json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        )
    except OSError:
        pass
    return result


def run_batch(
    canonical: Path,
    hyps: list[dict],
    *,
    parallel: int,
    timeout_s: int,
    idle_timeout_s: int = 0,
    max_tool_calls: int = 28,
    provider: str | None = None,
    model: str | None = None,
    pi_bin: str | None = None,
    batch_id: str | None = None,
    iteration: int = 0,
) -> dict:
    canonical = Path(canonical).resolve()
    batch_id = batch_id or branch_packet.new_batch_id()
    if not branch_packet.BRANCH_BATCH_RE.fullmatch(str(batch_id)):
        raise ValueError("batch_id inválido")
    batch_dir = canonical / "logs" / "branches" / batch_id
    batch_dir.mkdir(parents=True, exist_ok=False)
    started = datetime.now().astimezone().isoformat(timespec="seconds")
    prepared: list[dict] = []
    prep_failed: list[dict] = []
    for index, hyp in enumerate(hyps, 1):
        try:
            branch_dir = branch_packet.prepare_branch(
                canonical, batch_dir, batch_id, hyp, index
            )
            branch_id = branch_packet.branch_dir_name(batch_id, index)
            prepared.append(
                {
                    "branch_id": branch_id,
                    "branch_tag": f"{batch_id}-{branch_id}",
                    "branch_dir": branch_dir,
                    "hyp": hyp,
                }
            )
        except Exception as exc:  # noqa: BLE001
            prep_failed.append({"hyp_id": hyp.get("id", ""), "error": str(exc)})
    plan = {
        "batch_id": batch_id,
        "created": started,
        "branches": [
            {
                "id": item["branch_id"],
                "hyp_id": item["hyp"].get("id", ""),
                "hyp": item["hyp"],
                "branch_dir": str(item["branch_dir"].relative_to(canonical)),
                "branch_tag": item["branch_tag"],
            }
            for item in prepared
        ],
    }
    write_text_atomic(
        batch_dir / "plan.json",
        json.dumps(plan, ensure_ascii=False, indent=2) + "\n",
    )
    provider = provider or os.environ.get("TALOS_BRANCH_PROVIDER") or os.environ.get(
        "PI_PROVIDER", ""
    )
    model = model or os.environ.get("TALOS_BRANCH_MODEL") or os.environ.get(
        "PI_MODEL", ""
    )
    pi_bin = pi_bin or os.environ.get("PI_BIN", "pi")
    thinking = os.environ.get("PI_THINKING", "medium")
    workers = max(1, min(int(parallel), 4, max(1, len(prepared))))
    results: list[dict] = []
    if prepared:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = []
            for item in prepared:
                futures.append(
                    executor.submit(
                        run_branch,
                        item["branch_dir"],
                        canonical,
                        batch_id,
                        item["branch_id"],
                        item["hyp"],
                        pi_bin=pi_bin,
                        provider=provider,
                        model=model,
                        thinking=thinking,
                        timeout_s=timeout_s,
                        idle_timeout_s=idle_timeout_s,
                        max_tool_calls=max_tool_calls,
                    )
                )
            for future in futures:
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        {
                            "branch_id": "",
                            "finished": False,
                            "error": str(exc),
                            "rc": 1,
                        }
                    )
        results.sort(key=lambda item: str(item.get("branch_id", "")))
        for item in results:
            summary_path = Path(str(item.get("summary_file", "")))
            summary = _read_json(summary_path)
            if summary:
                try:
                    campaign_budget.append_iteration(
                        canonical,
                        iteration=int(iteration),
                        summary=summary,
                        rejected=False,
                        provider=str(item.get("provider", "")),
                        model=str(item.get("model", "")),
                        raw_file=str(item.get("raw_file", "")),
                        attempt=1,
                        attempt_total=1,
                        role="branch",
                    )
                except Exception:
                    pass
    total_tokens = 0
    for item in results:
        summary = _read_json(Path(str(item.get("summary_file", ""))))
        total_tokens += int(summary.get("total_tokens") or 0)
    batch_summary = {
        "batch_id": batch_id,
        "started": started,
        "finished": datetime.now().astimezone().isoformat(timespec="seconds"),
        "branches": results,
        "prep_failed": prep_failed,
        "parallel": workers,
        "total_branch_tokens": total_tokens,
        "iteration": int(iteration),
        "canonical_target_sha256": (
            hashlib.sha256((canonical / "TARGET.md").read_bytes()).hexdigest()
            if (canonical / "TARGET.md").is_file()
            else ""
        ),
    }
    write_text_atomic(
        batch_dir / "batch-summary.json",
        json.dumps(batch_summary, ensure_ascii=False, indent=2) + "\n",
    )
    return batch_summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="branch_runner.py")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--campaign", required=True)
    run.add_argument("--parallel", type=int, required=True)
    run.add_argument("--max-branches", type=int, default=2)
    run.add_argument("--timeout", type=int, default=900)
    run.add_argument("--idle-timeout", type=int, default=0)
    run.add_argument("--max-tool-calls", type=int, default=28)
    run.add_argument("--model", default=None)
    run.add_argument("--provider", default=None)
    run.add_argument("--iteration", type=int, default=0)
    reap = sub.add_parser("reap")
    reap.add_argument("--tag", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "reap":
        pids = reap_tagged_processes(args.tag)
        print(json.dumps(pids))
        return 0
    campaign = Path(args.campaign).resolve()
    try:
        hyps = branch_packet.select_hypotheses(campaign, args.max_branches)
        if len(hyps) < 2:
            print(
                json.dumps(
                    {"ran": False, "reason": "menos_de_2_hipotesis_independientes"}
                )
            )
            return 0
        summary = run_batch(
            campaign,
            hyps,
            parallel=args.parallel,
            timeout_s=args.timeout,
            idle_timeout_s=args.idle_timeout,
            max_tool_calls=args.max_tool_calls,
            provider=args.provider,
            model=args.model,
            iteration=args.iteration,
        )
        print(
            json.dumps(
                {
                    "ran": True,
                    "batch_id": summary["batch_id"],
                    "batch_dir": str(
                        campaign / "logs" / "branches" / summary["batch_id"]
                    ),
                    "branches_run": len(summary["branches"]),
                    "total_branch_tokens": summary["total_branch_tokens"],
                },
                ensure_ascii=False,
            )
        )
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"ERROR branch_runner: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
