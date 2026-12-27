#!/usr/bin/env python3
"""Manifest and verification of the TALOS harness code during a run."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import write_text_atomic  # noqa: E402

WATCHED_GLOBS = (
    "scripts/*.py",
    "scripts/*.sh",
    "scripts/talos",
    "framework/extensions/*.ts",
    "framework/AGENT.md",
    "framework/metodologia.md",
    "framework/STUCK_PLANNER.md",
    "framework/templates/PROMPT.md",
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _watched_files(repo_root: Path) -> list[Path]:
    found: set[Path] = set()
    for pattern in WATCHED_GLOBS:
        for path in sorted(repo_root.glob(pattern)):
            if path.is_file():
                found.add(path)
    tools_dir = repo_root / "tools"
    if tools_dir.is_dir():
        for path in sorted(tools_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name.endswith((".pyc", ".log")):
                continue
            if "__pycache__" in path.parts:
                continue
            found.add(path)
        ghidra = tools_dir / "ghidra"
        if ghidra.is_dir():
            for pattern in ("*.java", "*.py"):
                for path in sorted(ghidra.glob(pattern)):
                    if path.is_file():
                        found.add(path)
    return sorted(found, key=lambda path: path.relative_to(repo_root).as_posix())


def compute_manifest(repo_root: Path) -> dict[str, str]:
    root = Path(repo_root)
    manifest: dict[str, str] = {}
    for path in _watched_files(root):
        rel = path.relative_to(root).as_posix()
        manifest[rel] = _sha256_file(path)
    return dict(sorted(manifest.items()))


def check_manifest(
    repo_root: Path, expected: dict[str, str]
) -> tuple[bool, list[str]]:
    actual = compute_manifest(Path(repo_root))
    diffs: list[str] = []
    for rel in sorted(set(actual) | set(expected)):
        if rel not in expected:
            diffs.append(f"{rel}: added")
        elif rel not in actual:
            diffs.append(f"{rel}: missing")
        elif actual[rel] != expected[rel]:
            diffs.append(f"{rel}: modified")
    return actual == expected, diffs


def _git_head(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except OSError:
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness_integrity.py")
    sub = parser.add_subparsers(dest="command", required=True)
    init_parser = sub.add_parser("init")
    init_parser.add_argument("--repo", required=True)
    init_parser.add_argument("--out", required=True)
    verify_parser = sub.add_parser("verify")
    verify_parser.add_argument("--repo", required=True)
    verify_parser.add_argument("--manifest", required=True)
    args = parser.parse_args(argv)
    repo_root = Path(args.repo).resolve()

    if args.command == "init":
        files = compute_manifest(repo_root)
        payload = {
            "commit": _git_head(repo_root),
            "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "files": files,
        }
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(
            out, json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        )
        try:
            out.chmod(0o644)
        except OSError:
            pass
        print(f"harness manifest: {len(files)} archivos")
        return 0

    manifest_path = Path(args.manifest)
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected = data["files"]
        if not isinstance(expected, dict):
            raise ValueError("files no es un objeto")
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"ERROR: manifiesto inválido: {exc}", file=sys.stderr)
        return 2
    ok, diffs = check_manifest(
        repo_root, {str(key): str(value) for key, value in expected.items()}
    )
    if ok:
        print(f"OK harness integrity ({len(expected)} archivos)")
        return 0
    for diff in diffs:
        print(diff, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
