#!/usr/bin/env python3
"""Detect optional tools that are really installed on this host (no execution)."""
from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Callable, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import write_text_atomic  # noqa: E402

TOOL_CATALOG: dict[str, dict] = {
    "ghidra": {
        "kind": "ghidra",
        "hint": "ejecutar scripts/install-tools.sh --pack re",
    },
    "rizin": {"kind": "bin", "name": "rizin", "hint": "instalar rizin o usar el pack re"},
    "radare2": {
        "kind": "bin",
        "name": "radare2",
        "hint": "instalar radare2 o usar el pack re",
    },
    "luac": {"kind": "bin", "name": "luac", "hint": "instalar el paquete lua"},
    "browser_pw": {
        "kind": "browser",
        "hint": "ejecutar scripts/install-tools.sh --pack browser",
    },
    "arjun": {
        "kind": "bin",
        "name": "arjun",
        "hint": "ejecutar scripts/install-tools.sh --pack arjun",
    },
    "bloodhound_python": {
        "kind": "bin",
        "name": "bloodhound-python",
        "hint": "ejecutar scripts/install-tools.sh --pack ad",
    },
    "ldapdomaindump": {
        "kind": "bin",
        "name": "ldapdomaindump",
        "hint": "ejecutar scripts/install-tools.sh --pack ad",
    },
    "certipy": {
        "kind": "bin",
        "name": "certipy",
        "hint": "ejecutar scripts/install-tools.sh --pack ad",
    },
    "impacket_secretsdump": {
        "kind": "bin",
        "name": "secretsdump.py",
        "fallback_paths": [
            "{TOOLS_HOME}/bin/ad/secretsdump.py",
            "{HOME}/.local/pipx/venvs/impacket/bin/secretsdump.py",
        ],
        "hint": "ejecutar scripts/install-tools.sh --pack ad",
    },
    "jwt_tool": {
        "kind": "jwt_tool",
        "hint": "ejecutar scripts/install-tools.sh --pack jwt",
    },
    "httpx_pd": {
        "kind": "bin",
        "name": "httpx-pd",
        "hint": "ejecutar scripts/install-tools.sh --pack web",
    },
    "katana": {
        "kind": "bin",
        "name": "katana",
        "hint": "ejecutar scripts/install-tools.sh --pack web",
    },
    "pwn": {"kind": "pwn", "hint": "ejecutar scripts/install-tools.sh --pack pwn"},
    "nth": {
        "kind": "bin",
        "name": "nth",
        "hint": "ejecutar scripts/install-tools.sh --pack nth",
    },
    "hashcat": {
        "kind": "bin",
        "name": "hashcat",
        "hint": "instalar hashcat con el gestor del sistema",
    },
    "john": {
        "kind": "bin",
        "name": "john",
        "hint": "instalar john con el gestor del sistema",
    },
    "nuclei": {
        "kind": "bin",
        "name": "nuclei",
        "hint": "instalar nuclei con el gestor del sistema",
    },
    "sqlmap": {
        "kind": "bin",
        "name": "sqlmap",
        "hint": "instalar sqlmap con el gestor del sistema",
    },
    "nxc": {
        "kind": "bin",
        "name": "nxc",
        "hint": "ejecutar scripts/install-tools.sh --pack win",
    },
    "evil_winrm": {
        "kind": "bin",
        "name": "evil-winrm",
        "hint": "ejecutar scripts/install-tools.sh --pack win",
    },
    "xfreerdp3": {
        "kind": "bin",
        "name": "xfreerdp3",
        "hint": "ejecutar scripts/install-tools.sh --pack win --system (GUI RDP opcional)",
    },
    "xvfb": {
        "kind": "bin",
        "name": "Xvfb",
        "hint": "ejecutar scripts/install-tools.sh --pack win --system (GUI headless opcional)",
    },
    "xdotool": {
        "kind": "bin",
        "name": "xdotool",
        "hint": "ejecutar scripts/install-tools.sh --pack win --system",
    },
    "kerbrute": {
        "kind": "bin",
        "name": "kerbrute",
        "hint": "ejecutar scripts/install-tools.sh --pack win",
    },
    "smbclient": {
        "kind": "bin",
        "name": "smbclient",
        "hint": "instalar samba-client con el gestor del sistema",
    },
    "rpcclient": {
        "kind": "bin",
        "name": "rpcclient",
        "hint": "instalar samba-client con el gestor del sistema",
    },
    "chisel": {
        "kind": "bin",
        "name": "chisel",
        "hint": "instalar chisel con el gestor del sistema",
    },
    "bwrap": {
        "kind": "bin",
        "name": "bwrap",
        "hint": "instalar bubblewrap con el gestor del sistema",
    },
}

PRIORITY_MISSING_HINTS = (
    "ghidra",
    "rizin",
    "browser_pw",
    "arjun",
    "jwt_tool",
    "katana",
    "httpx_pd",
)


def _is_executable(path: str) -> bool:
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def _tool_paths(environ: Mapping[str, str]) -> tuple[str, Path, Path]:
    home = environ.get("HOME") or str(Path.home())
    tools_home = environ.get("TALOS_TOOLS_HOME") or str(
        Path(home) / ".local" / "share" / "talos"
    )
    return home, Path(home), Path(tools_home)


def _detect_ghidra(environ: Mapping[str, str], which: Callable[[str], str | None]) -> str | None:
    override = environ.get("TALOS_GHIDRA_HEADLESS", "")
    if _is_executable(override):
        return override
    ghidra_home = environ.get("TALOS_GHIDRA_HOME", "")
    if ghidra_home:
        candidate = str(Path(ghidra_home) / "support" / "analyzeHeadless")
        if _is_executable(candidate):
            return candidate
    found = which("analyzeHeadless")
    if found:
        return found
    home, home_path, tools_home = _tool_paths(environ)
    patterns = [
        str(tools_home / "ghidra" / "ghidra_*" / "support" / "analyzeHeadless"),
        str(tools_home / "ghidra" / "ghidra*" / "support" / "analyzeHeadless"),
        str(home_path / ".local" / "share" / "talos" / "ghidra" / "ghidra_*" / "support" / "analyzeHeadless"),
        str(home_path / ".local" / "share" / "talos" / "ghidra" / "ghidra*" / "support" / "analyzeHeadless"),
        str(home_path / ".local" / "opt" / "ghidra*" / "support" / "analyzeHeadless"),
    ]
    for pattern in patterns:
        for candidate in sorted(glob.glob(pattern)):
            if _is_executable(candidate):
                return candidate
    return None


def _detect_browser(environ: Mapping[str, str]) -> str | None:
    override = environ.get("TALOS_BROWSER_PYTHON", "")
    if _is_executable(override):
        return override
    _home, _home_path, tools_home = _tool_paths(environ)
    venv = tools_home / "venvs" / "browser"
    python_path = venv / "bin" / "python"
    if not _is_executable(str(python_path)):
        return None
    matches = glob.glob(str(venv / "lib" / "python*" / "site-packages" / "playwright"))
    if not any(os.path.isdir(item) for item in matches):
        return None
    return str(python_path)


def _detect_jwt_tool(environ: Mapping[str, str]) -> tuple[str | None, str | None]:
    script = environ.get("TALOS_JWT_TOOL", "")
    python = environ.get("TALOS_JWT_TOOL_PYTHON", "")
    if script and python and os.path.isfile(script) and _is_executable(python):
        return python, script
    _home, _home_path, tools_home = _tool_paths(environ)
    base = tools_home / "tools" / "jwt_tool"
    venv_python = base / ".venv" / "bin" / "python"
    tool_script = base / "jwt_tool.py"
    if _is_executable(str(venv_python)) and tool_script.is_file():
        return str(venv_python), str(tool_script)
    return None, None


def _detect_pwn(
    environ: Mapping[str, str], which: Callable[[str], str | None]
) -> tuple[str | None, str | None]:
    _home, _home_path, tools_home = _tool_paths(environ)
    venv = tools_home / "venvs" / "pwn"
    python_path = venv / "bin" / "python"
    pwn_bin = venv / "bin" / "pwn"
    checksec = which("checksec")
    if _is_executable(str(python_path)) and (pwn_bin.is_file() or checksec):
        if pwn_bin.is_file():
            return str(pwn_bin), checksec
        return checksec, checksec
    return None, checksec


def detect_tools(
    environ: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
) -> dict:
    env = os.environ if environ is None else environ
    which_fn = shutil.which if which is None else which
    result: dict[str, dict] = {}
    for key, spec in TOOL_CATALOG.items():
        kind = spec["kind"]
        hint = spec.get("hint", "")
        entry: dict = {
            "available": False,
            "path": None,
            "command": [],
            "hint": hint,
        }
        if kind == "bin":
            found = which_fn(spec["name"])
            if not found:
                home = str(env.get("HOME", str(Path.home())))
                tools_home = str(
                    env.get("TALOS_TOOLS_HOME")
                    or str(Path(home) / ".local" / "share" / "talos")
                )
                for template in spec.get("fallback_paths", []) or []:
                    candidate = str(template).replace("{HOME}", home).replace(
                        "{TOOLS_HOME}", tools_home
                    )
                    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                        found = candidate
                        break
            if found:
                entry.update({"available": True, "path": found, "command": [found]})
        elif kind == "ghidra":
            found = _detect_ghidra(env, which_fn)
            if found:
                entry.update({"available": True, "path": found, "command": [found]})
        elif kind == "browser":
            found = _detect_browser(env)
            if found:
                entry.update(
                    {
                        "available": True,
                        "path": found,
                        "command": [found],
                        "python": found,
                    }
                )
        elif kind == "jwt_tool":
            python, script = _detect_jwt_tool(env)
            if python and script:
                entry.update(
                    {
                        "available": True,
                        "path": script,
                        "command": [python, script],
                        "python": python,
                    }
                )
        elif kind == "pwn":
            found, checksec = _detect_pwn(env, which_fn)
            if found:
                entry.update(
                    {
                        "available": True,
                        "path": found,
                        "command": [found],
                        "checksec": checksec,
                    }
                )
        result[key] = entry
    return result


def capabilities_summary(
    caps: dict, max_missing: int = 6
) -> tuple[list[str], list[str]]:
    present_lines: list[str] = []
    missing_names: list[str] = []
    ordered = [key for key in TOOL_CATALOG if key in caps]
    ordered += sorted(key for key in caps if key not in TOOL_CATALOG)
    for key in ordered:
        entry = caps.get(key) or {}
        if entry.get("available"):
            path = str(entry.get("path") or "")
            if key == "ghidra":
                present_lines.append(f"- ghidra: analyzeHeadless {path}")
            elif key == "browser_pw":
                present_lines.append("- browser_pw: playwright venv listo")
            elif key == "jwt_tool":
                present_lines.append("- jwt_tool: jwt_tool venv listo")
            elif key == "pwn":
                present_lines.append(f"- pwn: {Path(path).name} {path}")
            else:
                present_lines.append(f"- {key}: {path}")
        else:
            missing_names.append(key)
    return present_lines, missing_names[:max_missing]


def get_caps(
    campaign: Path,
    refresh: bool = False,
    which: Callable[[str], str | None] | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict:
    path = Path(campaign) / "logs" / "tool-caps.json"
    if not refresh and path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if (
                isinstance(data, dict)
                and data.get("version") == 1
                and isinstance(data.get("tools"), dict)
                and isinstance(data.get("ts"), str)
            ):
                stamp = datetime.fromisoformat(data["ts"])
                now = (
                    datetime.now(stamp.tzinfo)
                    if stamp.tzinfo is not None
                    else datetime.now()
                )
                age = (now - stamp).total_seconds()
                if 0 <= age < 3600:
                    return data["tools"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
    tools = detect_tools(environ=environ, which=which)
    payload = {
        "version": 1,
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "tools": tools,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return tools


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tool_caps.py")
    sub = parser.add_subparsers(dest="area", required=True)
    list_parser = sub.add_parser("list")
    list_parser.add_argument("--campaign", default=".")
    list_parser.add_argument("--refresh", action="store_true")
    list_parser.add_argument("--json", action="store_true", dest="as_json")
    check_parser = sub.add_parser("check")
    check_parser.add_argument("key")
    check_parser.add_argument("--campaign", default=".")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.area == "list":
        caps = get_caps(Path(args.campaign).resolve(), refresh=args.refresh)
        if args.as_json:
            print(json.dumps(caps, ensure_ascii=False, indent=2))
        else:
            present, missing = capabilities_summary(caps, max_missing=len(TOOL_CATALOG))
            for line in present:
                print(line)
            if missing:
                print("No instaladas: " + ", ".join(missing))
        return 0
    caps = get_caps(Path(args.campaign).resolve(), refresh=False)
    entry = caps.get(args.key)
    if entry is None:
        print(f"unknown tool: {args.key}", file=sys.stderr)
        return 2
    if entry.get("available"):
        print("available")
        return 0
    print("missing")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
