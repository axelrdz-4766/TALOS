#!/usr/bin/env python3
"""Report the installed tools/capabilities of this host (read-only)."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tool_caps import (  # noqa: E402
    TOOL_CATALOG,
    capabilities_summary,
    detect_tools,
    get_caps,
)

CORE_BINARIES = ("bash", "git", "grep", "awk", "curl", "nmap", "pi")
OPTIONAL_SANDBOX_BINARIES = ("bwrap",)


def _binary_report(name: str) -> dict:
    path = shutil.which(name)
    return {"present": bool(path), "path": path}


def _landlock_abi() -> int | None:
    try:
        from landlock_exec import LandlockUnavailable, abi_version

        try:
            return int(abi_version())
        except LandlockUnavailable:
            return None
    except Exception:
        return None


def doctor_report(campaign: Path | None = None, home_tools: Path | None = None) -> dict:
    env = dict(os.environ)
    if home_tools is not None:
        env["TALOS_TOOLS_HOME"] = str(home_tools)
    python_ok = sys.version_info >= (3, 11)
    core: dict[str, dict] = {
        "python3": {
            "present": python_ok,
            "path": sys.executable if python_ok else None,
            "version": (
                f"{sys.version_info.major}.{sys.version_info.minor}."
                f"{sys.version_info.micro}"
            ),
            "min_ok": python_ok,
        },
        "bwrap": _binary_report("bwrap"),
    }
    for name in CORE_BINARIES:
        core[name] = _binary_report(name)
    if campaign is not None:
        tools = get_caps(Path(campaign), refresh=True, environ=env)
    else:
        tools = detect_tools(environ=env)
    browser = tools.get("browser_pw") or {}
    playwright_env = None
    if browser.get("available"):
        playwright_env = browser.get("python") or browser.get("path")
    advisory: list[str] = []
    if not (tools.get("ghidra") or {}).get("available"):
        advisory.append(
            "ghidra no disponible: instalá scripts/install-tools.sh --pack re; "
            "re_decompile usa el fallback rizin/radare2/objdump"
        )
    if not browser.get("available"):
        advisory.append(
            "browser_pw no disponible: instalá scripts/install-tools.sh --pack browser"
        )
    if not (tools.get("bloodhound_python") or {}).get("available"):
        advisory.append(
            "Para rutas AD offline sin Neo4j instalar pack ad: "
            "scripts/install-tools.sh --pack ad (opcional; solo Windows/AD)"
        )
    win_gui = [
        name
        for name in ("xfreerdp3", "xvfb", "xdotool")
        if not (tools.get(name) or {}).get("available")
    ]
    if win_gui:
        advisory.append(
            "RDP GUI headless incompleto (falta " + ", ".join(win_gui) + "): "
            "scripts/install-tools.sh --pack win --system; para CLI usá "
            "'nxc rdp --screenshot/-x' (no necesita X) o el pack win"
        )
    if not (tools.get("nxc") or {}).get("available"):
        advisory.append(
            "nxc no disponible: instalá scripts/install-tools.sh --pack win; "
            "cred_test usa nxc para SMB/WinRM/RDP/LDAP"
        )
    if (tools.get("ghidra") or {}).get("available") and not shutil.which("java"):
        advisory.append(
            "Ghidra está instalado pero falta java (JDK); instalalo con tu gestor"
        )
    return {
        "core": core,
        "tools": tools,
        "landlock_abi": _landlock_abi(),
        "python_playwright_env": playwright_env,
        "advisory": advisory,
    }


def _print_table(report: dict) -> None:
    print("TALOS tools doctor")
    print("core:")
    for name in ("python3", *CORE_BINARIES, *OPTIONAL_SANDBOX_BINARIES):
        item = report["core"].get(name, {})
        state = "OK" if item.get("present") else "FALTA"
        version = f" {item['version']}" if name == "python3" and item.get("version") else ""
        print(f"- {name}{version}: {state} {item.get('path') or ''}".rstrip())
    abi = report.get("landlock_abi")
    print(f"- landlock_abi: {abi if abi is not None else 'no disponible'}")
    present, missing = capabilities_summary(
        report["tools"], max_missing=len(TOOL_CATALOG)
    )
    print("tools opcionales:")
    for line in present:
        print(line)
    if missing:
        print("- no instaladas: " + ", ".join(missing))
    if report.get("python_playwright_env"):
        print(f"- browser python: {report['python_playwright_env']}")
    for item in report["advisory"]:
        print(f"- aviso: {item}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tools_doctor.py")
    parser.add_argument("--campaign", default=None)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    campaign = Path(args.campaign).resolve() if args.campaign else None
    report = doctor_report(campaign)
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_table(report)
    return 0 if report["core"]["python3"].get("min_ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
