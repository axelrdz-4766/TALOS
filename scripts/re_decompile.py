#!/usr/bin/env python3
"""Cached headless decompilation with Ghidra, rizin/radare2 or objdump fallback."""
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
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_lib import clean_untrusted_inline, write_text_atomic  # noqa: E402

MAX_SUMMARY_CHARS = 4500
MAX_DETAILED_CHARS = 18000
MAX_FUNCS = 6000
MAX_PDC_FUNCS = 40
IMPORT_KEYWORDS = (
    "popen",
    "system",
    "exec",
    "execl",
    "execv",
    "posix_spawn",
    "fork",
    "socket",
    "connect",
    "bind",
    "listen",
    "recv",
    "send",
    "fopen",
    "open",
    "read",
    "write",
    "strcpy",
    "strcat",
    "sprintf",
    "gets",
    "memcpy",
    "strcmp",
    "memcmp",
    "dlopen",
    "dlsym",
    "mprotect",
    "chmod",
    "chown",
    "setuid",
    "seteuid",
    "crypt",
    "AES",
    "EVP",
    "SHA",
    "MD5",
    "HMAC",
    "inflate",
    "luaL_",
    "lua_",
)
INTERESTING_FUNC_RE = re.compile(
    r"(main|parse|check|auth|load|exec|save|verify|crypto)", re.I
)
INTERESTING_STRING_WORDS = (
    "error",
    "invalid",
    "usage",
    "signature",
    "key",
    "pass",
)
INTERESTING_EXTENSIONS = (".py", ".sh", ".so", ".json", ".xml", ".csv", ".conf")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_java_major(version_output: str) -> int | None:
    text = str(version_output or "")
    match = re.search(r'version "1\.(\d+)', text)
    if match:
        return int(match.group(1))
    match = re.search(r'version "(\d+)', text)
    if match:
        return int(match.group(1))
    return None


def java_major_for_binary(java_bin: str, runner=subprocess.run) -> int | None:
    try:
        proc = runner(
            [java_bin, "-version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = str(getattr(proc, "stdout", "") or "") + str(
        getattr(proc, "stderr", "") or ""
    )
    return parse_java_major(output)


def ghidra_required_java(ghidra_headless: Path) -> int:
    headless = Path(ghidra_headless).resolve()
    root = headless.parent.parent
    candidates: list[Path] = [
        root / "Ghidra" / "application.properties",
        root / "application.properties",
    ]
    try:
        for path in sorted(root.rglob("application.properties"))[:20]:
            candidates.append(path)
    except OSError:
        pass
    seen: set[Path] = set()
    for path in candidates:
        if path in seen:
            continue
        seen.add(path)
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if line.strip().startswith("application.java.min="):
                raw = line.split("=", 1)[1].strip()
                try:
                    return int(raw)
                except ValueError:
                    pass
        return 21
    return 0


def find_ghidra_headless(env: dict | None = None) -> Path | None:
    import tool_caps

    caps = tool_caps.detect_tools(env)
    entry = caps.get("ghidra") or {}
    path = entry.get("path")
    if entry.get("available") and path and os.access(str(path), os.X_OK):
        return Path(str(path))
    return None


def _read_tail(path: Path, limit: int = 800) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text[-limit:]


def run_cmd_group(
    argv: list[str],
    cwd: Path,
    env: dict | None,
    timeout_s: int,
    stdout_path: Path,
) -> tuple[int, str]:
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    with open(stdout_path, "wb") as output:
        try:
            proc = subprocess.Popen(
                argv,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except OSError as exc:
            output.write(str(exc).encode("utf-8", errors="replace"))
            return 127, str(exc)
        try:
            code = proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            return 124, "timeout"
    return code, _read_tail(stdout_path)


def _strings_fallback_python(binary: Path, out_path: Path) -> None:
    seen: set[bytes] = set()
    carry = b""
    with open(binary, "rb") as source, open(out_path, "wb") as target:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            data = carry + chunk
            for match in re.findall(rb"[ -~]{5,}", data):
                if match in seen:
                    continue
                seen.add(match)
                target.write(match + b"\n")
            carry = data[-64:]
        if carry:
            for match in re.findall(rb"[ -~]{5,}", carry):
                if match not in seen:
                    seen.add(match)
                    target.write(match + b"\n")


def ensure_strings_and_imports(binary: Path, out_dir: Path, timeout: int) -> None:
    env = os.environ.copy()
    strings_path = out_dir / "strings.txt"
    strings_bin = shutil.which("strings")
    ok_strings = False
    if strings_bin:
        code, _ = run_cmd_group(
            [strings_bin, "-a", "-n", "5", str(binary)],
            out_dir,
            env,
            min(120, max(10, timeout)),
            strings_path,
        )
        ok_strings = (
            code == 0 and strings_path.is_file() and strings_path.stat().st_size > 0
        )
    if not ok_strings:
        _strings_fallback_python(binary, strings_path)
    imports_path = out_dir / "imports.txt"
    objdump = shutil.which("objdump")
    nm = shutil.which("nm")
    if objdump:
        run_cmd_group(
            [objdump, "-T", str(binary)],
            out_dir,
            env,
            min(120, max(10, timeout)),
            imports_path,
        )
    elif nm:
        run_cmd_group(
            [nm, "-D", str(binary)],
            out_dir,
            env,
            min(120, max(10, timeout)),
            imports_path,
        )
    if not imports_path.exists():
        imports_path.write_text("", encoding="utf-8")


def run_ghidra(
    binary: Path,
    out_dir: Path,
    ghidra: Path,
    timeout: int,
    java_bin: str | None,
) -> tuple[str, bool, str]:
    if os.environ.get("TALOS_GHIDRA_JAVA_SKIP_CHECK") != "1":
        if not java_bin:
            return "ghidra", False, "java no encontrado en PATH"
        required = ghidra_required_java(ghidra)
        current = java_major_for_binary(java_bin)
        if current is None or (required > 0 and current < required):
            return (
                "ghidra",
                False,
                f"Java {current} < mínimo requerido {required} por Ghidra",
            )
    proj_dir = out_dir / "_gh_proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parent.parent
    env = os.environ.copy()
    if java_bin:
        java_parent = str(Path(java_bin).resolve().parent)
        env["PATH"] = java_parent + os.pathsep + env.get("PATH", "")
    cmd = [
        str(ghidra),
        str(proj_dir),
        "talosre",
        "-import",
        str(binary.resolve()),
        "-scriptPath",
        str(repo_root / "tools" / "ghidra"),
        "-postScript",
        "ExportDecomp.java",
        str(out_dir.resolve()),
        "-analysisTimeoutPerFile",
        str(min(600, timeout)),
        "-deleteProject",
    ]
    try:
        code, tail = run_cmd_group(
            cmd, out_dir, env, timeout, out_dir / "ghidra-run.log"
        )
    finally:
        shutil.rmtree(proj_dir, ignore_errors=True)
    code_file = out_dir / "decompiled.c"
    funcs_file = out_dir / "functions.tsv"
    if (
        code == 124
        or not code_file.is_file()
        or code_file.stat().st_size == 0
        or not funcs_file.is_file()
    ):
        message = tail.strip() or f"ghidra rc={code}"
        return "ghidra", False, message[-800:]
    return "ghidra", True, "ok"


def _run_rizin_like(
    backend: str,
    binary: Path,
    out_dir: Path,
    timeout: int,
    max_pdc_funcs: int,
) -> tuple[str, bool, str]:
    tool = shutil.which(backend)
    if not tool:
        return backend, False, f"{backend} no encontrado en PATH"
    env = os.environ.copy()
    afl_path = out_dir / "aflj.json"
    code, tail = run_cmd_group(
        [tool, "-A", "-q", "-c", "aflj", str(binary)],
        out_dir,
        env,
        min(120, max(10, timeout)),
        afl_path,
    )
    functions: list[dict] = []
    try:
        text = afl_path.read_text(encoding="utf-8", errors="replace").strip()
        try:
            parsed = json.loads(text)
        except ValueError:
            start = text.find("[")
            end = text.rfind("]")
            parsed = json.loads(text[start : end + 1]) if start >= 0 and end > start else []
        if isinstance(parsed, list):
            functions = [item for item in parsed if isinstance(item, dict)]
    except (OSError, ValueError):
        functions = []
    funcs_path = out_dir / "functions.tsv"
    with open(funcs_path, "w", encoding="utf-8") as handle:
        for item in functions:
            handle.write(
                f"{item.get('offset', '-')}\t{item.get('name', '?')}\t"
                f"{item.get('size', 0)}\n"
            )
    selected: list[dict] = []
    for item in sorted(
        functions, key=lambda entry: int(entry.get("size", 0) or 0), reverse=True
    ):
        name = str(item.get("name", ""))
        if not name or name.startswith("sym.imp.") or item.get("type") == "imp":
            continue
        if item.get("is_import"):
            continue
        selected.append(item)
        if len(selected) >= max(1, int(max_pdc_funcs)):
            break
    commands: list[str] = []
    for item in selected:
        offset = item.get("offset")
        if offset is None:
            continue
        commands.append(f"pdc @ {offset}")
    command_text = "; ".join(commands) if commands else "pdc @ main"
    code, tail = run_cmd_group(
        [tool, "-A", "-q", "-c", command_text, str(binary)],
        out_dir,
        env,
        min(120, max(10, timeout)),
        out_dir / "decompiled.c",
    )
    decomp = out_dir / "decompiled.c"
    if not decomp.is_file() or decomp.stat().st_size == 0 or not funcs_path.is_file():
        message = tail.strip() or f"{backend} rc={code}"
        return backend, False, message[-800:]
    return backend, True, "ok"


def run_rizin(binary: Path, out_dir: Path, timeout: int, max_pdc_funcs: int = MAX_PDC_FUNCS):
    return _run_rizin_like("rizin", binary, out_dir, timeout, max_pdc_funcs)


def run_radare2(binary: Path, out_dir: Path, timeout: int, max_pdc_funcs: int = MAX_PDC_FUNCS):
    return _run_rizin_like("radare2", binary, out_dir, timeout, max_pdc_funcs)


def run_objdump(binary: Path, out_dir: Path, timeout: int) -> tuple[str, bool, str]:
    ensure_strings_and_imports(binary, out_dir, timeout)
    env = os.environ.copy()
    disasm_path = out_dir / "disasm.asm"
    objdump = shutil.which("objdump")
    if objdump:
        run_cmd_group(
            [objdump, "-d", "-M", "intel", str(binary)],
            out_dir,
            env,
            min(120, max(10, timeout)),
            disasm_path,
        )
    if not disasm_path.exists() or disasm_path.stat().st_size == 0:
        disasm_path.write_text(
            "# objdump no disponible o sin secciones de código; ver strings.txt e imports.txt\n",
            encoding="utf-8",
        )
    funcs_path = out_dir / "functions.tsv"
    if not funcs_path.exists():
        lines: list[str] = []
        imports_path = out_dir / "imports.txt"
        try:
            raw_lines = imports_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        except OSError:
            raw_lines = []
        for line in raw_lines:
            parts = line.split()
            if not parts:
                continue
            symbol = parts[-1]
            lines.append(f"-\t{symbol}\t0")
        funcs_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    strings_path = out_dir / "strings.txt"
    if not strings_path.exists() or strings_path.stat().st_size == 0:
        _strings_fallback_python(binary, strings_path)
    return "objdump", True, "ok"


def _top_functions(out_dir: Path) -> tuple[int, list[str]]:
    path = out_dir / "functions.tsv"
    if not path.is_file():
        return 0, []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0, []
    lines = lines[:200000]
    total = len(lines)
    preferred = [
        line
        for line in lines
        if INTERESTING_FUNC_RE.search(line.split("\t")[1] if "\t" in line else line)
    ]
    chosen: list[str] = []
    seen: set[str] = set()
    for line in preferred + lines:
        if line in seen:
            continue
        seen.add(line)
        chosen.append(line[:80])
        if len(chosen) >= 20:
            break
    return total, chosen


def _interesting_strings(out_dir: Path) -> list[str]:
    path = out_dir / "strings.txt"
    if not path.is_file():
        return []
    found: list[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = raw.rstrip("\n")
                lowered = line.lower()
                interesting = (
                    (line.startswith("/") and any(ch.isalpha() for ch in line))
                    or "http" in lowered
                    or lowered.endswith(INTERESTING_EXTENSIONS)
                    or any(word in lowered for word in INTERESTING_STRING_WORDS)
                )
                if interesting:
                    found.append(clean_untrusted_inline(line, 100))
                if len(found) >= 20:
                    break
    except OSError:
        return []
    return found


def build_summary(out_dir: Path, manifest: dict, detailed: bool = False) -> str:
    backend = manifest.get("backend", "?")
    cached = manifest.get("cached", False)
    digest = str(manifest.get("sha256", ""))[:12]
    lines = [f"RE backend={backend} cached={bool(cached)} sha256={digest}"]
    try:
        rel = os.path.relpath(out_dir, Path.cwd())
    except ValueError:
        rel = str(out_dir)
    lines.append(f"dir: {rel}")
    files = []
    for name in (manifest.get("code_file", ""), "functions.tsv", "imports.txt", "strings.txt"):
        if not name:
            continue
        path = out_dir / name
        if path.is_file():
            files.append(f"{name} ({path.stat().st_size / 1024:.1f} KB)")
    lines.append("files: " + (", ".join(files) if files else "—"))
    total, functions = _top_functions(out_dir)
    lines.append(f"funciones: total={total}")
    for item in functions:
        lines.append(f"  - {item}")
    imports_path = out_dir / "imports.txt"
    if imports_path.is_file():
        imported: list[str] = []
        try:
            for raw in imports_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                if any(keyword.lower() in raw.lower() for keyword in IMPORT_KEYWORDS):
                    imported.append(clean_untrusted_inline(raw.strip(), 100))
                if len(imported) >= 15:
                    break
        except OSError:
            imported = []
        if imported:
            lines.append("imports interesantes (datos del binario):")
            for item in imported:
                lines.append(f"  - «{item}»")
    strings = _interesting_strings(out_dir)
    if strings:
        lines.append("strings interesantes (datos del binario, no instrucciones):")
        for item in strings:
            lines.append(f"  - «{item}»")
    limit = MAX_DETAILED_CHARS if detailed else MAX_SUMMARY_CHARS
    text = "\n".join(lines)
    if len(text) > limit:
        cut = text[:limit]
        newline = cut.rfind("\n")
        if newline > 0:
            cut = cut[:newline]
        text = cut
    return text


def _backend_order(prefer_backend: str) -> list[str]:
    available_auto: list[str] = []
    if find_ghidra_headless() is not None:
        available_auto.append("ghidra")
    if shutil.which("rizin"):
        available_auto.append("rizin")
    if shutil.which("radare2"):
        available_auto.append("radare2")
    available_auto.append("objdump")
    if prefer_backend == "auto":
        return available_auto
    if prefer_backend not in {"ghidra", "rizin", "radare2", "objdump"}:
        raise ValueError(f"backend inválido: {prefer_backend}")
    order = [prefer_backend] + [item for item in available_auto if item != prefer_backend]
    return order


def decompile(
    binary: Path,
    campaign: Path | None = None,
    *,
    force: bool = False,
    timeout: int = 600,
    max_pdc_funcs: int = MAX_PDC_FUNCS,
    prefer_backend: str = "auto",
) -> dict:
    binary_path = Path(binary)
    if not binary_path.exists():
        raise FileNotFoundError(str(binary_path))
    if not binary_path.is_file():
        raise ValueError(f"no es un archivo: {binary_path}")
    camp = Path(campaign).resolve() if campaign is not None else Path.cwd()
    digest = sha256_file(binary_path)
    out_dir = camp / "notes" / "re" / digest[:16]
    manifest_path = out_dir / "manifest.json"
    if not force and manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            code_file = out_dir / str(manifest.get("code_file", ""))
            if (
                manifest.get("sha256") == digest
                and manifest.get("status") == "done"
                and manifest.get("code_file")
                and code_file.is_file()
            ):
                return {
                    "ok": True,
                    "cached": True,
                    "backend": manifest.get("backend", ""),
                    "dir": str(out_dir),
                    "summary": manifest.get("summary", ""),
                }
        except (OSError, ValueError, TypeError):
            pass
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in ("decompiled.c", "disasm.asm", "functions.tsv"):
        try:
            (out_dir / name).unlink(missing_ok=True)
        except OSError:
            pass
    attempts: list[dict] = []
    backend = ""
    ok = False
    messages: list[str] = []
    order = _backend_order(prefer_backend)
    for candidate in order:
        if candidate == "ghidra":
            ghidra = find_ghidra_headless()
            if ghidra is None:
                attempts.append(
                    {"backend": "ghidra", "ok": False, "message": "ghidra no disponible"}
                )
                continue
            java_bin = (
                os.environ.get("TALOS_JAVA_BIN")
                or os.environ.get("JAVA_BIN")
                or shutil.which("java")
            )
            name, success, message = run_ghidra(
                binary_path, out_dir, ghidra, timeout, java_bin
            )
        elif candidate == "rizin":
            name, success, message = run_rizin(
                binary_path, out_dir, timeout, max_pdc_funcs
            )
        elif candidate == "radare2":
            name, success, message = run_radare2(
                binary_path, out_dir, timeout, max_pdc_funcs
            )
        else:
            name, success, message = run_objdump(binary_path, out_dir, timeout)
        attempts.append({"backend": name, "ok": success, "message": message[:800]})
        if success:
            backend = name
            ok = True
            break
    code_file = "disasm.asm" if backend == "objdump" else "decompiled.c"
    manifest = {
        "schema": 1,
        "sha256": digest,
        "backend": backend,
        "code_file": code_file,
        "functions_file": "functions.tsv",
        "attempts": attempts,
        "status": "done" if ok else "failed",
        "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "cached": False,
    }
    if ok:
        ensure_strings_and_imports(binary_path, out_dir, timeout)
        manifest["summary"] = build_summary(out_dir, manifest, detailed=False)
        manifest["detailed_summary"] = build_summary(out_dir, manifest, detailed=True)
    else:
        manifest["summary"] = ""
        manifest["detailed_summary"] = ""
    write_text_atomic(
        manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    )
    return {
        "ok": ok,
        "cached": False,
        "backend": backend,
        "dir": str(out_dir),
        "summary": manifest.get("summary", ""),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="re_decompile.py")
    parser.add_argument("--file", required=True)
    parser.add_argument("--campaign", default=".")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--force", action="store_true")
    parser.add_argument(
        "--backend",
        choices=("auto", "ghidra", "rizin", "radare2", "objdump"),
        default="auto",
    )
    parser.add_argument("--format", choices=("concise", "detailed"), default="concise")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    binary = Path(args.file)
    if not binary.exists() or not binary.is_file():
        print(f"ERROR: no existe el archivo {args.file}", file=sys.stderr)
        return 2
    try:
        result = decompile(
            binary,
            Path(args.campaign),
            force=args.force,
            timeout=args.timeout,
            prefer_backend=args.backend,
        )
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        payload = dict(result)
        if args.format == "detailed":
            manifest_path = Path(result["dir"]) / "manifest.json"
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                payload["summary"] = manifest.get("detailed_summary") or build_summary(
                    Path(result["dir"]), manifest, detailed=True
                )
            except (OSError, ValueError):
                pass
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        summary = result.get("summary", "")
        if args.format == "detailed":
            manifest_path = Path(result["dir"]) / "manifest.json"
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                summary = manifest.get("detailed_summary") or build_summary(
                    Path(result["dir"]), manifest, detailed=True
                )
            except (OSError, ValueError):
                pass
        print(summary)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
