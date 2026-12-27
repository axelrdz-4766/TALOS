#!/usr/bin/env python3
"""Landlock filesystem sandbox wrapper for TALOS bash commands (Linux only).

The wrapper restricts files (handled_access_net = 0): network scope stays the
responsibility of bash-guard and the lab infrastructure. It does not restrict
stat/chmod/access (documented kernel limitation). Campaign files are writable
but non-executable; only `work_exec/` (when enabled) and extra roots keep the
EXECUTE right. `--fallback-on-unavailable` is the explicit `auto` mode; without
it every failure exits 69 before running the command (fail-closed).
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import os
import platform
import shutil
import signal
import subprocess
import sys
import sysconfig
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path

UNAVAILABLE_MARK = "TALOS_LANDLOCK_UNAVAILABLE"

SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
PR_SET_NO_NEW_PRIVS = 38
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1

EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
REFER = 1 << 13
TRUNCATE = 1 << 14
MASK_ABI1 = 0x1FFF

SUPPORTED_ARCHES = frozenset({"x86_64", "amd64", "aarch64", "arm64", "riscv64"})


class LandlockUnavailable(RuntimeError):
    pass


def handled_mask_for_abi(abi: int) -> int:
    mask = MASK_ABI1
    if abi >= 2:
        mask |= REFER
    if abi >= 3:
        mask |= TRUNCATE
    return mask


def _check_arch() -> None:
    machine = platform.machine().lower()
    if machine not in SUPPORTED_ARCHES:
        raise LandlockUnavailable(f"arquitectura no soportada: {machine}")


class _RulesetAttr3(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class _RulesetAttr2(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


class _PathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


_LIBC = None


def _libc():
    global _LIBC
    if _LIBC is None:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        libc.prctl.restype = ctypes.c_int
        _LIBC = libc
    return _LIBC


def abi_version() -> int:
    if os.environ.get("TALOS_LANDLOCK_TEST_FORCE_UNAVAILABLE") == "1":
        raise LandlockUnavailable("forzado por test")
    _check_arch()
    libc = _libc()
    ctypes.set_errno(0)
    abi = libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
        ctypes.c_void_p(0),
        ctypes.c_size_t(0),
        ctypes.c_uint(LANDLOCK_CREATE_RULESET_VERSION),
    )
    if abi < 1:
        raise LandlockUnavailable(
            f"landlock_create_ruleset(VERSION) falló errno={ctypes.get_errno()}"
        )
    return int(abi)


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def rules_for_dirs(
    cwd: Path,
    path_env: str,
    extra_ro: Iterable[Path] = (),
    abi: int = 3,
    include_work_exec: bool = True,
    extra_rw: Iterable[Path] = (),
) -> list[tuple[Path, int]]:
    cwd_path = Path(cwd).resolve()
    handled = handled_mask_for_abi(abi)
    file_ro = EXECUTE | READ_FILE | READ_DIR
    dir_rw = handled & ~EXECUTE
    dev_rw = WRITE_FILE | READ_FILE | READ_DIR
    rules: dict[Path, int] = {}

    def add(path: Path, mask: int) -> None:
        try:
            resolved = Path(path).resolve()
        except OSError:
            return
        rules[resolved] = rules.get(resolved, 0) | mask

    add(cwd_path, dir_rw)
    for item in extra_rw:
        candidate = Path(item)
        if candidate.is_dir():
            add(candidate, dir_rw | EXECUTE)
    work_exec = cwd_path / "work_exec"
    if include_work_exec and work_exec.is_dir():
        add(work_exec, dir_rw | EXECUTE)

    for system_dir in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32"):
        if Path(system_dir).is_dir():
            add(Path(system_dir), file_ro)
    for system_dir in ("/etc", "/proc", "/sys"):
        if Path(system_dir).is_dir():
            add(Path(system_dir), READ_FILE | READ_DIR)
    if Path("/dev").is_dir():
        add(Path("/dev"), dev_rw)

    for item in extra_ro:
        candidate = Path(item)
        if candidate.is_dir():
            add(candidate, file_ro)

    paths = sysconfig.get_paths()
    for key in ("stdlib", "platstdlib"):
        value = paths.get(key)
        if value and Path(value).is_dir():
            add(Path(value), file_ro)
    wordlists = os.environ.get("WORDLISTS", "").strip()
    if wordlists:
        for entry in wordlists.split(":"):
            entry = entry.strip()
            if entry and Path(entry).is_dir():
                add(Path(entry), file_ro)

    for entry in (path_env or "").split(":"):
        entry = entry.strip()
        if not entry:
            continue
        candidate = Path(entry)
        if not candidate.is_dir():
            continue
        resolved = candidate.resolve()
        if _is_within(resolved, cwd_path):
            continue
        add(resolved, file_ro)

    return sorted(rules.items(), key=lambda item: str(item[0]))


def apply_rules(rules: list[tuple[Path, int]], abi: int) -> None:
    if os.environ.get("TALOS_LANDLOCK_TEST_FORCE_UNAVAILABLE") == "1":
        raise LandlockUnavailable("forzado por test")
    _check_arch()
    mask = handled_mask_for_abi(abi)
    libc = _libc()

    attr3 = _RulesetAttr3(handled_access_fs=mask, handled_access_net=0, scoped=0)
    ruleset_raw = libc.syscall(
        ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
        ctypes.byref(attr3),
        ctypes.c_size_t(ctypes.sizeof(attr3)),
        ctypes.c_uint(0),
    )
    if ruleset_raw < 0 and ctypes.get_errno() == errno.EINVAL:
        attr2 = _RulesetAttr2(handled_access_fs=mask, handled_access_net=0)
        ruleset_raw = libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.byref(attr2),
            ctypes.c_size_t(ctypes.sizeof(attr2)),
            ctypes.c_uint(0),
        )
    if ruleset_raw < 0:
        raise LandlockUnavailable(
            f"create_ruleset falló errno={ctypes.get_errno()}"
        )
    ruleset_fd = int(ruleset_raw)
    try:
        for path, access in rules:
            if not Path(path).is_dir():
                continue
            dir_fd = os.open(str(path), os.O_PATH | os.O_CLOEXEC)
            try:
                attr = _PathBeneathAttr(
                    allowed_access=int(access) & mask, parent_fd=dir_fd
                )
                rc = libc.syscall(
                    ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                    ctypes.byref(attr),
                    ctypes.c_uint(0),
                )
                if rc != 0:
                    raise LandlockUnavailable(
                        f"add_rule falló errno={ctypes.get_errno()} path={path}"
                    )
            finally:
                os.close(dir_fd)
        rc = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        if rc != 0:
            raise LandlockUnavailable(f"prctl falló errno={ctypes.get_errno()}")
        rc = libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF),
            ctypes.c_int(ruleset_fd),
            ctypes.c_uint(0),
        )
        if rc != 0:
            raise LandlockUnavailable(
                f"restrict_self falló errno={ctypes.get_errno()}"
            )
    finally:
        os.close(ruleset_fd)


def _self_test(base: Path) -> int:
    try:
        abi = abi_version()
    except LandlockUnavailable as exc:
        print(f"{UNAVAILABLE_MARK}: {exc}", file=sys.stderr)
        return 69
    base.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []
    try:
        camp = Path(tempfile.mkdtemp(prefix="camp-", dir=str(base)))
        created.append(camp)
        secret_dir = Path(tempfile.mkdtemp(prefix="secret-", dir=str(base)))
        created.append(secret_dir)
        ro_test = Path(tempfile.mkdtemp(prefix="ro-", dir=str(base)))
        created.append(ro_test)
        (camp / "notes").mkdir()
        (secret_dir / "harness.env").write_bytes(b"canario-secreto-local\n")
        (ro_test / "permitido.txt").write_bytes(b"permitido\n")
        true_src = shutil.which("true")
        if not true_src:
            print("no se encontró el binario true", file=sys.stderr)
            return 1
        true_copy = camp / "notes" / "true-copy"
        shutil.copy2(true_src, true_copy)
        true_copy.chmod(0o755)
        secret_file = secret_dir / "harness.env"
        pid = os.fork()
        if pid == 0:
            try:
                rules = rules_for_dirs(
                    camp,
                    os.environ.get("PATH", ""),
                    extra_ro=[ro_test],
                    abi=abi,
                    include_work_exec=True,
                )
                apply_rules(rules, abi)
                (camp / "ok.txt").write_text("ok\n", encoding="utf-8")
                true_copy.read_bytes()
                try:
                    exec_proc = subprocess.run(
                        [str(true_copy)], check=False, timeout=10
                    )
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EPERM):
                        print(f"EXEC falló con errno inesperado: {exc}", file=sys.stderr)
                        os._exit(2)
                else:
                    if exec_proc.returncode == 0:
                        print("EXEC no fue denegado en notes/", file=sys.stderr)
                        os._exit(2)
                try:
                    secret_file.read_text(encoding="utf-8")
                    print("secreto fuera de camp fue legible", file=sys.stderr)
                    os._exit(2)
                except PermissionError:
                    pass
                (ro_test / "permitido.txt").read_text(encoding="utf-8")
                child_code = (
                    "import pathlib\n"
                    "try:\n"
                    f"    pathlib.Path({str(secret_file)!r}).read_text()\n"
                    f"    pathlib.Path({str(camp / 'child_result.txt')!r}).write_text('FILTRADO')\n"
                    "except PermissionError:\n"
                    f"    pathlib.Path({str(camp / 'child_result.txt')!r}).write_text('BLOQUEADO')\n"
                )
                subprocess.run(
                    [sys.executable, "-c", child_code], check=False, timeout=10
                )
                result = (camp / "child_result.txt").read_text(encoding="utf-8")
                if result != "BLOQUEADO":
                    print(f"descendiente no bloqueado: {result}", file=sys.stderr)
                    os._exit(2)
                os._exit(0)
            except BaseException as exc:  # noqa: BLE001
                print(f"self-test hijo falló: {exc}", file=sys.stderr)
                os._exit(2)
        deadline = time.monotonic() + 5
        status = None
        while time.monotonic() < deadline:
            waited, status = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                break
            time.sleep(0.05)
        else:
            status = None
        if status is None:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except OSError:
                pass
            print("self-test hijo excedió el timeout", file=sys.stderr)
            return 1
        if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0:
            return 0
        if os.WIFEXITED(status):
            print(
                f"self-test hijo salió con {os.WEXITSTATUS(status)}", file=sys.stderr
            )
        else:
            print("self-test hijo terminó por señal", file=sys.stderr)
        return 1
    finally:
        for path in created:
            shutil.rmtree(path, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="landlock_exec.py")
    parser.add_argument("--cwd", default=os.getcwd())
    parser.add_argument("--extra-ro", action="append", default=[])
    parser.add_argument("--extra-rw", action="append", default=[])
    parser.add_argument("--no-work-exec", action="store_true")
    parser.add_argument("--fallback-on-unavailable", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("-c", "--command", dest="command", default="")
    args = parser.parse_args(argv)

    if args.self_test:
        return _self_test(Path(args.cwd))
    if not args.command:
        parser.print_usage(sys.stderr)
        return 2

    cwd_path = Path(args.cwd).resolve()
    extra_ro = [Path(item) for item in args.extra_ro]
    paths = sysconfig.get_paths()
    for key in ("stdlib", "platstdlib"):
        value = paths.get(key)
        if value and Path(value).is_dir():
            extra_ro.append(Path(value))
    talos_root = os.environ.get("TALOS_ROOT", "").strip()
    if talos_root:
        for subdir in ("scripts", "tools", "framework"):
            candidate = Path(talos_root) / subdir
            if candidate.is_dir():
                extra_ro.append(candidate)

    try:
        abi = abi_version()
        if not args.no_work_exec:
            (cwd_path / "work_exec").mkdir(exist_ok=True)
        rules = rules_for_dirs(
            cwd_path,
            os.environ.get("PATH", ""),
            extra_ro=extra_ro,
            abi=abi,
            include_work_exec=not args.no_work_exec,
            extra_rw=[Path(item) for item in args.extra_rw],
        )
        apply_rules(rules, abi)
    except (LandlockUnavailable, OSError) as exc:
        if args.fallback_on_unavailable:
            print(
                f"[TALOS] AVISO: Landlock no disponible ({exc}); ejecutando en modo degradado auto.",
                file=sys.stderr,
            )
            os.execvp("/bin/bash", ["/bin/bash", "-c", args.command])
        print(f"{UNAVAILABLE_MARK}: {exc}", file=sys.stderr)
        return 69
    os.execvp("/bin/bash", ["/bin/bash", "-c", args.command])
    return 127


if __name__ == "__main__":
    raise SystemExit(main())
