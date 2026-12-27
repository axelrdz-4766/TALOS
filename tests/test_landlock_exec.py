#!/usr/bin/env python3
"""Tests for the optional Landlock filesystem sandbox (Linux)."""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from landlock_exec import (  # noqa: E402
    EXECUTE,
    READ_DIR,
    READ_FILE,
    REFER,
    UNAVAILABLE_MARK,
    WRITE_FILE,
    LandlockUnavailable,
    abi_version,
    handled_mask_for_abi,
    rules_for_dirs,
)

SCRIPT = SCRIPTS / "landlock_exec.py"


class LandlockPureTests(unittest.TestCase):
    def test_handled_mask_for_abi(self) -> None:
        self.assertEqual(handled_mask_for_abi(1), 0x1FFF)
        self.assertTrue(handled_mask_for_abi(1) & EXECUTE)
        self.assertTrue(handled_mask_for_abi(2) & (1 << 13))
        self.assertTrue(handled_mask_for_abi(3) & (1 << 14))
        self.assertFalse(handled_mask_for_abi(1) & (1 << 13))
        self.assertFalse(handled_mask_for_abi(2) & (1 << 14))

    def test_rules_for_dirs(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        cwd = root / "camp"
        (cwd / "notes").mkdir(parents=True)
        (cwd / "loot").mkdir()
        (cwd / "work_exec").mkdir()
        repo_fake = root / "repo_fake"
        (repo_fake / "scripts").mkdir(parents=True)
        ro_dir = root / "ro"
        ro_dir.mkdir()
        rules = rules_for_dirs(
            cwd,
            "",
            extra_ro=[repo_fake / "scripts", ro_dir],
            abi=3,
            include_work_exec=True,
        )
        mapping = {path: mask for path, mask in rules}
        cwd_res = cwd.resolve()
        self.assertIn(cwd_res, mapping)
        self.assertFalse(mapping[cwd_res] & EXECUTE)
        work_res = (cwd / "work_exec").resolve()
        self.assertIn(work_res, mapping)
        self.assertTrue(mapping[work_res] & EXECUTE)
        ro_res = ro_dir.resolve()
        self.assertIn(ro_res, mapping)
        self.assertFalse(mapping[ro_res] & WRITE_FILE)
        self.assertFalse(mapping[ro_res] & REFER)
        self.assertTrue(mapping[ro_res] & READ_FILE)
        self.assertTrue(mapping[ro_res] & READ_DIR)
        self.assertNotIn(repo_fake.resolve(), mapping)
        self.assertEqual([str(item[0]) for item in rules], sorted(str(item[0]) for item in rules))

    def test_unavailable_hook_fail_closed_and_fallback(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        marker = root / "marker.txt"
        command = f"printf x > {shlex.quote(str(marker))}"
        env = {**os.environ, "TALOS_LANDLOCK_TEST_FORCE_UNAVAILABLE": "1"}
        with mock.patch.dict(os.environ, {"TALOS_LANDLOCK_TEST_FORCE_UNAVAILABLE": "1"}):
            closed = subprocess.run(
                [sys.executable, str(SCRIPT), "--cwd", str(root), "-c", command],
                cwd=root,
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(closed.returncode, 69, closed.stderr)
            self.assertIn(UNAVAILABLE_MARK, closed.stderr)
            self.assertFalse(marker.exists())
            fallback = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--cwd",
                    str(root),
                    "--fallback-on-unavailable",
                    "-c",
                    command,
                ],
                cwd=root,
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(fallback.returncode, 0, fallback.stderr)
            self.assertIn("AVISO", fallback.stderr)
            self.assertTrue(marker.exists())
            self.assertEqual(marker.read_text(encoding="utf-8"), "x")


@unittest.skipUnless(sys.platform.startswith("linux"), "linux")
class LandlockSystemTests(unittest.TestCase):
    def setUp(self) -> None:
        try:
            abi_version()
        except LandlockUnavailable as exc:
            self.skipTest(f"Landlock no disponible en este kernel: {exc}")
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)

    def test_self_test_cli(self) -> None:
        base = self.root / "selftest"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--self-test", "--cwd", str(base)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_normal_command_denies_harness_env_and_allows_cwd_write(self) -> None:
        repo_fake = self.root / "repo_fake"
        (repo_fake / "scripts").mkdir(parents=True)
        harness_env = repo_fake / "harness.env"
        harness_env.write_text("demo_value=1\n", encoding="utf-8")
        camp = self.root / "camp"
        camp.mkdir()
        out_file = camp / "out.txt"
        code = (
            "import pathlib\n"
            "try:\n"
            f"    pathlib.Path({str(harness_env)!r}).read_text()\n"
            "    print('FILTRADO')\n"
            "except PermissionError:\n"
            "    print('BLOQUEADO_OK')\n"
            f"pathlib.Path({str(out_file)!r}).write_text('ok')\n"
        )
        command = f"{shlex.quote(sys.executable)} -c {shlex.quote(code)}"
        env = {
            **os.environ,
            "TALOS_ROOT": str(repo_fake),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--cwd",
                str(camp),
                "--extra-ro",
                str(REPO / "scripts"),
                "-c",
                command,
            ],
            cwd=camp,
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("BLOQUEADO_OK", proc.stdout)
        self.assertTrue(out_file.exists())


if __name__ == "__main__":
    unittest.main()
