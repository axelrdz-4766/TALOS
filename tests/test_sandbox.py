#!/usr/bin/env python3
"""Tests for the optional bubblewrap sandbox (M3.1)."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WRAPPER = REPO / "tools" / "sandbox-exec"
EXTENSION = REPO / "framework" / "extensions" / "bash-guard.ts"


def _pi_runtime() -> tuple[Path, Path] | None:
    if not shutil.which("pi") or not shutil.which("node"):
        return None
    package_root = Path(os.path.realpath(shutil.which("pi"))).parents[2]
    jiti = package_root / "node_modules" / "jiti" / "lib" / "jiti.mjs"
    if not (package_root / "package.json").exists() or not jiti.exists():
        return None
    return package_root, jiti


RUNTIME = _pi_runtime()


class SandboxSourceTests(unittest.TestCase):
    def test_wrapper_and_guard_contract(self) -> None:
        wrapper = WRAPPER.read_text(encoding="utf-8")
        for token in (
            "bwrap",
            "--ro-bind / /",
            "--bind \"$workdir\" \"$workdir\"",
            "--unshare-net",
            "TALOS_SANDBOX_NET",
        ):
            self.assertIn(token, wrapper)
        guard = EXTENSION.read_text(encoding="utf-8")
        for token in (
            "TALOS_BASH_SANDBOX",
            "TALOS_SANDBOX_WRAPPER",
            "sandbox-exec",
            "shellQuote",
        ):
            self.assertIn(token, guard)


class SandboxWrapperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        (self.campaign / "logs").mkdir(parents=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.args_file = self.root / "bwrap-args.txt"
        fake = self.bin / "bwrap"
        fake.write_text(
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > \"$FAKE_BWRAP_ARGS\"\nexit 0\n",
            encoding="utf-8",
        )
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_wrapper(self, command: str, net: str = "share") -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ.get('PATH', '')}",
            "FAKE_BWRAP_ARGS": str(self.args_file),
            "TALOS_SANDBOX_NET": net,
        }
        return subprocess.run(
            ["/bin/bash", str(WRAPPER), command],
            cwd=self.campaign, capture_output=True, text=True, env=env, timeout=30,
        )

    def args(self) -> list[str]:
        return self.args_file.read_text(encoding="utf-8").splitlines()

    def test_wrapper_builds_readonly_root_rw_campaign_and_network_mode(self) -> None:
        proc = self.run_wrapper("echo hi", net="none")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        args = self.args()
        self.assertEqual(args[:3], ["--ro-bind", "/", "/"])
        bind_index = args.index("--bind")
        self.assertEqual(args[bind_index + 1], str(self.campaign))
        self.assertEqual(args[bind_index + 2], str(self.campaign))
        self.assertIn("--unshare-net", args)
        self.assertEqual(args[-4:], ["--", "/bin/bash", "-c", "echo hi"])

        proc = self.run_wrapper("echo hi", net="share")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("--unshare-net", self.args())

    def test_wrapper_fails_cleanly_without_bubblewrap(self) -> None:
        env = {**os.environ, "PATH": str(self.root / "empty")}
        (self.root / "empty").mkdir()
        proc = subprocess.run(
            ["/bin/bash", str(WRAPPER), "echo hi"],
            cwd=self.campaign, capture_output=True, text=True, env=env, timeout=30,
        )
        self.assertEqual(proc.returncode, 127)
        self.assertIn("bubblewrap", proc.stderr)


@unittest.skipUnless(shutil.which("bwrap"), "requiere bubblewrap")
class SandboxRuntimeTests(unittest.TestCase):
    def test_campaign_is_writable_and_root_is_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            (campaign / "logs").mkdir(parents=True)
            proc = subprocess.run(
                [
                    "/bin/bash",
                    str(WRAPPER),
                    "echo ok > logs/sandbox.txt; (touch /etc/talos-sandbox-nope 2>/dev/null && echo WRITABLE || echo READONLY)",
                ],
                cwd=campaign, capture_output=True, text=True, timeout=60,
            )
            if proc.returncode != 0 and (
                "No permissions" in proc.stderr or "Operation not permitted" in proc.stderr
            ):
                self.skipTest(f"bubblewrap no disponible en este entorno: {proc.stderr.strip()}")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("READONLY", proc.stdout)
            self.assertEqual((campaign / "logs" / "sandbox.txt").read_text(encoding="utf-8").strip(), "ok")


@unittest.skipUnless(RUNTIME is not None, "requiere Pi (jiti) y Node instalados")
class SandboxGuardTests(unittest.TestCase):
    def _call_guard(self, env_extra: dict[str, str]) -> dict:
        assert RUNTIME is not None
        package_root, jiti = RUNTIME
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "node_modules" / "@earendil-works").mkdir(parents=True)
            os.symlink(package_root, root / "node_modules" / "@earendil-works" / "pi-coding-agent")
            shutil.copy2(EXTENSION, root / "bash-guard.ts")
            (root / "wrapper").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (root / "wrapper").chmod(0o755)
            script = root / "check.mjs"
            script.write_text(
                f"""import {{ createJiti }} from {json.dumps(jiti.as_uri())};
import {{ writeFileSync }} from "node:fs";
const jiti = createJiti(import.meta.url);
const extension = (await jiti.import("./bash-guard.ts")).default;
const handlers = {{}};
extension({{ on: (name, fn) => {{ handlers[name] = fn; }} }});
const input = {{ command: "echo hi" }};
const call = await handlers.tool_call({{ toolName: "bash", toolCallId: "sandbox-1", input }});
console.log(JSON.stringify({{
  blocked: Boolean(call && call.block),
  reason: call && call.reason ? call.reason : "",
  command: input.command,
}}));
""",
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "TALOS_BASH_SANDBOX": "bwrap",
                "TALOS_SANDBOX_WRAPPER": str(root / "wrapper"),
                "TALOS_TOOL_POLICY": "enforce",
                "TALOS_TOOL_WARN_AT": "999",
                "TALOS_MAX_TOOL_CALLS": "1000",
                **env_extra,
            }
            proc = subprocess.run(
                ["node", str(script)], cwd=root, capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)

    def test_guard_wraps_bash_command_when_sandbox_is_enabled(self) -> None:
        result = self._call_guard({})
        self.assertFalse(result["blocked"], result)
        self.assertIn("wrapper", result["command"])
        self.assertIn("echo hi", result["command"])

    def test_guard_blocks_when_wrapper_is_missing(self) -> None:
        result = self._call_guard({"TALOS_SANDBOX_WRAPPER": "/nonexistent/sandbox-exec"})
        self.assertTrue(result["blocked"], result)
        self.assertIn("Sandbox", result["reason"])


if __name__ == "__main__":
    unittest.main()
