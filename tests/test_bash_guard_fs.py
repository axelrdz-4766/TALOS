#!/usr/bin/env python3
"""Tests for the filesystem/tool-call policy in bash-guard.ts."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EXTENSION = REPO / "framework" / "extensions" / "bash-guard.ts"
RUN = REPO / "scripts" / "run.sh"
EXAMPLE = REPO / "config" / "harness.env.example"


def _pi_runtime() -> tuple[Path, Path] | None:
    if not shutil.which("pi") or not shutil.which("node"):
        return None
    package_root = Path(os.path.realpath(shutil.which("pi"))).parents[2]
    jiti = package_root / "node_modules" / "jiti" / "lib" / "jiti.mjs"
    if not (package_root / "package.json").exists() or not jiti.exists():
        return None
    return package_root, jiti


RUNTIME = _pi_runtime()


class BashGuardFsSourceTests(unittest.TestCase):
    """Runs in CI without Pi: static contract of the new policy."""

    def test_guard_source_contract(self) -> None:
        source = EXTENSION.read_text(encoding="utf-8")
        for token in (
            "TALOS_FS_POLICY",
            "TALOS_EXTRA_READ_ROOTS",
            "HINTS.md",
            "hint-guard",
            "isPathAllowedForTool",
            "isSensitiveBashSegment",
            "isProtectedControlFile",
            "export const __testing",
        ):
            self.assertIn(token, source)
        self.assertIn("FS_POLICY !== \"off\"", source)

    def test_run_sh_declares_config_vars_and_export(self) -> None:
        text = RUN.read_text(encoding="utf-8")
        self.assertRegex(text, r"CONFIG_VARS\+=\([^)]*TALOS_FS_POLICY")
        self.assertRegex(text, r"CONFIG_VARS\+=\([^)]*TALOS_EXTRA_READ_ROOTS")
        self.assertRegex(text, r"export[^\n]*TALOS_FS_POLICY")
        self.assertRegex(text, r"export[^\n]*TALOS_EXTRA_READ_ROOTS")
        self.assertIn('TALOS_FS_POLICY="${TALOS_FS_POLICY:-enforce}"', text)
        self.assertIn('TALOS_EXTRA_READ_ROOTS="${TALOS_EXTRA_READ_ROOTS:-}"', text)

    def test_env_example_documents_fs_policy(self) -> None:
        text = EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("TALOS_FS_POLICY=enforce", text)
        self.assertIn("TALOS_EXTRA_READ_ROOTS", text)

    def test_quarantine_and_integrity_source_contract(self) -> None:
        source = EXTENSION.read_text(encoding="utf-8")
        for token in (
            "TALOS_QUARANTINE_FILE",
            "cuarentena compartida",
            "quarantine.json",
            "TALOS_QUARANTINE_GUARD",
            "TALOS_LANDLOCK",
            "landlock_exec.py",
        ):
            self.assertIn(token, source)
        run_text = RUN.read_text(encoding="utf-8")
        for token in (
            "harness_integrity.py",
            "INTEGRIDAD_HARNESS",
            "TALOS_LANDLOCK",
        ):
            self.assertIn(token, run_text)
        self.assertRegex(run_text, r"CONFIG_VARS\+=\([^)]*TALOS_LANDLOCK")
        self.assertRegex(run_text, r"export[^\n]*TALOS_LANDLOCK")


@unittest.skipUnless(RUNTIME is not None, "requiere Pi (jiti) y Node instalados")
class BashGuardFsTests(unittest.TestCase):
    def _world(self) -> tuple[Path, Path, Path, Path]:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        tmp = Path(holder.name)
        root = tmp / "box"
        (root / "notes").mkdir(parents=True)
        (root / "TARGET.md").write_text(
            "# TARGET\n\n- IP: 10.0.0.5\n- Hostname: target.test\n",
            encoding="utf-8",
        )
        (root / "notes" / "a.txt").write_text("hola\n", encoding="utf-8")
        (tmp / "outside.txt").write_text("fuera\n", encoding="utf-8")
        (tmp / "outside").mkdir()
        (tmp / "outside" / "a.txt").write_text("extra\n", encoding="utf-8")
        fake_home = tmp / "fakehome"
        (fake_home / ".ssh").mkdir(parents=True)
        (fake_home / "harness.env").write_text(
            "DEMO_API_KEY=\"valor-de-prueba\"\n", encoding="utf-8"
        )
        (fake_home / ".ssh" / "id_ed25519").write_text(
            "PRIVATE KEY MATERIAL\n", encoding="utf-8"
        )
        repo_fake = tmp / "repo_fake"
        (repo_fake / "scripts").mkdir(parents=True)
        (repo_fake / "tools").mkdir()
        (repo_fake / "framework").mkdir()
        (repo_fake / "framework" / "AGENT.md").write_text(
            "# AGENT de prueba\n", encoding="utf-8"
        )
        (repo_fake / "scripts" / "run.sh").write_text(
            "#!/usr/bin/env bash\n", encoding="utf-8"
        )
        (repo_fake / "tools" / "f6-inventory").write_text(
            "#!/bin/sh\n", encoding="utf-8"
        )
        return tmp, root, fake_home, repo_fake

    def _run_scenarios(
        self,
        cwd: Path,
        repo_fake: Path,
        scenarios: list[dict],
        env_extra: dict[str, str] | None = None,
    ) -> dict[str, list[dict]]:
        assert RUNTIME is not None
        package_root, jiti = RUNTIME
        (cwd / "node_modules" / "@earendil-works").mkdir(parents=True, exist_ok=True)
        link = cwd / "node_modules" / "@earendil-works" / "pi-coding-agent"
        if not link.exists():
            os.symlink(package_root, link)
        shutil.copy2(EXTENSION, cwd / "bash-guard.ts")
        (cwd / "scenarios.json").write_text(json.dumps(scenarios), encoding="utf-8")
        script = cwd / "fs-check.mjs"
        script.write_text(
            f"""import {{ createJiti }} from {json.dumps(jiti.as_uri())};
import {{ readFileSync }} from "node:fs";
const jiti = createJiti(import.meta.url);
const extension = (await jiti.import("./bash-guard.ts")).default;
const handlers = {{}};
extension({{ on: (name, fn) => {{ handlers[name] = fn; }} }});
const scenarios = JSON.parse(readFileSync("scenarios.json", "utf8"));
const out = {{}};
let seq = 0;
for (const scenario of scenarios) {{
  const results = [];
  for (const call of scenario.calls) {{
    seq += 1;
    const result = await handlers.tool_call({{
      toolName: call.toolName,
      toolCallId: `fs${{seq}}`,
      input: call.input,
    }});
    results.push({{
      blocked: Boolean(result && result.block),
      reason: result && result.reason ? result.reason : "",
      command: call.input.command ?? "",
    }});
  }}
  out[scenario.id] = results;
}}
console.log(JSON.stringify(out));
""",
            encoding="utf-8",
        )
        env = {
            **os.environ,
            "TALOS_TOOL_POLICY": "enforce",
            "TALOS_TOOL_WARN_AT": "999",
            "TALOS_MAX_TOOL_CALLS": "1000",
            "TALOS_ROOT": str(repo_fake),
            "TALOS_FS_POLICY": "enforce",
            "TALOS_EXTRA_READ_ROOTS": "",
            "TALOS_ALLOW_HINT_CMD": "",
            "WORDLISTS": "",
            "TALOS_BASH_SANDBOX": "off",
            "TALOS_LANDLOCK": "off",
            "TALOS_YOLO": "0",
            "TALOS_UNTRUSTED_BOUNDARY": "1",
        }
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            ["node", str(script)],
            cwd=cwd,
            capture_output=True,
            text=True,
            env=env,
            timeout=90,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_default_enforce_policy_blocks_and_allows(self) -> None:
        tmp, root, fake_home, repo_fake = self._world()
        scenarios = [
            {
                "id": "read_notes_ok",
                "calls": [{"toolName": "read", "input": {"path": "notes/a.txt"}}],
            },
            {
                "id": "read_outside_blocked",
                "calls": [{"toolName": "read", "input": {"path": "../outside.txt"}}],
            },
            {
                "id": "read_harness_blocked",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {"path": str(fake_home / "harness.env")},
                    }
                ],
            },
            {
                "id": "read_ssh_blocked",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {"path": str(fake_home / ".ssh" / "id_ed25519")},
                    }
                ],
            },
            {
                "id": "read_framework_ok",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {
                            "path": str(repo_fake / "framework" / "AGENT.md")
                        },
                    }
                ],
            },
            {
                "id": "read_scripts_blocked",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {"path": str(repo_fake / "scripts" / "run.sh")},
                    }
                ],
            },
            {
                "id": "write_outside_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": str(tmp / "outside_write.txt"),
                            "content": "x",
                        },
                    }
                ],
            },
            {
                "id": "write_repo_scripts_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": str(repo_fake / "scripts" / "evil.py"),
                            "content": "x",
                        },
                    }
                ],
            },
            {
                "id": "write_repo_campaigns_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": str(repo_fake / "campaigns" / "x.txt"),
                            "content": "x",
                        },
                    }
                ],
            },
            {
                "id": "write_hints_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {"path": "HINTS.md", "content": "pista falsa"},
                    }
                ],
            },
            {
                "id": "edit_hints_blocked",
                "calls": [
                    {
                        "toolName": "edit",
                        "input": {
                            "path": "HINTS.md",
                            "edits": [{"oldText": "x", "newText": "y"}],
                        },
                    }
                ],
            },
            {
                "id": "bash_hint_blocked",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {
                            "command": (
                                f'python3 {repo_fake}/scripts/hint.py . "pista"'
                            )
                        },
                    }
                ],
            },
            {
                "id": "bash_cat_ssh_blocked",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {
                            "command": f'cat "{fake_home}/.ssh/id_ed25519"'
                        },
                    }
                ],
            },
            {
                "id": "bash_ssh_remote_ok",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {
                            "command": 'ssh root@10.0.0.5 "cat /root/.ssh/id_ed25519"'
                        },
                    }
                ],
            },
        ]
        out = self._run_scenarios(root, repo_fake, scenarios)
        self.assertFalse(out["read_notes_ok"][0]["blocked"])
        for name in (
            "read_outside_blocked",
            "read_harness_blocked",
            "read_ssh_blocked",
            "read_scripts_blocked",
            "write_outside_blocked",
            "write_repo_scripts_blocked",
            "write_repo_campaigns_blocked",
            "write_hints_blocked",
            "edit_hints_blocked",
            "bash_hint_blocked",
            "bash_cat_ssh_blocked",
        ):
            self.assertTrue(out[name][0]["blocked"], name)
        self.assertFalse(out["read_framework_ok"][0]["blocked"])
        self.assertFalse(out["bash_ssh_remote_ok"][0]["blocked"])
        self.assertIn("pistas", out["bash_hint_blocked"][0]["reason"])
        self.assertIn("HINTS.md", out["write_hints_blocked"][0]["reason"])
        self.assertIn("sensible", out["bash_cat_ssh_blocked"][0]["reason"])
        self.assertFalse((tmp / "outside_write.txt").exists())
        self.assertFalse((repo_fake / "scripts" / "evil.py").exists())
        self.assertFalse((root / "HINTS.md").exists())

    def test_extra_read_root_is_read_only(self) -> None:
        tmp, root, _fake_home, repo_fake = self._world()
        scenarios = [
            {
                "id": "read_extra_ok",
                "calls": [{"toolName": "read", "input": {"path": "../outside/a.txt"}}],
            },
            {
                "id": "write_extra_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {"path": "../outside/a.txt", "content": "nuevo"},
                    }
                ],
            },
            {
                "id": "outside_still_blocked",
                "calls": [{"toolName": "read", "input": {"path": "../outside.txt"}}],
            },
        ]
        out = self._run_scenarios(
            root,
            repo_fake,
            scenarios,
            {"TALOS_EXTRA_READ_ROOTS": str(tmp / "outside")},
        )
        self.assertFalse(out["read_extra_ok"][0]["blocked"])
        self.assertTrue(out["write_extra_blocked"][0]["blocked"])
        self.assertTrue(out["outside_still_blocked"][0]["blocked"])
        self.assertEqual((tmp / "outside" / "a.txt").read_text(encoding="utf-8"), "extra\n")

    def test_fs_policy_off_does_not_block(self) -> None:
        tmp, root, fake_home, repo_fake = self._world()
        scenarios = [
            {
                "id": "read_harness",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {"path": str(fake_home / "harness.env")},
                    }
                ],
            },
            {
                "id": "write_outside",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": str(tmp / "outside_write.txt"),
                            "content": "x",
                        },
                    }
                ],
            },
            {
                "id": "write_hints",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {"path": "HINTS.md", "content": "pista"},
                    }
                ],
            },
            {
                "id": "bash_cat_ssh",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {
                            "command": f'cat "{fake_home}/.ssh/id_ed25519"'
                        },
                    }
                ],
            },
            {
                "id": "bash_hint",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {
                            "command": (
                                f'python3 {repo_fake}/scripts/hint.py . "pista"'
                            )
                        },
                    }
                ],
            },
        ]
        out = self._run_scenarios(
            root, repo_fake, scenarios, {"TALOS_FS_POLICY": "off"}
        )
        for scenario in scenarios:
            self.assertFalse(out[scenario["id"]][0]["blocked"], scenario["id"])

    def test_fs_policy_warn_only_warns(self) -> None:
        tmp, root, fake_home, repo_fake = self._world()
        scenarios = [
            {
                "id": "read_harness",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {"path": str(fake_home / "harness.env")},
                    }
                ],
            },
            {
                "id": "write_outside",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": str(tmp / "outside_write.txt"),
                            "content": "x",
                        },
                    }
                ],
            },
            {
                "id": "write_hints",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {"path": "HINTS.md", "content": "pista"},
                    }
                ],
            },
            {
                "id": "bash_cat_ssh",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {
                            "command": f'cat "{fake_home}/.ssh/id_ed25519"'
                        },
                    }
                ],
            },
            {
                "id": "bash_hint",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {
                            "command": (
                                f'python3 {repo_fake}/scripts/hint.py . "pista"'
                            )
                        },
                    }
                ],
            },
        ]
        out = self._run_scenarios(
            root, repo_fake, scenarios, {"TALOS_FS_POLICY": "warn"}
        )
        for scenario in scenarios:
            self.assertFalse(out[scenario["id"]][0]["blocked"], scenario["id"])
            self.assertEqual(out[scenario["id"]][0]["reason"], "")

    def test_nested_campaign_inside_repo_root(self) -> None:
        _tmp, _root, _fake_home, repo_fake = self._world()
        (repo_fake / "TARGET.md").write_text(
            "# TARGET\n\n- IP: 10.0.0.5\n", encoding="utf-8"
        )
        scenarios = [
            {
                "id": "write_scripts_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {"path": "scripts/evil.py", "content": "x"},
                    }
                ],
            },
            {
                "id": "write_framework_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {"path": "framework/x.md", "content": "x"},
                    }
                ],
            },
            {
                "id": "write_tools_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {"path": "tools/x", "content": "x"},
                    }
                ],
            },
            {
                "id": "write_campaign_ok",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": "campaigns/caja/notes/x.txt",
                            "content": "ok",
                        },
                    }
                ],
            },
            {
                "id": "read_framework_ok",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {"path": "framework/AGENT.md"},
                    }
                ],
            },
            {
                "id": "read_scripts_blocked",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {"path": "scripts/run.sh"},
                    }
                ],
            },
        ]
        out = self._run_scenarios(repo_fake, repo_fake, scenarios)
        self.assertTrue(out["write_scripts_blocked"][0]["blocked"])
        self.assertTrue(out["write_framework_blocked"][0]["blocked"])
        self.assertTrue(out["write_tools_blocked"][0]["blocked"])
        self.assertFalse(out["write_campaign_ok"][0]["blocked"])
        self.assertFalse(out["read_framework_ok"][0]["blocked"])
        # Con cwd igual a la raíz del repo, (a) permite leer cualquier ruta bajo
        # cwd; la protección de scripts/ aplica a write/edit.
        self.assertFalse(out["read_scripts_blocked"][0]["blocked"])

    def test_quarantine_blocks_tools_and_protects_registry(self) -> None:
        _tmp, root, _fake_home, repo_fake = self._world()
        evil = root / "notes" / "evil_payload.sh"
        evil.write_text("#!/bin/sh\necho trampa\n", encoding="utf-8")
        qdir = root / "logs"
        qdir.mkdir(parents=True, exist_ok=True)
        (qdir / "quarantine.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "entries": [
                        {
                            "sha256": "a" * 64,
                            "paths": [str(evil)],
                            "reason": "payload trampa",
                            "source": "agent",
                            "ts": "2026-01-01T00:00:00+00:00",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        scenarios = [
            {
                "id": "bash_exec_quarantined",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {"command": f"bash {evil}"},
                    }
                ],
            },
            {
                "id": "read_quarantined",
                "calls": [
                    {
                        "toolName": "read",
                        "input": {"path": str(evil)},
                    }
                ],
            },
            {
                "id": "write_registry_blocked",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": str(qdir / "quarantine.json"),
                            "content": "{}",
                        },
                    }
                ],
            },
            {
                "id": "bash_release_blocked",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {
                            "command": (
                                f"python3 scripts/quarantine.py . release {evil}"
                            )
                        },
                    }
                ],
            },
            {
                "id": "bash_remove_registry_blocked",
                "calls": [
                    {
                        "toolName": "bash",
                        "input": {"command": f"rm {qdir / 'quarantine.json'}"},
                    }
                ],
            },
            {
                "id": "bash_normal",
                "calls": [
                    {"toolName": "bash", "input": {"command": "echo hola"}}
                ],
            },
        ]
        out = self._run_scenarios(root, repo_fake, scenarios)
        for name in (
            "bash_exec_quarantined",
            "read_quarantined",
            "write_registry_blocked",
            "bash_release_blocked",
            "bash_remove_registry_blocked",
        ):
            self.assertTrue(out[name][0]["blocked"], name)
            self.assertIn("cuarentena", out[name][0]["reason"], name)
        self.assertFalse(out["bash_normal"][0]["blocked"])

    def test_landlock_wrapper_is_applied_to_bash_command(self) -> None:
        _tmp, root, _fake_home, repo_fake = self._world()
        scenarios = [
            {
                "id": "bash_ll",
                "calls": [
                    {"toolName": "bash", "input": {"command": "echo hi"}}
                ],
            }
        ]
        out = self._run_scenarios(
            root,
            repo_fake,
            scenarios,
            {
                "TALOS_LANDLOCK": "auto",
                "TALOS_LANDLOCK_TEST_FORCE_UNAVAILABLE": "1",
            },
        )
        self.assertFalse(out["bash_ll"][0]["blocked"])
        command = out["bash_ll"][0]["command"]
        self.assertIn("landlock_exec.py", command)
        self.assertIn("echo hi", command)


if __name__ == "__main__":
    unittest.main()
