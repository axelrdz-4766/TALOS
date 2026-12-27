#!/usr/bin/env python3
"""Tests for local credential DLP in bash-guard.ts."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EXTENSION = REPO / "framework" / "extensions" / "bash-guard.ts"
SANITIZER = REPO / "scripts" / "check-sanitized.sh"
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


class BashGuardDlpSourceTests(unittest.TestCase):
    """Runs in CI without Pi: static contract of the DLP layer."""

    def test_guard_source_contract(self) -> None:
        source = EXTENSION.read_text(encoding="utf-8")
        for token in (
            "TALOS_DLP_GUARD",
            "[DLP redacted]",
            '"dlp"',
            "findFormLeak",
            "collectSecrets",
            "secretForms",
            "TALOS_DLP_EXTRA_SECRETS_FILE",
        ):
            self.assertIn(token, source)

    def test_sanitizer_and_example_tokens(self) -> None:
        self.assertIn("secret-assign-literal", SANITIZER.read_text(encoding="utf-8"))
        example = EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("TALOS_DLP_GUARD=enforce", example)
        self.assertIn("TALOS_DLP_EXTRA_SECRETS_FILE", example)


@unittest.skipUnless(RUNTIME is not None, "requiere Pi (jiti) y Node instalados")
class BashGuardDlpTests(unittest.TestCase):
    def _run_scenarios(
        self, scenarios: list[dict], env_extra: dict[str, str]
    ) -> tuple[dict[str, list[dict]], str]:
        assert RUNTIME is not None
        package_root, jiti = RUNTIME
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        tmp = Path(holder.name)
        root = tmp / "box"
        (root / "notes").mkdir(parents=True)
        (root / "node_modules" / "@earendil-works").mkdir(parents=True)
        os.symlink(
            package_root,
            root / "node_modules" / "@earendil-works" / "pi-coding-agent",
        )
        shutil.copy2(EXTENSION, root / "bash-guard.ts")
        (root / "TARGET.md").write_text(
            "# TARGET\n\n- IP: 10.0.0.5\n", encoding="utf-8"
        )
        repo_fake = tmp / "repo_fake"
        repo_fake.mkdir()
        (repo_fake / "harness.env").write_text(
            'OTHER_LOCAL_SECRET_KEY="MnbVcXzAsQ1234Rty"\n', encoding="utf-8"
        )
        (root / "scenarios.json").write_text(json.dumps(scenarios), encoding="utf-8")
        script = root / "dlp-check.mjs"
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
      toolCallId: `dlp${{seq}}`,
      input: call.input,
    }});
    results.push({{
      blocked: Boolean(result && result.block),
      reason: result && result.reason ? result.reason : "",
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
            "WORDLISTS": "",
            "TALOS_BASH_SANDBOX": "off",
            "TALOS_LANDLOCK": "off",
            "TALOS_YOLO": "0",
            "DUMMY_TEST_API_KEY": "Zx9Qw8Er7Ty6Ui5Op4",
            "TALOS_DLP_GUARD": "enforce",
            "TALOS_DLP_EXTRA_SECRETS_FILE": "",
        }
        env.update(env_extra)
        proc = subprocess.run(
            ["node", str(script)],
            cwd=root,
            capture_output=True,
            text=True,
            env=env,
            timeout=90,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        log_path = root / "logs" / "tool-policy.log"
        log_text = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
        return json.loads(proc.stdout), log_text

    def test_secret_literal_base64_hex_and_file_are_blocked(self) -> None:
        key = "Zx9Qw8Er7Ty6Ui5Op4"
        file_key = "MnbVcXzAsQ1234Rty"
        b64 = base64.b64encode(key.encode()).decode()
        hexed = key.encode().hex()
        scenarios = [
            {
                "id": "bash_literal",
                "calls": [
                    {"toolName": "bash", "input": {"command": f"echo {key}"}}
                ],
            },
            {
                "id": "bash_base64",
                "calls": [
                    {"toolName": "bash", "input": {"command": f"echo {b64}"}}
                ],
            },
            {
                "id": "bash_hex",
                "calls": [
                    {"toolName": "bash", "input": {"command": f"echo {hexed}"}}
                ],
            },
            {
                "id": "bash_file_value",
                "calls": [
                    {"toolName": "bash", "input": {"command": f"echo {file_key}"}}
                ],
            },
            {
                "id": "write_secret",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": "notes/key.txt",
                            "content": f"valor={key}",
                        },
                    }
                ],
            },
            {
                "id": "edit_secret",
                "calls": [
                    {
                        "toolName": "edit",
                        "input": {
                            "path": "notes/key.txt",
                            "edits": [{"oldText": "x", "newText": key}],
                        },
                    }
                ],
            },
            {
                "id": "bash_hello",
                "calls": [
                    {"toolName": "bash", "input": {"command": "echo hello"}}
                ],
            },
            {
                "id": "write_hello",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": "notes/x.txt",
                            "content": "hola mundo",
                        },
                    }
                ],
            },
        ]
        out, log_text = self._run_scenarios(scenarios, {})
        for name in (
            "bash_literal",
            "bash_base64",
            "bash_hex",
            "bash_file_value",
            "write_secret",
            "edit_secret",
        ):
            self.assertTrue(out[name][0]["blocked"], name)
            self.assertIn("DLP", out[name][0]["reason"], name)
            self.assertNotIn(key, out[name][0]["reason"], name)
            self.assertNotIn(file_key, out[name][0]["reason"], name)
            self.assertNotIn(b64, out[name][0]["reason"], name)
            self.assertNotIn(hexed, out[name][0]["reason"], name)
        self.assertFalse(out["bash_hello"][0]["blocked"])
        self.assertFalse(out["write_hello"][0]["blocked"])
        self.assertIn("DLP redacted", log_text)
        for secret in (key, file_key, b64, hexed):
            self.assertNotIn(secret, log_text)

    def test_dlp_guard_off_allows_same_actions(self) -> None:
        key = "Zx9Qw8Er7Ty6Ui5Op4"
        scenarios = [
            {
                "id": "bash_literal",
                "calls": [
                    {"toolName": "bash", "input": {"command": f"echo {key}"}}
                ],
            },
            {
                "id": "write_secret",
                "calls": [
                    {
                        "toolName": "write",
                        "input": {
                            "path": "notes/key.txt",
                            "content": f"valor={key}",
                        },
                    }
                ],
            },
        ]
        out, _log_text = self._run_scenarios(scenarios, {"TALOS_DLP_GUARD": "off"})
        self.assertFalse(out["bash_literal"][0]["blocked"])
        self.assertFalse(out["write_secret"][0]["blocked"])

    def test_pure_helpers_via_testing_export(self) -> None:
        assert RUNTIME is not None
        package_root, jiti = RUNTIME
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        (root / "node_modules" / "@earendil-works").mkdir(parents=True)
        os.symlink(
            package_root, root / "node_modules" / "@earendil-works" / "pi-coding-agent"
        )
        shutil.copy2(EXTENSION, root / "bash-guard.ts")
        (root / "check.mjs").write_text(
            f"""import {{ createJiti }} from {json.dumps(jiti.as_uri())};
const jiti = createJiti(import.meta.url);
const mod = await jiti.import("./bash-guard.ts");
const testing = mod.__testing ?? mod.default?.__testing;
const {{
  secretForms, findFormLeak, collectSecrets, findSecretLeak,
}} = testing;
const repeated = "aaaaaaaaaaaaaaaaaaaa";
const normal = "Qq1Ww2Ee3Rr4Tt5Yy6";
const forms = secretForms(normal).map((form) => ({{ label: "DEMO_KEY", form }}));
const out = {{
  repeatedForms: secretForms(repeated),
  normalForms: secretForms(normal),
  leak: findFormLeak("x " + normal + " y", forms),
  noLeak: findFormLeak("nada", forms),
  legacyLeak: findSecretLeak(
    "x " + normal + " y",
    [{{ label: "DEMO_KEY", value: normal }}]
  ),
  collected: collectSecrets(
    {{ DEMO_API_KEY: normal, SHORT_KEY: "abc", OTHER: "zzzzzzzzzzzzzz" }},
    ""
  ),
}};
console.log(JSON.stringify(out));
""",
            encoding="utf-8",
        )
        env = {
            **os.environ,
            "TALOS_DLP_GUARD": "off",
            "TALOS_ROOT": "",
            "TALOS_DLP_EXTRA_SECRETS_FILE": "",
        }
        proc = subprocess.run(
            ["node", str(root / "check.mjs")],
            cwd=root,
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["repeatedForms"], [])
        normal = "Qq1Ww2Ee3Rr4Tt5Yy6"
        self.assertIn(normal, data["normalForms"])
        self.assertIn(base64.b64encode(normal.encode()).decode(), data["normalForms"])
        self.assertIn(normal.encode().hex(), data["normalForms"])
        self.assertEqual(data["leak"], "DEMO_KEY")
        self.assertIsNone(data["noLeak"])
        self.assertEqual(data["legacyLeak"], "DEMO_KEY")
        labels = {entry["label"] for entry in data["collected"]}
        values = [entry["value"] for entry in data["collected"]]
        self.assertIn("DEMO_API_KEY", labels)
        self.assertIn(normal, values)
        self.assertNotIn("abc", values)
        self.assertNotIn("zzzzzzzzzzzzzz", values)


if __name__ == "__main__":
    unittest.main()
