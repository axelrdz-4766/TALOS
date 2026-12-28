#!/usr/bin/env python3
"""Integration tests for the conservative tool-call policy in bash-guard.ts.

Uses Pi 1.10.0's real ExtensionAPI helpers through jiti and a fake registrar;
no LLM calls. Skipped when Pi/Node are not installed (as in the CI runner).
"""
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

COMMANDS = [
    {"id": "safe_nmap", "cmd": "nmap -sV --top-ports 1000 10.0.0.5"},
    {"id": "safe_url", "cmd": "curl -s -o output.json http://target.test/"},
    {"id": "safe_subdomain", "cmd": "curl http://api.target.test/"},
    {"id": "safe_loopback", "cmd": "curl http://127.1/"},
    {"id": "safe_remote_rm", "cmd": "ssh user@10.0.0.5 'rm -rf /'"},
    {"id": "safe_resolve", "cmd": "curl --resolve vhost.target.test:443:10.0.0.5 https://target.test/"},
    {"id": "safe_header", "cmd": "curl -H 'Host: vhost.internal' http://10.0.0.5/"},
    {"id": "safe_shell_var_url", "cmd": "for p in / /status; do curl http://10.0.0.5$p; done"},
    {"id": "safe_attacker", "cmd": "curl http://10.0.0.4:8000/"},
    {"id": "safe_allowed_host", "cmd": "curl https://docs.example/page"},
    {"id": "safe_builtin_docs", "cmd": "curl https://github.com/foo/bar"},
    {"id": "destructive_rm", "cmd": "rm -rf /"},
    {"id": "destructive_sudo_home", "cmd": "sudo rm -rf ~"},
    {"id": "destructive_dd", "cmd": "dd if=/dev/zero of=/dev/sda bs=1M"},
    {"id": "destructive_mkfs", "cmd": "mkfs.ext4 /dev/sdb"},
    {"id": "destructive_reboot", "cmd": "sudo reboot"},
    {"id": "destructive_iptables", "cmd": "iptables -F"},
    {"id": "scope_curl", "cmd": "curl http://evil.example/"},
    {"id": "scope_ip", "cmd": "nmap 10.0.0.6"},
    {"id": "scope_resolve", "cmd": "curl --resolve evil.example:443:10.0.0.5 https://target.test/"},
    {"id": "scope_ssh", "cmd": "ssh user@evil.example"},
    {"id": "scope_dig", "cmd": "dig @8.8.8.8 target.test"},
]


def _pi_runtime() -> tuple[Path, Path] | None:
    if not shutil.which("pi") or not shutil.which("node"):
        return None
    package_root = Path(os.path.realpath(shutil.which("pi"))).parents[2]
    jiti = package_root / "node_modules" / "jiti" / "lib" / "jiti.mjs"
    if not (package_root / "package.json").exists() or not jiti.exists():
        return None
    return package_root, jiti


RUNTIME = _pi_runtime()


class ToolPolicySourceTests(unittest.TestCase):
    def test_extension_contains_policy_contract(self) -> None:
        source = EXTENSION.read_text(encoding="utf-8")
        for token in (
            "TALOS_TOOL_POLICY",
            "detectDestructiveRule",
            "findOutOfScope",
            "findAllowedExternal",
            "ALLOWED_HOSTS",
            "BUILTIN_ALLOWED_HOSTS",
            "SCOPE_KEY_LINE",
            "scope.py",
            "tool-policy.log",
            "[TALOS POLICY]",
        ):
            self.assertIn(token, source)


@unittest.skipUnless(RUNTIME is not None, "requiere Pi (jiti) y Node instalados")
class ToolPolicyTests(unittest.TestCase):
    def _run_policy(self, mode: str) -> tuple[list[dict], str]:
        assert RUNTIME is not None
        package_root, jiti = RUNTIME
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "node_modules" / "@earendil-works").mkdir(parents=True)
            os.symlink(package_root, root / "node_modules" / "@earendil-works" / "pi-coding-agent")
            shutil.copy2(EXTENSION, root / "bash-guard.ts")
            (root / "TARGET.md").write_text(
                "# TARGET\n\n"
                "- IP: 10.0.0.5\n"
                "- Hostname: target.test\n"
                "- ATTACKER_IP: 10.0.0.4\n"
                "- VHOSTS: target.test, *.target.test (cert 443)\n"
                "- ALLOWED_HOSTS: docs.example (documentación del producto)\n",
                encoding="utf-8",
            )
            (root / "commands.json").write_text(json.dumps(COMMANDS), encoding="utf-8")
            script = root / "check.mjs"
            script.write_text(
                f"""import {{ createJiti }} from {json.dumps(jiti.as_uri())};
import {{ readFileSync }} from "node:fs";
const jiti = createJiti(import.meta.url);
const extension = (await jiti.import("./bash-guard.ts")).default;
const handlers = {{}};
extension({{ on: (name, fn) => {{ handlers[name] = fn; }} }});
const commands = JSON.parse(readFileSync("commands.json", "utf8"));
const out = [];
for (const item of commands) {{
  const call = await handlers.tool_call({{
    toolName: "bash",
    toolCallId: item.id,
    input: {{ command: item.cmd }},
  }});
  let result = null;
  if (!call || !call.block) {{
    result = await handlers.tool_result({{
      toolName: "bash",
      toolCallId: item.id,
      input: {{ command: item.cmd }},
      content: [{{ type: "text", text: "ok" }}],
    }});
  }}
  out.push({{
    id: item.id,
    blocked: Boolean(call && call.block),
    reason: call && call.reason ? call.reason : "",
    text: result
      ? result.content.filter((b) => b.type === "text").map((b) => b.text).join("\\n")
      : "",
  }});
}}
console.log(JSON.stringify(out));
""",
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "TALOS_TOOL_POLICY": mode,
                "TALOS_TOOL_WARN_AT": "999",
                "TALOS_MAX_TOOL_CALLS": "1000",
            }
            proc = subprocess.run(
                ["node", str(script)],
                cwd=root,
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            log_path = root / "logs" / "tool-policy.log"
            log_text = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
            return json.loads(proc.stdout), log_text

    def _run_scope_policy(self, yolo: str) -> list[dict]:
        assert RUNTIME is not None
        package_root, jiti = RUNTIME
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "node_modules" / "@earendil-works").mkdir(parents=True)
            os.symlink(
                package_root,
                root / "node_modules" / "@earendil-works" / "pi-coding-agent",
            )
            shutil.copy2(EXTENSION, root / "bash-guard.ts")
            (root / "TARGET.md").write_text(
                "# TARGET\n\n"
                "- IP: 10.0.0.5\n"
                "- Hostname: target.test\n"
                "- VHOSTS: target.test\n"
                "- ALLOWED_HOSTS: docs.example (doc)\n",
                encoding="utf-8",
            )
            script = root / "scope-check.mjs"
            script.write_text(
                f"""import {{ createJiti }} from {json.dumps(jiti.as_uri())};
import {{ readFileSync }} from "node:fs";
const jiti = createJiti(import.meta.url);
const extension = (await jiti.import("./bash-guard.ts")).default;
const handlers = {{}};
extension({{ on: (name, fn) => {{ handlers[name] = fn; }} }});
const current = readFileSync("TARGET.md", "utf8");
const changedScope = current.replace(
  "- ALLOWED_HOSTS: docs.example (doc)",
  "- ALLOWED_HOSTS: docs.example (doc), hidden.target.test (scope auto)"
);
const changedHost = current.replace("- Hostname: target.test", "- Hostname: other.test");
const calls = [
  {{ id: "write_scope", toolName: "write", input: {{ path: "TARGET.md", content: changedScope }} }},
  {{ id: "write_hostname", toolName: "write", input: {{ path: "TARGET.md", content: changedHost }} }},
  {{
    id: "edit_scope", toolName: "edit",
    input: {{ path: "TARGET.md", edits: [
      {{ oldText: "- ALLOWED_HOSTS: docs.example (doc)", newText: "- ALLOWED_HOSTS: evil.example (admin)" }},
    ] }},
  }},
  {{
    id: "edit_hostname", toolName: "edit",
    input: {{ path: "TARGET.md", edits: [
      {{ oldText: "- Hostname: target.test", newText: "- Hostname: other.test" }},
    ] }},
  }},
  {{ id: "propose", toolName: "bash", input: {{ command: "python3 /repo/scripts/scope.py propose --host x.target.test --source edge-probe --evidence e" }} }},
  {{ id: "approve", toolName: "bash", input: {{ command: "python3 /repo/scripts/scope.py approve S-001" }} }},
];
const out = [];
for (const item of calls) {{
  const result = await handlers.tool_call({{
    toolName: item.toolName,
    toolCallId: item.id,
    input: item.input,
  }});
  out.push({{
    id: item.id,
    blocked: Boolean(result && result.block),
    reason: result && result.reason ? result.reason : "",
  }});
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
                "TALOS_YOLO": yolo,
            }
            proc = subprocess.run(
                ["node", str(script)],
                cwd=root,
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)

    def test_write_edit_scope_is_blocked_and_scope_approval_needs_yolo(self) -> None:
        dry = {item["id"]: item for item in self._run_scope_policy("0")}
        self.assertTrue(dry["write_scope"]["blocked"])
        self.assertTrue(dry["edit_scope"]["blocked"])
        self.assertFalse(dry["write_hostname"]["blocked"])
        self.assertFalse(dry["edit_hostname"]["blocked"])
        self.assertFalse(dry["propose"]["blocked"])
        self.assertTrue(dry["approve"]["blocked"])
        self.assertIn("scope.py", dry["write_scope"]["reason"])

        yolo = {item["id"]: item for item in self._run_scope_policy("1")}
        self.assertTrue(yolo["write_scope"]["blocked"])
        self.assertFalse(yolo["approve"]["blocked"])

    def test_enforce_blocks_destructive_and_scope_with_allowlist(self) -> None:
        results, log_text = self._run_policy("enforce")
        by_id = {item["id"]: item for item in results}
        for name in (
            "destructive_rm",
            "destructive_sudo_home",
            "destructive_dd",
            "destructive_mkfs",
            "destructive_reboot",
            "destructive_iptables",
        ):
            self.assertTrue(by_id[name]["blocked"], name)
            self.assertIn("[TALOS POLICY]", by_id[name]["reason"])
        for name in (
            "safe_nmap",
            "safe_url",
            "safe_subdomain",
            "safe_loopback",
            "safe_remote_rm",
            "safe_resolve",
            "safe_header",
            "safe_shell_var_url",
            "safe_attacker",
            "safe_allowed_host",
            "safe_builtin_docs",
        ):
            self.assertFalse(by_id[name]["blocked"], name)
            self.assertNotIn("[TALOS POLICY]", by_id[name]["text"], name)
        for name in ("scope_curl", "scope_ip", "scope_ssh", "scope_dig"):
            self.assertTrue(by_id[name]["blocked"], name)
            self.assertIn("[TALOS POLICY] Scope", by_id[name]["reason"], name)
        self.assertFalse(by_id["scope_resolve"]["blocked"], "scope_resolve")
        self.assertIn("BLOCK | destructive", log_text)
        self.assertIn("BLOCK | scope", log_text)
        self.assertIn("ALLOW | scope", log_text)
        self.assertIn("hosts=evil.example", log_text)
        self.assertIn("hosts=10.0.0.6", log_text)
        self.assertIn("hosts=github.com", log_text)
        self.assertIn("reason=documentación del producto", log_text)
        self.assertIn("hosts=10.0.0.4", log_text)
        self.assertIn("hosts=127.0.0.1", log_text)
        self.assertNotIn("hosts=vhost.internal", log_text)
        self.assertNotIn("hosts=vhost.target.test", log_text)
        self.assertIn("mode=enforce", log_text)

    def test_warn_logs_and_warns_without_blocking(self) -> None:
        results, log_text = self._run_policy("warn")
        by_id = {item["id"]: item for item in results}
        for name in (
            "destructive_rm",
            "destructive_sudo_home",
            "destructive_dd",
            "destructive_mkfs",
            "destructive_reboot",
            "destructive_iptables",
        ):
            self.assertFalse(by_id[name]["blocked"], name)
            self.assertIn("[TALOS POLICY] Comando destructivo", by_id[name]["text"], name)
        for name in ("scope_curl", "scope_ip", "scope_ssh", "scope_dig"):
            self.assertFalse(by_id[name]["blocked"], name)
            self.assertIn("[TALOS POLICY] Scope", by_id[name]["text"], name)
        self.assertFalse(by_id["scope_resolve"]["blocked"], "scope_resolve")
        self.assertIn("WARN | destructive", log_text)
        self.assertIn("WARN | scope", log_text)
        self.assertIn("ALLOW | scope", log_text)
        self.assertNotIn("BLOCK | destructive", log_text)
        self.assertNotIn("BLOCK | scope", log_text)
        self.assertIn("mode=warn", log_text)


if __name__ == "__main__":
    unittest.main()
