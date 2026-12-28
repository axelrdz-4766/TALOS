#!/usr/bin/env python3
"""Tests for the action-budget exemption of state scripts and run reset."""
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


def _pi_runtime() -> tuple[Path, Path] | None:
    if not shutil.which("pi") or not shutil.which("node"):
        return None
    package_root = Path(os.path.realpath(shutil.which("pi"))).parents[2]
    jiti = package_root / "node_modules" / "jiti" / "lib" / "jiti.mjs"
    if not (package_root / "package.json").exists() or not jiti.exists():
        return None
    return package_root, jiti


RUNTIME = _pi_runtime()

STATE_COMMAND = (
    "python3 campaign_state.py fact add --tag VERIFIED --hecho x "
    "--artefacto notes/x --padre I-001"
)
MIXED_COMMAND = STATE_COMMAND + " && curl http://10.0.0.5/"


class BashGuardBudgetSourceTests(unittest.TestCase):
    def test_source_contract(self) -> None:
        source = EXTENSION.read_text(encoding="utf-8")
        for token in (
            "before_agent_start",
            "campaign_batch.py",
            "isStateOnlyBash",
            "startedAt",
            "STATE_SCRIPT_BASENAMES",
            "STATE_PYTHON_BASENAMES",
        ):
            self.assertIn(token, source)
        self.assertNotIn("STARTED_AT", source)


@unittest.skipUnless(RUNTIME is not None, "requiere Pi (jiti) y Node instalados")
class BashGuardBudgetTests(unittest.TestCase):
    def _run_scenarios(
        self, scenarios: list[dict], env_updates: dict[str, str] | None = None
    ) -> dict[str, list[dict]]:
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
                "- ATTACKER_IP: 10.0.0.4\n",
                encoding="utf-8",
            )
            (root / "scenarios.json").write_text(json.dumps(scenarios), encoding="utf-8")
            script = root / "budget-check.mjs"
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
  if (scenario.reset && handlers.before_agent_start) {{
    await handlers.before_agent_start({{}});
  }}
  const results = [];
  for (const command of scenario.commands) {{
    seq += 1;
    const call = await handlers.tool_call({{
      toolName: "bash",
      toolCallId: `t${{seq}}`,
      input: {{ command }},
    }});
    let result = null;
    if (!call || !call.block) {{
      result = await handlers.tool_result({{
        toolName: "bash",
        toolCallId: `t${{seq}}`,
        input: {{ command }},
        content: [{{ type: "text", text: "ok" }}],
      }});
    }}
    results.push({{
      blocked: Boolean(call && call.block),
      reason: call && call.reason ? call.reason : "",
      text: result
        ? result.content
            .filter((block) => block.type === "text")
            .map((block) => block.text)
            .join("\\n")
        : "",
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
                "TALOS_MAX_TOOL_CALLS": "16",
            }
            env.update(env_updates or {})
            proc = subprocess.run(
                ["node", str(script)],
                cwd=root,
                capture_output=True,
                text=True,
                env=env,
                timeout=90,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)

    def test_state_scripts_do_not_consume_budget_and_reset_restores_it(self) -> None:
        scenarios = [
            {
                "id": "state_then_nmap",
                "reset": True,
                "commands": [STATE_COMMAND] * 20 + ["nmap -sV 10.0.0.5"] * 17,
            },
            {
                "id": "after_reset",
                "reset": True,
                "commands": ["nmap -sV 10.0.0.5"] * 16,
            },
            {
                "id": "mixed_counts",
                "reset": True,
                "commands": [MIXED_COMMAND] * 17,
            },
            {
                "id": "policy_still_enforced",
                "reset": True,
                "commands": [
                    "nmap -sV 10.0.0.99",
                    STATE_COMMAND + " && rm -rf /",
                    STATE_COMMAND,
                ],
            },
        ]
        out = self._run_scenarios(scenarios)
        nmap = out["state_then_nmap"][20:]
        self.assertEqual(len(nmap), 17)
        for index, item in enumerate(nmap[:16]):
            self.assertFalse(item["blocked"], f"nmap {index + 1}: {item['reason']}")
        self.assertTrue(nmap[16]["blocked"])
        self.assertIn("Presupuesto de acción agotado", nmap[16]["reason"])

        self.assertEqual(len(out["after_reset"]), 16)
        self.assertTrue(all(not item["blocked"] for item in out["after_reset"]))

        mixed = out["mixed_counts"]
        self.assertTrue(all(not item["blocked"] for item in mixed[:16]))
        self.assertTrue(mixed[16]["blocked"])

        policy = out["policy_still_enforced"]
        self.assertTrue(policy[0]["blocked"])
        self.assertIn("[TALOS POLICY] Scope", policy[0]["reason"])
        self.assertTrue(policy[1]["blocked"])
        self.assertIn("[TALOS POLICY]", policy[1]["reason"])
        self.assertFalse(policy[2]["blocked"], policy[2]["reason"])

    def test_closure_command_is_exempt_at_budget_and_shows_hint(self) -> None:
        closure = (
            'cd /tmp && python3 "$TALOS_ROOT/scripts/campaign_batch.py" '
            '--campaign "$PWD" apply --file notes/ops.json; echo "batch_rc=$?"'
        )
        scenarios = [
            {
                "id": "closure",
                "reset": True,
                "commands": ["nmap -sV 10.0.0.5"] * 20 + [closure],
            },
            {
                "id": "mixed",
                "reset": True,
                "commands": ["nmap -sV 10.0.0.5"] * 20
                + ["cd /tmp && curl http://10.0.0.99/"],
            },
            {
                "id": "python_c",
                "reset": True,
                "commands": ["nmap -sV 10.0.0.5"] * 20
                + ["python3 -c 'print(1)'"],
            },
            {
                "id": "substitution",
                "reset": True,
                "commands": ["nmap -sV 10.0.0.5"] * 20
                + [
                    "cd /tmp && python3 scripts/campaign_batch.py "
                    "--campaign . apply --file notes/ops.json $(id)"
                ],
            },
        ]
        out = self._run_scenarios(
            scenarios,
            {
                "TALOS_MAX_TOOL_CALLS": "20",
                "TALOS_TOOL_WARN_AT": "999",
            },
        )
        closure_result = out["closure"][20]
        self.assertFalse(closure_result["blocked"], closure_result["reason"])
        # El aviso aparece desde el umbral (18/20), antes del cierre.
        self.assertIn("Cierre puro:", out["closure"][17]["text"])
        self.assertIn("campaign_batch.py", out["closure"][17]["text"])
        self.assertIn("Cierre puro:", out["mixed"][20]["reason"])
        self.assertIn("/scripts/campaign_batch.py", out["mixed"][20]["reason"])
        for scenario in ("mixed", "python_c", "substitution"):
            self.assertTrue(
                out[scenario][20]["blocked"],
                f"{scenario}: debería seguir bloqueado",
            )


if __name__ == "__main__":
    unittest.main()
