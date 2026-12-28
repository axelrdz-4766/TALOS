#!/usr/bin/env python3
"""Tests for the Python mirror of bash-guard's state-only bash exemption."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
EXTENSION = REPO / "framework" / "extensions" / "bash-guard.ts"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import (  # noqa: E402
    bash_words,
    is_state_only_bash,
    split_bash_segments,
)


def _pi_runtime() -> tuple[Path, Path] | None:
    if not shutil.which("pi") or not shutil.which("node"):
        return None
    package_root = Path(os.path.realpath(shutil.which("pi"))).parents[2]
    jiti = package_root / "node_modules" / "jiti" / "lib" / "jiti.mjs"
    if not (package_root / "package.json").exists() or not jiti.exists():
        return None
    return package_root, jiti


RUNTIME = _pi_runtime()

TRUE_COMMANDS = [
    "python3 scripts/campaign_batch.py --campaign . apply --file notes/ops.json",
    "python3 campaign_state.py state set NEXT x",
    "python3 recon_state.py asset add --x y && python3 campaign_state.py intent done I-001",
    "env A=1 python3 scripts/validate.py .",
    "timeout 10 python3 scripts/close_check.py .",
    "sudo -u bob python3 scripts/validate.py .",
    "ENV_VAR=1 timeout -s KILL 5 python3 scripts/close_check.py .",
    "python3 /some/dir/campaign_state.py state set NEXT x",
    "python3 campaign_state.py",
    "python3 campaign_state.py fact add --hecho 'a b'",
    'python3 "scripts/campaign_state.py" state set NEXT x',
    "python3 campaign_state.py fact add --hecho \"$VAR\"",
    "python3 campaign_state.py; python3 validate.py .",
    "python3 campaign_batch.py apply --file notes/ops.json",
    "doas python3 scripts/validate.py .",
    "nohup python3 scripts/campaign_state.py state set NEXT x",
    "nice -n 5 python3 scripts/campaign_state.py state set NEXT x",
    "stdbuf -oL python3 scripts/campaign_state.py state set NEXT x",
    "command python3 scripts/validate.py .",
    "exec python3 scripts/validate.py .",
    "time python3 scripts/validate.py .",
    "foo=bar python3 scripts/validate.py .",
    "python3 scripts/campaign_state.py fact add --hecho \"x;y|z&w\"",
    "python3 scripts/campaign_state.py state set NEXT x > /dev/null",
    "cd . && python3 campaign_state.py state set NEXT x",
    "cd /tmp && python3 scripts/campaign_batch.py --campaign . apply --file notes/ops.json; echo \"batch_rc=$?\"",
    "python3 scripts/campaign_state.py state set NEXT x; echo \"rc=$?\"",
]

FALSE_COMMANDS = [
    'python3 campaign_state.py fact add --hecho "$(cat x)"',
    "python3 campaign_state.py fact add `id`",
    "cd . && echo hi",
    "cd /tmp && curl http://10.0.0.5/",
    "python3 campaign_batch.py apply --file notes/ops.json && cat FACTS.md",
    "python3 scripts/proof_check.py .",
    "curl http://10.0.0.5/",
    "python3 -c 'print(1)'",
    "python3 scripts/campaign_state.py && python3 scripts/proof_check.py .",
    "cat FACTS.md",
    "echo hi",
    "ls",
    "python3",
    "python3 campaign_state.py fact add --hecho \"`id`\"",
    "python3 scripts/campaign_state.py state set NEXT x 2>&1",
    "echo \"rc=1\" > notes/rc",
]


class StateBashExemptTests(unittest.TestCase):
    def test_true_cases(self) -> None:
        for command in TRUE_COMMANDS:
            self.assertTrue(is_state_only_bash(command), command)

    def test_false_cases(self) -> None:
        for command in FALSE_COMMANDS:
            self.assertFalse(is_state_only_bash(command), command)

    def test_word_split_and_segments_match_guard_examples(self) -> None:
        self.assertEqual(
            bash_words("python3 'a b' \"c d\" e\\ f"),
            ["python3", "a b", "c d", "e f"],
        )
        self.assertEqual(
            split_bash_segments("python3 a.py && cat x | head; echo y"),
            ["python3 a.py ", " cat x ", " head", " echo y"],
        )
        self.assertEqual(
            split_bash_segments('python3 a.py --x "a;b|c&d"'),
            ['python3 a.py --x "a;b|c&d"'],
        )

    @unittest.skipUnless(RUNTIME is not None, "requiere Pi (jiti) y Node instalados")
    def test_parity_with_real_bash_guard(self) -> None:
        assert RUNTIME is not None
        package_root, jiti = RUNTIME
        commands = TRUE_COMMANDS + FALSE_COMMANDS
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        (root / "node_modules" / "@earendil-works").mkdir(parents=True)
        os.symlink(
            package_root,
            root / "node_modules" / "@earendil-works" / "pi-coding-agent",
        )
        shutil.copy2(EXTENSION, root / "bash-guard.ts")
        (root / "TARGET.md").write_text(
            "# TARGET\n\n- IP: 10.0.0.5\n", encoding="utf-8"
        )
        (root / "commands.json").write_text(json.dumps(commands), encoding="utf-8")
        script = root / "parity.mjs"
        script.write_text(
            f"""import {{ createJiti }} from {json.dumps(jiti.as_uri())};
import {{ readFileSync }} from "node:fs";
const jiti = createJiti(import.meta.url);
const extension = (await jiti.import("./bash-guard.ts")).default;
const handlers = {{}};
extension({{ on: (name, fn) => {{ handlers[name] = fn; }} }});
const commands = JSON.parse(readFileSync("commands.json", "utf8"));
const out = [];
let seq = 0;
for (const command of commands) {{
  if (handlers.before_agent_start) await handlers.before_agent_start({{}});
  seq += 1;
  const first = await handlers.tool_call({{
    toolName: "bash",
    toolCallId: `first-${{seq}}`,
    input: {{ command }},
  }});
  seq += 1;
  const second = await handlers.tool_call({{
    toolName: "bash",
    toolCallId: `second-${{seq}}`,
    input: {{ command: "true" }},
  }});
  out.push({{
    command,
    firstBlocked: Boolean(first && first.block),
    secondBlocked: Boolean(second && second.block),
  }});
}}
console.log(JSON.stringify(out));
""",
            encoding="utf-8",
        )
        env = {
            **os.environ,
            "TALOS_TOOL_POLICY": "enforce",
            "TALOS_MAX_TOOL_CALLS": "1",
            "TALOS_TOOL_WARN_AT": "999",
            "TALOS_FS_POLICY": "off",
            "TALOS_DLP_GUARD": "off",
            "TALOS_QUARANTINE_GUARD": "0",
            "TALOS_LANDLOCK": "off",
            "TALOS_BASH_SANDBOX": "off",
            "TALOS_YOLO": "0",
        }
        proc = subprocess.run(
            ["node", str(script)],
            cwd=root,
            capture_output=True,
            text=True,
            env=env,
            timeout=90,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        results = json.loads(proc.stdout)
        self.assertEqual(len(results), len(commands))
        for result in results:
            command = result["command"]
            expected_state_only = is_state_only_bash(command)
            self.assertFalse(result["firstBlocked"], command)
            self.assertEqual(
                result["secondBlocked"],
                not expected_state_only,
                f"paridad rota para: {command}",
            )


if __name__ == "__main__":
    unittest.main()
