#!/usr/bin/env python3
"""Tests for the bounded credential spray classification and checkpointing."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
SPRAY = SCRIPTS / "cred_spray.py"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    read_state,
    render_table,
)

FAKE_NXC = r"""#!/usr/bin/env bash
set -u
countfile="${FAKE_NXC_COUNT:?}"
count=$(( $(cat "$countfile" 2>/dev/null || echo 0) + 1 ))
printf '%s' "$count" > "$countfile"
pwfile=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-p" ]; then pwfile="$arg"; fi
  prev="$arg"
done
mode="${FAKE_NXC_MODE:-fail}"
if [ "$mode" = "lock_at" ] && [ "$count" -eq "${FAKE_NXC_LOCK_AT:-1}" ]; then
  echo "[-] fake\\user STATUS_ACCOUNT_LOCKED_OUT"
  exit 0
fi
if [ "$mode" = "success_at" ]; then
  if [ "$count" -eq "${FAKE_NXC_SUCCESS_AT:-1}" ]; then mode=ok; else mode=fail; fi
fi
case "$mode" in
  ok)
    echo "[+] fake\\user:445 STATUS_SUCCESS"
    ;;
  locked)
    echo "[-] fake\\user STATUS_ACCOUNT_LOCKED_OUT"
    ;;
  timeout)
    echo "[Errno 111] Connection refused"
    ;;
  leak)
    echo "[-] leaked candidate $(cat "$pwfile" 2>/dev/null) STATUS_LOGON_FAILURE"
    ;;
  empty)
    :
    ;;
  *)
    echo "[-] fake\\user STATUS_LOGON_FAILURE"
    ;;
esac
exit 0
"""


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n"
        + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01", "—"]],
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "DEADENDS.md").write_text(
        "# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "metrics.md").write_text(
        "# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "TARGET.md").write_text(
        "- IP: 127.0.0.1\n- Hostname:\n", encoding="utf-8"
    )
    (root / "STATE.md").write_text(
        "TARGET: 127.0.0.1\nSCHEMA: 3\nPHASE: F4\nAUTONOMY: low\n"
        "CREDS: 0\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )


class CredSprayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        make_campaign(self.campaign)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.fake_nxc = self.bin_dir / "nxc"
        self.fake_nxc.write_text(FAKE_NXC, encoding="utf-8")
        self.fake_nxc.chmod(0o755)
        self.password_file = self.campaign / "notes" / "candidates.txt"
        self.password_file.parent.mkdir(parents=True, exist_ok=True)
        self.password_file.write_text(
            "P@ss-UNIQUE-1\nP@ss-UNIQUE-2\nP@ss-UNIQUE-3\n", encoding="utf-8"
        )
        self.password_file.chmod(0o600)
        self.count_file = self.root / "nxc-count"
        self.env = {
            **os.environ,
            "PATH": str(self.bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "FAKE_NXC_COUNT": str(self.count_file),
            "TALOS_CRED_MIN_INTERVAL": "0",
            "TALOS_CRED_FAIL_PAUSE": "0",
            "TALOS_CRED_PAUSE_S": "0",
        }
        for key in (
            "FAKE_NXC_MODE",
            "FAKE_NXC_SUCCESS_AT",
            "FAKE_NXC_LOCK_AT",
        ):
            self.env.pop(key, None)

    def _run(self, *extra: str, **env_updates: str) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **env_updates}
        return subprocess.run(
            [
                sys.executable,
                str(SPRAY),
                "--campaign",
                str(self.campaign),
                "--service",
                "ldap://127.0.0.1",
                "--user",
                "Administrator",
                "--password-file",
                str(self.password_file),
                "--delay-ms",
                "0",
                *extra,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )

    def _secret_texts(self) -> list[str]:
        return ["P@ss-UNIQUE-1", "P@ss-UNIQUE-2", "P@ss-UNIQUE-3"]

    def _all_artifacts(self) -> str:
        paths = [
            self.campaign / "STATE.md",
            self.campaign / "CREDENTIALS.md",
            self.campaign / "logs" / "cred-spray-state.json",
            self.campaign / "logs" / "cred-spray.jsonl",
        ]
        return "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in paths
            if path.exists()
        )

    def test_all_auth_failures_exhaust_list_without_secrets(self) -> None:
        proc = self._run("--max-attempts", "3", FAKE_NXC_MODE="fail")
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "3")
        state = json.loads(
            (self.campaign / "logs" / "cred-spray-state.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(state["attempts"], 3)
        self.assertEqual(state["next_index"], 3)
        self.assertEqual(state["reason"], "EXHAUSTED")
        self.assertFalse((self.campaign / "CREDENTIALS.md").exists())
        self.assertFalse((self.campaign / "loot" / "creds.txt").exists())
        for secret in self._secret_texts():
            self.assertNotIn(secret, proc.stdout)
            self.assertNotIn(secret, proc.stderr)
            self.assertNotIn(secret, self._all_artifacts())

    def test_empty_or_unknown_output_is_protocol_error_without_advancing(self) -> None:
        proc = self._run("--max-attempts", "3", FAKE_NXC_MODE="empty")
        self.assertEqual(proc.returncode, 3, proc.stderr + proc.stdout)
        state = json.loads(
            (self.campaign / "logs" / "cred-spray-state.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(state["attempts"], 0)
        self.assertEqual(state["next_index"], 0)
        self.assertEqual(state["reason"], "PROTOCOL_ERROR")

    def test_auth_ok_registers_reference_without_secret_in_output(self) -> None:
        proc = self._run(
            "--max-attempts",
            "3",
            FAKE_NXC_MODE="success_at",
            FAKE_NXC_SUCCESS_AT="3",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "3")
        self.assertIn("C-001", proc.stdout)
        secret_path = self.campaign / "loot" / "secrets" / "C-001"
        self.assertEqual(secret_path.read_text(encoding="utf-8"), "P@ss-UNIQUE-3\n")
        self.assertEqual(stat.S_IMODE(secret_path.stat().st_mode), 0o600)
        self.assertIn("C-001", (self.campaign / "CREDENTIALS.md").read_text(encoding="utf-8"))
        self.assertEqual(read_state(self.campaign / "STATE.md")["CREDS"], "1")
        for secret in self._secret_texts():
            self.assertNotIn(secret, proc.stdout)
            self.assertNotIn(secret, proc.stderr)
            contents = self._all_artifacts() + "\n" + secret_path.read_text(
                encoding="utf-8"
            )
            # El secreto solo puede estar en su fichero 0600, no en tablas/logs.
            if secret in contents:
                self.assertEqual(secret, "P@ss-UNIQUE-3")
                self.assertNotIn(secret, self._all_artifacts())
        self.assertFalse((self.campaign / "loot" / "creds.txt").exists())

    def test_lockout_stops_immediately(self) -> None:
        proc = self._run(
            "--max-attempts",
            "3",
            FAKE_NXC_MODE="lock_at",
            FAKE_NXC_LOCK_AT="2",
        )
        self.assertEqual(proc.returncode, 3, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8"), "2")
        state = json.loads(
            (self.campaign / "logs" / "cred-spray-state.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(state["attempts"], 1)
        self.assertEqual(state["next_index"], 1)
        self.assertEqual(state["reason"], "ACCOUNT_LOCKED")

    def test_transport_error_does_not_advance_and_resume_reuses_candidate(self) -> None:
        first = self._run("--max-attempts", "3", FAKE_NXC_MODE="timeout")
        self.assertEqual(first.returncode, 3, first.stderr + first.stdout)
        state = json.loads(
            (self.campaign / "logs" / "cred-spray-state.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(state["attempts"], 0)
        self.assertEqual(state["next_index"], 0)
        self.assertEqual(state["reason"], "TRANSPORT_ERROR")
        self.count_file.unlink()
        second = self._run(
            "--max-attempts",
            "3",
            "--resume",
            FAKE_NXC_MODE="success_at",
            FAKE_NXC_SUCCESS_AT="1",
        )
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        self.assertEqual(
            (self.campaign / "loot" / "secrets" / "C-001").read_text(
                encoding="utf-8"
            ),
            "P@ss-UNIQUE-1\n",
        )

    def test_output_with_candidate_is_not_copied_to_artifacts(self) -> None:
        proc = self._run("--max-attempts", "1", FAKE_NXC_MODE="leak")
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertNotIn("P@ss-UNIQUE-1", proc.stdout)
        self.assertNotIn("P@ss-UNIQUE-1", proc.stderr)
        self.assertNotIn("P@ss-UNIQUE-1", self._all_artifacts())

    def test_warns_when_candidate_file_is_not_0600(self) -> None:
        self.password_file.chmod(0o644)
        proc = self._run("--max-attempts", "1", FAKE_NXC_MODE="fail")
        self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
        self.assertIn("AVISO: password-file no tiene permisos 0600", proc.stderr)
        self.assertNotIn("P@ss-UNIQUE-1", proc.stderr)

    def test_scope_gate_and_json(self) -> None:
        proc = self._run(
            "--service",
            "smb://192.0.2.10",
            "--max-attempts",
            "1",
        )
        self.assertEqual(proc.returncode, 4, proc.stderr + proc.stdout)
        self.assertFalse(self.count_file.exists())
        too_many = self._run("--max-attempts", "21")
        self.assertEqual(too_many.returncode, 5, too_many.stderr + too_many.stdout)
        self.assertFalse(self.count_file.exists())
        json_proc = self._run(
            "--max-attempts", "1", "--json", FAKE_NXC_MODE="fail"
        )
        payload = json.loads(json_proc.stdout)
        self.assertEqual(payload["exit_code"], 2)
        self.assertEqual(payload["classification"], "AUTH_FAIL")
        self.assertNotIn("P@ss-UNIQUE-1", json_proc.stdout)


if __name__ == "__main__":
    unittest.main()
