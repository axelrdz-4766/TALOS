#!/usr/bin/env python3
"""Tests for cred_test.py (no real network beyond a local HTTP server)."""
from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)
from credentials import add_credential  # noqa: E402
import ad_policy  # noqa: E402
import cred_test  # noqa: E402

CRED_TEST = SCRIPTS / "cred_test.py"
SECRET = "S3cr3t" + "!Lab99"

FAKE_SSH = r"""#!/usr/bin/env bash
printf '%s\n' "$@" > "$FAKE_SSH_ARGV_FILE"
echo "call" >> "$FAKE_SSH_COUNT_FILE"
env | sort > "$FAKE_SSH_ENV_FILE"
pw=$(/bin/sh "$SSH_ASKPASS" 2>/dev/null)
printf '%s' "$pw" > "$FAKE_SSH_ASKPASS_OUT"
expected=$(/bin/cat "$FAKE_EXPECTED_SECRET_FILE")
if [ "$pw" = "$expected" ]; then
  echo "uid=1001(tester) gid=1001(tester) groups=1001(tester)"
  exit 0
fi
echo "Permission denied, please try again." >&2
exit 255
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
        "- IP: 127.0.0.1\n- ALLOWED_IPS: 127.0.0.1\n", encoding="utf-8"
    )
    (root / "STATE.md").write_text(
        "TARGET: 127.0.0.1\nSCHEMA: 3\nPHASE: F1\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )


class _Handler(BaseHTTPRequestHandler):
    valid_token = ""
    seen_auth: list[str] = []

    def log_message(self, fmt, *args) -> None:  # noqa: A003
        pass

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/public"):
            self._send(200, b'{"user":"publico","msg":"tester"}')
            return
        auth = self.headers.get("Authorization", "")
        self.seen_auth.append(auth)
        if auth == "Basic " + self.valid_token:
            self._send(200, b'{"user":"tester"}')
        else:
            self._send(401, b'{"error":"no"}')

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(length)
        self._send(401, b'{"error":"no"}')


class CredTestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        make_campaign(self.campaign)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        _Handler.valid_token = base64.b64encode(f"tester:{SECRET}".encode()).decode()
        _Handler.seen_auth = []

    def _add(self, principal: str, secret: str) -> str:
        return add_credential(
            self.campaign, "password", principal, secret, "F-001", []
        )

    def _fake_ssh_env(self, expected_secret: str) -> tuple[dict, dict]:
        bin_dir = self.root / "fake_bin"
        bin_dir.mkdir(exist_ok=True)
        fake = bin_dir / "ssh"
        fake.write_text(FAKE_SSH, encoding="utf-8")
        fake.chmod(0o755)
        argv_file = self.root / "ssh-argv.txt"
        env_file = self.root / "ssh-env.txt"
        count_file = self.root / "ssh-count.txt"
        askpass_out = self.root / "askpass-out.txt"
        expected_file = self.root / "expected-secret.txt"
        expected_file.write_text(expected_secret, encoding="utf-8")
        env = {
            **os.environ,
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "FAKE_SSH_ARGV_FILE": str(argv_file),
            "FAKE_SSH_ENV_FILE": str(env_file),
            "FAKE_SSH_COUNT_FILE": str(count_file),
            "FAKE_SSH_ASKPASS_OUT": str(askpass_out),
            "FAKE_EXPECTED_SECRET_FILE": str(expected_file),
            "SSH_AUTH_SOCK": "/tmp/fake-agent-sock",
        }
        files = {
            "argv": argv_file,
            "env": env_file,
            "count": count_file,
            "askpass": askpass_out,
        }
        return env, files

    def _run_test(self, env: dict, *args: str):
        return subprocess.run(
            [sys.executable, str(CRED_TEST), "test", *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def test_ssh_valid_uses_askpass_and_hides_secret(self) -> None:
        cred_id = self._add("tester", SECRET)
        env, files = self._fake_ssh_env(SECRET)
        proc = self._run_test(
            env,
            "--campaign",
            str(self.campaign),
            "--id",
            cred_id,
            "--service",
            "ssh://127.0.0.1:22",
            "--min-interval-s",
            "0",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertNotIn(SECRET, proc.stdout)
        self.assertNotIn(SECRET, proc.stderr)
        argv_text = files["argv"].read_text(encoding="utf-8")
        self.assertNotIn(SECRET, argv_text)
        self.assertIn("IdentitiesOnly=yes", argv_text)
        self.assertIn("PubkeyAuthentication=no", argv_text)
        env_text = files["env"].read_text(encoding="utf-8")
        self.assertIn("SSH_ASKPASS_REQUIRE=force", env_text)
        self.assertNotIn("SSH_AUTH_SOCK=", env_text)
        self.assertEqual(
            files["askpass"].read_text(encoding="utf-8"), SECRET
        )
        self.assertEqual(
            list((self.campaign / "logs").glob(".askpass-*")), []
        )
        log_text = (self.campaign / "logs" / "cred-test.jsonl").read_text(
            encoding="utf-8"
        )
        self.assertNotIn(SECRET, log_text)
        self.assertIn('"ok": true', log_text)

    def test_ssh_wrong_password_records_failure_without_secret(self) -> None:
        cred_id = self._add("tester2", SECRET)
        env, files = self._fake_ssh_env("otra-cosa")
        proc = self._run_test(
            env,
            "--campaign",
            str(self.campaign),
            "--id",
            cred_id,
            "--service",
            "ssh://127.0.0.1:22",
            "--min-interval-s",
            "0",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn(SECRET, proc.stdout)
        log_text = (self.campaign / "logs" / "cred-test.jsonl").read_text(
            encoding="utf-8"
        )
        self.assertNotIn(SECRET, log_text)
        self.assertIn('"ok": false', log_text)

    def test_ssh_lockout_blocks_fourth_attempt_and_interval(self) -> None:
        cred_id = self._add("tester3", SECRET)
        env, files = self._fake_ssh_env("nunca-coincide")
        for _ in range(3):
            proc = self._run_test(
                env,
                "--campaign",
                str(self.campaign),
                "--id",
                cred_id,
                "--service",
                "ssh://127.0.0.1:2222",
                "--min-interval-s",
                "0",
            )
            self.assertEqual(proc.returncode, 1)
        fourth = self._run_test(
            env,
            "--campaign",
            str(self.campaign),
            "--id",
            cred_id,
            "--service",
            "ssh://127.0.0.1:2222",
            "--min-interval-s",
            "0",
        )
        self.assertEqual(fourth.returncode, 3, fourth.stdout + fourth.stderr)
        self.assertIn("cooldown", fourth.stdout)
        count = len(files["count"].read_text(encoding="utf-8").splitlines())
        self.assertEqual(count, 3)

        cred2 = self._add("tester4", SECRET)
        first = self._run_test(
            env,
            "--campaign",
            str(self.campaign),
            "--id",
            cred2,
            "--service",
            "ssh://127.0.0.1:2223",
            "--min-interval-s",
            "10",
        )
        self.assertEqual(first.returncode, 1)
        second = self._run_test(
            env,
            "--campaign",
            str(self.campaign),
            "--id",
            cred2,
            "--service",
            "ssh://127.0.0.1:2223",
            "--min-interval-s",
            "10",
        )
        self.assertEqual(second.returncode, 3)
        count_after = len(files["count"].read_text(encoding="utf-8").splitlines())
        self.assertEqual(count_after, 4)

    def test_ssh_scope_blocked_does_not_call_fake(self) -> None:
        cred_id = self._add("tester", SECRET)
        env, files = self._fake_ssh_env(SECRET)
        proc = self._run_test(
            env,
            "--campaign",
            str(self.campaign),
            "--id",
            cred_id,
            "--service",
            "ssh://192.0.2.77:22",
        )
        self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
        self.assertFalse(files["count"].exists())

    def test_http_basic_differential_and_public_false_positive(self) -> None:
        cred_id = self._add("tester", SECRET)
        proc = self._run_test(
            {**os.environ},
            "--campaign",
            str(self.campaign),
            "--id",
            cred_id,
            "--service",
            self.base + "/me",
            "--auth",
            "basic",
            "--expect-body",
            "tester",
            "--min-interval-s",
            "0",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["ok"])
        self.assertEqual(result["baseline_status"], 401)
        self.assertEqual(result["auth_status"], 200)
        log_text = (self.campaign / "logs" / "cred-test.jsonl").read_text(
            encoding="utf-8"
        )
        token = base64.b64encode(f"tester:{SECRET}".encode()).decode()
        self.assertNotIn(SECRET, log_text)
        self.assertNotIn(token, log_text)
        self.assertNotIn("loot/secrets", log_text)
        self.assertIn('"baseline_status": 401', log_text)

        false_positive = self._run_test(
            {**os.environ},
            "--campaign",
            str(self.campaign),
            "--id",
            cred_id,
            "--service",
            self.base + "/public",
            "--auth",
            "basic",
            "--expect-body",
            "tester",
            "--min-interval-s",
            "0",
        )
        self.assertEqual(false_positive.returncode, 1)
        payload = json.loads(false_positive.stdout)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["inconclusive"])
        self.assertEqual(payload["baseline_status"], 200)

    def test_sample_reproducible_and_estimate(self) -> None:
        alice = self._add("alice", SECRET)
        self._add("bob", "otra-bob")
        self._add("carol", "otra-carol")
        self._add("dave", "otra-dave")
        _Handler.valid_token = base64.b64encode(f"alice:{SECRET}".encode()).decode()
        command = [
            sys.executable,
            str(CRED_TEST),
            "sample",
            "--campaign",
            str(self.campaign),
            "--service",
            self.base + "/me",
            "--count",
            "4",
            "--seed",
            "7",
            "--expect-body",
            "tester",
            "--min-interval-s",
            "0",
        ]
        first = subprocess.run(
            command, capture_output=True, text=True, env={**os.environ}, timeout=60
        )
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        payload = json.loads(first.stdout)
        self.assertEqual(payload["requested_count"], 4)
        self.assertEqual(payload["available_candidates"], 4)
        self.assertEqual(payload["sampled_count"], 4)
        self.assertEqual(payload["tested_count"], 4)
        self.assertEqual(payload["valid_count"], 1)
        self.assertIn("no equivale a validez", payload["note"])
        self.assertNotIn(SECRET, first.stdout)
        ids_first = [item["id"] for item in payload["results"]]
        self.assertIn(alice, ids_first)

        campaign2 = self.root / "box2"
        make_campaign(campaign2)
        add_credential(campaign2, "password", "alice", SECRET, "F-001", [])
        add_credential(campaign2, "password", "bob", "otra-bob", "F-001", [])
        add_credential(campaign2, "password", "carol", "otra-carol", "F-001", [])
        add_credential(campaign2, "password", "dave", "otra-dave", "F-001", [])
        second = subprocess.run(
            [
                sys.executable,
                str(CRED_TEST),
                "sample",
                "--campaign",
                str(campaign2),
                "--service",
                self.base + "/me",
                "--count",
                "4",
                "--seed",
                "7",
                "--expect-body",
                "tester",
                "--min-interval-s",
                "0",
            ],
            capture_output=True,
            text=True,
            env={**os.environ},
            timeout=60,
        )
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        payload_second = json.loads(second.stdout)
        self.assertEqual(
            ids_first, [item["id"] for item in payload_second["results"]]
        )
        sample_files = list((self.campaign / "logs").glob("cred-sample-*.json"))
        self.assertTrue(sample_files)
        self.assertNotIn(
            SECRET, sample_files[-1].read_text(encoding="utf-8")
        )


class NxcCredTestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        make_campaign(self.campaign)
        self.cred_id = add_credential(
            self.campaign, "password", "tester", SECRET, "F-001", []
        )

    def _mocked_nxc(
        self,
        output: str,
        rc: int = 0,
        scheme: str = "smb",
        host: str = "127.0.0.1",
        **kwargs,
    ):
        captured: dict = {}

        def fake_run(argv, **run_kwargs):
            captured["argv"] = list(argv)
            captured["run_kwargs"] = run_kwargs
            password_path = Path(argv[argv.index("-p") + 1])
            captured["password_path"] = password_path
            captured["password_mode"] = stat.S_IMODE(password_path.stat().st_mode)
            captured["password_content"] = password_path.read_text(encoding="utf-8")
            return subprocess.CompletedProcess(
                argv, rc, stdout=output, stderr=""
            )

        with mock.patch.object(
            cred_test.shutil, "which", return_value="/usr/bin/nxc"
        ), mock.patch.object(
            cred_test.subprocess, "run", side_effect=fake_run
        ):
            result = cred_test.test_nxc(
                self.campaign,
                self.cred_id,
                scheme,
                host,
                timeout=12,
                min_interval_s=0,
                **kwargs,
            )
        return result, captured

    def test_smb_success_uses_private_password_file(self) -> None:
        result, captured = self._mocked_nxc(
            f"[+] corp\\tester:{SECRET} (Pwn3d!)", rc=0, scheme="smb"
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["classification"], "success")
        self.assertNotIn(SECRET, captured["argv"])
        self.assertIn("--no-progress", captured["argv"])
        self.assertEqual(captured["password_mode"], 0o600)
        self.assertEqual(captured["password_content"], SECRET)
        self.assertFalse(captured["password_path"].exists())
        self.assertNotIn(SECRET, result["stdout"])
        log_text = (self.campaign / "logs" / "cred-test.jsonl").read_text(
            encoding="utf-8"
        )
        self.assertNotIn(SECRET, log_text)
        self.assertIn('"classification": "success"', log_text)
        self.assertIn('"ok": true', log_text)

    def test_winrm_auth_failure_is_recorded(self) -> None:
        result, captured = self._mocked_nxc(
            "WINRM 127.0.0.1 5985 HOST [-] tester STATUS_LOGON_FAILURE",
            rc=1,
            scheme="winrm",
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["classification"], "auth_failed")
        self.assertTrue(result["credential_failure"])
        self.assertNotIn(SECRET, captured["argv"])
        log_text = (self.campaign / "logs" / "cred-test.jsonl").read_text(
            encoding="utf-8"
        )
        self.assertIn('"classification": "auth_failed"', log_text)
        attempts = json.loads(
            (self.campaign / "logs" / "cred-attempts.json").read_text(
                encoding="utf-8"
            )
        )["attempts"]
        self.assertEqual(len(attempts), 1)
        self.assertFalse(attempts[0]["ok"])

    def test_ldap_auth_failure_without_status_word_is_classified(self) -> None:
        result, _captured = self._mocked_nxc(
            f"LDAP 127.0.0.1 389 HOST [-] CORP\\tester:{SECRET}",
            rc=1,
            scheme="ldap",
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["classification"], "auth_failed")
        self.assertTrue(result["credential_failure"])
        self.assertNotIn(SECRET, result["stdout"])

    def test_domain_and_local_auth_are_passed_without_argv_secret(self) -> None:
        result, captured = self._mocked_nxc(
            "[+] CORP\\tester STATUS_SUCCESS",
            rc=0,
            scheme="ldap",
            domain="CORP",
        )
        self.assertTrue(result["ok"])
        self.assertIn("-d", captured["argv"])
        self.assertIn("CORP", captured["argv"])
        self.assertNotIn(SECRET, captured["argv"])

        result_local, captured_local = self._mocked_nxc(
            "[+] tester (Pwn3d!)",
            rc=0,
            scheme="smb",
            host="127.0.0.1",
            local_auth=True,
            port=445,
        )
        self.assertTrue(result_local["ok"])
        self.assertIn("--local-auth", captured_local["argv"])
        self.assertNotIn("-d", captured_local["argv"])
        self.assertNotIn(SECRET, captured_local["argv"])

    def test_rdp_locked_account_is_classified(self) -> None:
        result, _captured = self._mocked_nxc(
            "RDP 127.0.0.1 3389 HOST [-] tester STATUS_ACCOUNT_LOCKED_OUT",
            rc=1,
            scheme="rdp",
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["classification"], "account_locked")
        self.assertTrue(result["credential_failure"])
        log_text = (self.campaign / "logs" / "cred-test.jsonl").read_text(
            encoding="utf-8"
        )
        self.assertIn('"classification": "account_locked"', log_text)

    def test_network_error_does_not_consume_credential_attempt(self) -> None:
        result, _captured = self._mocked_nxc(
            "WINRM 127.0.0.1 5985 HOST [-] Connection refused",
            rc=1,
            scheme="winrm",
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["classification"], "network_error")
        self.assertTrue(result["not_credential_failure"])
        self.assertFalse((self.campaign / "logs" / "cred-attempts.json").exists())

    def test_out_of_scope_blocks_before_tool_lookup(self) -> None:
        with mock.patch.object(
            cred_test.shutil, "which", side_effect=AssertionError("no lookup")
        ):
            result = cred_test.test_nxc(
                self.campaign,
                self.cred_id,
                "smb",
                "192.0.2.77",
                min_interval_s=0,
            )
        self.assertTrue(result["scope_blocked"])
        self.assertEqual(result["service"], "smb://192.0.2.77:445")

    def test_missing_nxc_returns_missing_tool(self) -> None:
        with mock.patch.object(cred_test.shutil, "which", return_value=None):
            result = cred_test.test_nxc(
                self.campaign,
                self.cred_id,
                "ldap",
                "127.0.0.1",
                min_interval_s=0,
            )
        self.assertTrue(result["missing_tool"])
        self.assertEqual(result["tool"], "nxc")

    def test_manual_unlock_policy_blocks_before_execution(self) -> None:
        parsed = ad_policy.parse_policy_attrs(
            {"lockoutThreshold": 5, "lockoutDuration": 0}
        )
        ad_policy.save_policy(
            self.campaign, ad_policy.recommended_cred_policy(parsed)
        )
        with mock.patch.object(
            cred_test.shutil, "which", return_value="/usr/bin/nxc"
        ), mock.patch.object(
            cred_test.subprocess, "run", side_effect=AssertionError("no run")
        ):
            result = cred_test.test_nxc(
                self.campaign,
                self.cred_id,
                "smb",
                "127.0.0.1",
                min_interval_s=0,
            )
        self.assertTrue(result["skipped"])
        self.assertTrue(result["lockout"])
        self.assertTrue(result["manual_unlock_block"])

    def test_cli_out_of_scope_exit_code_four(self) -> None:
        proc = self._run_cli(
            {**os.environ},
            "--service",
            "smb://192.0.2.77",
            "--min-interval-s",
            "0",
        )
        self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["scope_blocked"])

    def test_cli_missing_nxc_exit_code_five(self) -> None:
        empty_bin = self.root / "empty-bin"
        empty_bin.mkdir()
        proc = self._run_cli(
            {**os.environ, "PATH": str(empty_bin)},
            "--service",
            "smb://127.0.0.1",
            "--min-interval-s",
            "0",
        )
        self.assertEqual(proc.returncode, 5, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["missing_tool"])

    def _run_cli(self, env: dict, *args: str):
        return subprocess.run(
            [
                sys.executable,
                str(CRED_TEST),
                "test",
                "--campaign",
                str(self.campaign),
                "--id",
                self.cred_id,
                *args,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )


if __name__ == "__main__":
    unittest.main()
