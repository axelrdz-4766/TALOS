#!/usr/bin/env python3
"""Credentials precedence in run.sh (provider-neutral).

The real harness must use the provider key from harness.env even when the
launching shell already exports another key. The key variable name is
discovered from Pi's models.json (or <PROVIDER>_API_KEY when not declared).
Pi's stored auth.json still has priority, so run.sh refuses to start when the
resolved Pi credential differs.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

FAKE_PI = r"""#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then
  echo "fake-pi 1.0"
  exit 0
fi
if [ "${1:-}" = "auth" ] && [ "${2:-}" = "check" ]; then
  exit 0
fi
if [ "${1:-}" = "auth" ] && [ "${2:-}" = "print-api-key" ]; then
  printf '%s\n' "${FAKE_PI_KEY:-${TALOS_API_KEY:-}}"
  exit 0
fi
if [ "${1:-}" = "--mode" ] && [ "${2:-}" = "json" ]; then
  printf '%s' "${TALOS_API_KEY:-}" > "${FAKE_KEY_OUT:?}"
  if [ -n "${FAKE_OPENSSL_OUT:-}" ]; then
    printf '%s' "${OPENSSL_CONF:-}" > "$FAKE_OPENSSL_OUT"
  fi
fi
exit 0
"""


def _copy_repo(dest: Path) -> Path:
    ignored = shutil.ignore_patterns(
        ".git",
        "__pycache__",
        "*.pyc",
        "campaigns",
        "evidence",
        "tests",
        "logs",
        "loot",
        "harness.env",
    )
    shutil.copytree(REPO, dest, ignore=ignored)
    return dest


class RunCredentialTests(unittest.TestCase):
    def _run_case(
        self,
        *,
        harness_key: str | None,
        env_key: str,
        pi_key: str | None = None,
        declare_in_models: bool = True,
        openssl_conf: str | None = None,
    ) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _copy_repo(root / "repo")
            campaign_dir = root / "campaigns"
            campaign_dir.mkdir()
            fake_home = root / "home"
            agent_dir = fake_home / ".pi" / "agent"
            agent_dir.mkdir(parents=True)
            if declare_in_models:
                (agent_dir / "models.json").write_text(
                    json.dumps(
                        {
                            "providers": {
                                "testprov": {
                                    "baseUrl": "http://127.0.0.1:9/v1",
                                    "apiKey": "$TALOS_API_KEY",
                                    "api": "openai-completions",
                                    "models": [{"id": "model-x", "name": "model-x"}],
                                }
                            }
                        }
                    ),
                    encoding="utf-8",
                )
            fake_pi = root / "fake-pi"
            fake_pi.write_text(FAKE_PI, encoding="utf-8")
            fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            key_out = root / "used-key"
            openssl_out = root / "used-openssl-conf"

            env = {
                **os.environ,
                "HOME": str(fake_home),
                "CAMPAIGNS_DIR": str(campaign_dir),
                "PI_BIN": str(fake_pi),
                "PI_PROVIDER": "testprov",
                "PI_MODEL": "model-x",
                "TALOS_API_KEY": env_key,
                "FAKE_KEY_OUT": str(key_out),
                "FAKE_OPENSSL_OUT": str(openssl_out),
                "NO_COLOR": "1",
                "MAX_ITERS": "1",
                "TALOS_NO_PROGRESS_WARN": "99",
                "TALOS_NO_PROGRESS_BLOCK": "99",
                "TALOS_FAMILY_FAILS": "99",
            }
            env.pop("OPENSSL_CONF", None)
            if openssl_conf is not None:
                env["OPENSSL_CONF"] = openssl_conf
            if pi_key is None:
                env.pop("FAKE_PI_KEY", None)
            else:
                env["FAKE_PI_KEY"] = pi_key

            harness_lines = []
            if harness_key is not None:
                harness_lines.append(f"TALOS_API_KEY={harness_key}")
            (repo / "harness.env").write_text("\n".join(harness_lines) + "\n", encoding="utf-8")

            created = subprocess.run(
                ["bash", str(repo / "scripts" / "new-target.sh"), "10.0.0.9", "keybox"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaign_dir / "keybox"

            proc = subprocess.run(
                ["bash", str(repo / "scripts" / "run.sh"), str(campaign)],
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            return {
                "rc": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "used_key": key_out.read_text(encoding="utf-8") if key_out.exists() else None,
                "openssl_conf": (
                    openssl_out.read_text(encoding="utf-8")
                    if openssl_out.exists()
                    else None
                ),
                "openssl_conf_exists": (
                    Path(openssl_out.read_text(encoding="utf-8")).is_file()
                    if openssl_out.exists()
                    else False
                ),
                "runmeta": (
                    (campaign / "RUNMETA.md").read_text(encoding="utf-8")
                    if (campaign / "RUNMETA.md").exists()
                    else ""
                ),
            }

    def test_harness_env_key_wins_over_exported_shell_key(self) -> None:
        result = self._run_case(harness_key="key-from-harness", env_key="key-from-shell")
        self.assertEqual(result["rc"], 0, result["stderr"])
        self.assertEqual(result["used_key"], "key-from-harness")
        self.assertIn("difiere de harness.env", str(result["stderr"]))
        self.assertIn("se usa la de harness.env", str(result["stderr"]))
        fingerprint = hashlib.sha256(b"key-from-harness").hexdigest()[:8]
        self.assertIn(f"api_key=harness.env:{fingerprint}", str(result["runmeta"]))

    def test_shell_key_is_used_when_harness_env_has_no_key(self) -> None:
        result = self._run_case(harness_key=None, env_key="key-from-shell")
        self.assertEqual(result["rc"], 0, result["stderr"])
        self.assertEqual(result["used_key"], "key-from-shell")
        fingerprint = hashlib.sha256(b"key-from-shell").hexdigest()[:8]
        self.assertIn(f"api_key=entorno:{fingerprint}", str(result["runmeta"]))

    def test_pi_stored_credential_mismatch_aborts_before_loop(self) -> None:
        result = self._run_case(
            harness_key="key-from-harness",
            env_key="key-from-shell",
            pi_key="key-from-pi-auth",
        )
        self.assertEqual(result["rc"], 1, result["stdout"])
        self.assertIn("Pi resolverá una credencial distinta", str(result["stderr"]))
        self.assertIsNone(result["used_key"])

    def test_run_exports_legacy_openssl_config_by_default(self) -> None:
        result = self._run_case(harness_key=None, env_key="key-from-shell")
        self.assertEqual(result["rc"], 0, result["stderr"])
        self.assertTrue(
            str(result["openssl_conf"]).endswith(
                "/config/openssl-legacy.cnf"
            ),
            result["openssl_conf"],
        )
        self.assertTrue(result["openssl_conf_exists"])

    def test_run_preserves_operator_openssl_conf(self) -> None:
        custom = "/tmp/talos-operator-openssl.cnf"
        result = self._run_case(
            harness_key=None,
            env_key="key-from-shell",
            openssl_conf=custom,
        )
        self.assertEqual(result["rc"], 0, result["stderr"])
        self.assertEqual(result["openssl_conf"], custom)


if __name__ == "__main__":
    unittest.main()
