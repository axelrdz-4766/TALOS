#!/usr/bin/env python3
"""Tests for ad_policy.py and its cred_test lockout integration."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import ad_policy  # noqa: E402
import credentials  # noqa: E402


class AdPolicyPureTests(unittest.TestCase):
    def test_interval_and_attrs(self) -> None:
        self.assertEqual(ad_policy.ldap_interval_seconds("-18000000000"), 1800)
        self.assertEqual(ad_policy.ldap_interval_seconds(0), 0)
        self.assertEqual(ad_policy.ldap_interval_seconds("-36000000000"), 3600)
        self.assertIsNone(ad_policy.ldap_interval_seconds("no-num"))
        parsed = ad_policy.parse_policy_attrs(
            {
                "lockoutThreshold": ["10"],
                "lockoutDuration": ["-18000000000"],
                "lockoutObservationWindow": ["-18000000000"],
            }
        )
        self.assertEqual(parsed["lockout_threshold"], 10)
        self.assertEqual(parsed["lockout_duration_s"], 1800)
        self.assertEqual(parsed["lockout_observation_window_s"], 1800)
        self.assertFalse(parsed["manual_unlock"])
        disabled = ad_policy.parse_policy_attrs(
            {"lockoutThreshold": 0, "lockoutDuration": 0}
        )
        self.assertTrue(disabled["no_lockout_configured"])
        self.assertFalse(disabled["manual_unlock"])
        manual = ad_policy.parse_policy_attrs(
            {"lockoutThreshold": 5, "lockoutDuration": 0}
        )
        self.assertTrue(manual["manual_unlock"])

    def test_parse_ldif_policy(self) -> None:
        ldif = (
            "dn: DC=corp,DC=test\r\n"
            "objectClass: domainDNS\r\n"
            "lockoutThreshold: 10\r\n"
            "lockoutDuration: -6000000\r\n 000\r\n"
            "lockoutObservationWindow: -6000000000\r\n"
            "\r\n"
            "dn: CN=other\r\n"
            "objectClass: group\r\n"
        )
        parsed = ad_policy.parse_ldif_policy(ldif)
        self.assertEqual(parsed["lockout_threshold"], 10)
        self.assertEqual(parsed["lockout_duration_s"], 600)
        self.assertEqual(parsed["lockout_observation_window_s"], 600)
        with self.assertRaises(ValueError):
            ad_policy.parse_ldif_policy("dn: x\nobjectClass: group\n")

    def test_recommended_and_combine_limits(self) -> None:
        parsed = {
            "lockout_threshold": 10,
            "lockout_duration_s": 1800,
            "lockout_observation_window_s": 1800,
            "manual_unlock": False,
            "no_lockout_configured": False,
        }
        recommended = ad_policy.recommended_cred_policy(parsed)
        self.assertEqual(recommended["fail_pause"], 5)
        self.assertEqual(recommended["pause_s"], 1800)
        combined = ad_policy.combine_limits(
            5, 300, 10, {"enabled": True, "fail_pause": 2, "pause_s": 1800, "min_interval": 5}
        )
        self.assertEqual(combined["fail_pause"], 2)
        self.assertEqual(combined["pause_s"], 1800)
        self.assertEqual(combined["min_interval"], 10)
        lax = ad_policy.combine_limits(
            3, 300, 10, {"enabled": True, "fail_pause": 9, "pause_s": 60, "min_interval": 1}
        )
        self.assertEqual(lax["fail_pause"], 3)
        self.assertEqual(lax["pause_s"], 300)
        manual = ad_policy.combine_limits(
            3, 300, 10, {"enabled": True, "manual_unlock": True}
        )
        self.assertTrue(manual["manual_unlock_block"])
        env_only = ad_policy.combine_limits(3, 300, 10, None)
        self.assertEqual(env_only["source"], "env")
        self.assertFalse(env_only["manual_unlock_block"])
        disabled = ad_policy.recommended_cred_policy(
            {
                "lockout_threshold": 0,
                "lockout_duration_s": 0,
                "lockout_observation_window_s": 0,
                "manual_unlock": False,
                "no_lockout_configured": True,
            }
        )
        self.assertFalse(disabled["enabled"])

    def test_save_load_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaign = Path(tmp) / "box"
            campaign.mkdir()
            cfg = ad_policy.recommended_cred_policy(
                {
                    "lockout_threshold": 5,
                    "lockout_duration_s": 1800,
                    "lockout_observation_window_s": 1800,
                    "manual_unlock": False,
                    "no_lockout_configured": False,
                }
            )
            path = ad_policy.save_policy(campaign, cfg, {"source": "test"})
            self.assertTrue(path.is_file())
            self.assertEqual(ad_policy.load_policy(campaign), cfg)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "ad_policy.py"),
                    "plan",
                    "--ldif-file",
                    str(self._ldif(Path(tmp))),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["parsed"]["lockout_threshold"], 10)
            self.assertEqual(data["recommended"]["fail_pause"], 5)
            shown = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "ad_policy.py"),
                    "show",
                    "--campaign",
                    str(campaign),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(shown.returncode, 0, shown.stderr)
            self.assertTrue(json.loads(shown.stdout)["policy"]["enabled"])

    def _ldif(self, root: Path) -> Path:
        path = root / "policy.ldif"
        path.write_text(
            "dn: DC=corp,DC=test\n"
            "lockoutThreshold: 10\n"
            "lockoutDuration: -18000000000\n"
            "lockoutObservationWindow: -18000000000\n",
            encoding="utf-8",
        )
        return path

    def test_cred_test_manual_unlock_block_and_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            campaigns = root / "campaigns"
            campaigns.mkdir()
            env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "NO_COLOR": "1"}
            created = subprocess.run(
                ["bash", str(SCRIPTS / "new-target.sh"), "127.0.0.1", "adcred"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "adcred"
            cred_id = credentials.add_credential(
                campaign, "password", "usuario", "secreto-lab", "test", []
            )
            parsed = ad_policy.parse_policy_attrs(
                {"lockoutThreshold": 5, "lockoutDuration": 0}
            )
            ad_policy.save_policy(campaign, ad_policy.recommended_cred_policy(parsed))
            base_env = {**env, "TALOS_CRED_FAIL_PAUSE": "5", "TALOS_CRED_PAUSE_S": "300"}
            blocked = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "cred_test.py"),
                    "test",
                    "--campaign",
                    str(campaign),
                    "--id",
                    cred_id,
                    "--service",
                    "ssh://127.0.0.1:22",
                    "--min-interval-s",
                    "0",
                ],
                capture_output=True,
                text=True,
                env=base_env,
                timeout=60,
            )
            self.assertEqual(blocked.returncode, 3, blocked.stderr + blocked.stdout)
            payload = json.loads(blocked.stdout)
            self.assertTrue(payload.get("manual_unlock_block"))
            biin = root / "bin"
            biin.mkdir()
            fake_ssh = biin / "ssh"
            fake_ssh.write_text(
                "#!/usr/bin/env bash\necho 'uid=0(root) gid=0(root)'\nexit 0\n",
                encoding="utf-8",
            )
            fake_ssh.chmod(0o755)
            allowed_env = {
                **base_env,
                "PATH": str(biin) + os.pathsep + env.get("PATH", ""),
            }
            allowed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "cred_test.py"),
                    "test",
                    "--campaign",
                    str(campaign),
                    "--id",
                    cred_id,
                    "--service",
                    "ssh://127.0.0.1:22",
                    "--min-interval-s",
                    "0",
                    "--i-accept-manual-lockout-risk",
                ],
                capture_output=True,
                text=True,
                env=allowed_env,
                timeout=60,
            )
            self.assertEqual(allowed.returncode, 0, allowed.stderr + allowed.stdout)
            result = json.loads(allowed.stdout)
            self.assertTrue(result.get("ok"))
            self.assertTrue(result.get("manual_unlock_override_usado"))


if __name__ == "__main__":
    unittest.main()
