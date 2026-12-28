#!/usr/bin/env python3
"""End-to-end tests for target health pausing and gate reopen circuit breaker."""
from __future__ import annotations

import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import ASSET_COLUMNS, read_table, render_table  # noqa: E402

FAKE_PI = r"""#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "fake-pi 1.0"; exit 0; fi
if [ "${1:-}" = "auth" ]; then
  if [ "${2:-}" = "print-api-key" ]; then printf '%s\n' "${TALOS_API_KEY:-}"; fi
  exit 0
fi
case " $* " in
  *" --mode json "*) ;;
  *) exit 0 ;;
esac
echo call >> "${FAKE_PI_COUNT:?}"
if [ "${FAKE_SET_DONE:-0}" = "1" ] && [ -n "${FAKE_CAMPAIGN:-}" ]; then
  sed -i 's/^STATUS: RUNNING/STATUS: DONE/' "${FAKE_CAMPAIGN}/STATE.md"
fi
if [ "${FAKE_STOP_ON_CALL:-0}" = "1" ] && [ -n "${FAKE_CAMPAIGN:-}" ]; then
  touch "${FAKE_CAMPAIGN}/STOP"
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


class RunTargetHealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = _copy_repo(self.root / "repo")
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        self.fake_home = self.root / "home"
        self.fake_home.mkdir()
        self.fake_pi = self.root / "fake-pi"
        self.fake_pi.write_text(FAKE_PI, encoding="utf-8")
        self.fake_pi.chmod(
            self.fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        )
        self.count_file = self.root / "count"
        self.env = {
            **os.environ,
            "HOME": str(self.fake_home),
            "CAMPAIGNS_DIR": str(self.campaigns),
            "PI_BIN": str(self.fake_pi),
            "PI_PROVIDER": "testprov",
            "PI_MODEL": "model-x",
            "NO_COLOR": "1",
            "MAX_ITERS": "10",
            "TALOS_NO_PROGRESS_WARN": "99",
            "TALOS_NO_PROGRESS_BLOCK": "99",
            "TALOS_FAMILY_FAILS": "99",
            "TALOS_TARGET_HEALTH": "off",
            "TALOS_TARGET_HEALTH_BACKOFF": "0",
            "TALOS_GATE_REOPEN_MAX": "3",
            "TALOS_TRANSIENT_RETRIES": "0",
            "FAKE_PI_COUNT": str(self.count_file),
        }
        for key in (
            "TALOS_AGGRESSIVE",
            "TALOS_API_KEY",
            "TALOS_FAMILY_FAIL_MODE",
            "TALOS_FAMILY_EXHAUST_ACTION",
            "TALOS_NOPROG_EXHAUST_ACTION",
            "TALOS_PIVOT_MAX",
            "TALOS_PROOF_GATE",
            "TALOS_RECON_GATE",
            "TALOS_ROOT_SVC_GATE",
            "TALOS_FS_POLICY",
            "TALOS_DLP_GUARD",
        ):
            self.env.pop(key, None)

    def _create_campaign(self, name: str, port: int | None = None) -> Path:
        created = subprocess.run(
            ["bash", str(self.repo / "scripts" / "new-target.sh"), "127.0.0.1", name],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        campaign = self.campaigns / name
        if port is not None:
            (campaign / "ASSETS.md").write_text(
                "# ASSETS\n\n"
                + render_table(
                    ASSET_COLUMNS,
                    [
                        [
                            "A-001",
                            "port",
                            f"{port}/tcp",
                            "—",
                            "F-001",
                            "notes/x",
                            "CUBIERTO",
                            "F-001",
                            "—",
                        ]
                    ],
                )
                + "\n",
                encoding="utf-8",
            )
        return campaign

    def _run(self, campaign: Path, extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **extra, "FAKE_CAMPAIGN": str(campaign)}
        return subprocess.run(
            ["bash", str(self.repo / "scripts" / "run.sh"), str(campaign)],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
        )

    def _logs(self, campaign: Path) -> str:
        return "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((campaign / "logs").glob("loop-*.log"))
        )

    def test_degraded_blocks_before_pi_and_resume_recovers(self) -> None:
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        campaign = self._create_campaign("unhealthy", port=port)
        proc = self._run(campaign, {"TALOS_TARGET_HEALTH": "safe"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertFalse(self.count_file.exists())
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("TARGET_UNHEALTHY", state)
        runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
        self.assertIn("target_health=DEGRADED", runmeta)
        self.assertIn("TARGET: DEGRADED", self._logs(campaign))

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(5)
        self.addCleanup(listener.close)
        resumed = self._run(
            campaign,
            {
                "TALOS_TARGET_HEALTH": "safe",
                "FAKE_STOP_ON_CALL": "1",
            },
        )
        self.assertEqual(resumed.returncode, 0, resumed.stderr + resumed.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8").count("call"), 1)
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertNotIn("TARGET_UNHEALTHY", state)
        self.assertIn("STATUS: RUNNING", state)
        self.assertIn("recuperado tras BLOCKED por TARGET_UNHEALTHY", self._logs(campaign))

    def test_degraded_does_not_reopen_documentary_iteration(self) -> None:
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        campaign = self._create_campaign("docsdown", port=port)
        proc = self._run(campaign, {"TALOS_TARGET_HEALTH": "safe"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertFalse(self.count_file.exists())
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("TARGET_UNHEALTHY", state)
        second = self._run(campaign, {"TALOS_TARGET_HEALTH": "safe"})
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        self.assertFalse(self.count_file.exists())
        self.assertIn("STATUS: BLOCKED", (campaign / "STATE.md").read_text(encoding="utf-8"))
        self.assertNotIn("CIERRE INCOMPLETO", self._logs(campaign))
        self.assertFalse((campaign / "logs" / "CLOSE_REVIEW.md").exists())

    def test_health_artifact_degrades_restarts_blocked_campaign(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        campaign = self._create_campaign("artifact", port=port)
        (campaign / "FINDINGS.md").write_text(
            "# FINDINGS\n\n| fase | hallazgo | comando | artefacto | ts | impacto |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
            "| F1 | demo | true | logs/x | 2026-01-01 | demo |\n\n"
            "## Cadena\n| F1 | demo | true | logs/x | 2026-01-01 | demo |\n",
            encoding="utf-8",
        )
        (campaign / "POSTMORTEM.md").write_text(
            "# POSTMORTEM — demo\n\n## 1. Resultado\n- bloqueado\n\n"
            "## 2. Dónde se atoró\n- target\n\n## 3. Qué costó más\n- nada\n\n"
            "## 4. Vectores descartados\n- ninguno\n\n## 5. Cambios propuestos\n- nada\n",
            encoding="utf-8",
        )
        state_path = campaign / "STATE.md"
        state = state_path.read_text(encoding="utf-8")
        state = state.replace("STATUS: RUNNING", "STATUS: BLOCKED")
        state = state.replace("BLOCKERS:", "BLOCKERS: ")
        state_path.write_text(state, encoding="utf-8")
        (campaign / "logs").mkdir(exist_ok=True)
        (campaign / "logs" / "TARGET_HEALTH.json").write_text(
            '{"state": "DEGRADED", "reasons": ["previo"]}\n', encoding="utf-8"
        )
        proc = self._run(
            campaign,
            {"TALOS_TARGET_HEALTH": "safe", "FAKE_STOP_ON_CALL": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8").count("call"), 1)
        state = state_path.read_text(encoding="utf-8")
        self.assertIn("STATUS: RUNNING", state)

    def test_free_text_blocker_is_not_auto_resumed(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        campaign = self._create_campaign("freetext", port=port)
        (campaign / "FINDINGS.md").write_text(
            "# FINDINGS\n\n| fase | hallazgo | comando | artefacto | ts | impacto |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
            "| F1 | demo | true | logs/x | 2026-01-01 | demo |\n\n"
            "## Cadena\n| F1 | demo | true | logs/x | 2026-01-01 | demo |\n",
            encoding="utf-8",
        )
        (campaign / "POSTMORTEM.md").write_text(
            "# POSTMORTEM — demo\n\n## 1. Resultado\n- bloqueado\n\n"
            "## 2. Dónde se atoró\n- target\n\n## 3. Qué costó más\n- nada\n\n"
            "## 4. Vectores descartados\n- ninguno\n\n## 5. Cambios propuestos\n- nada\n",
            encoding="utf-8",
        )
        state_path = campaign / "STATE.md"
        state = state_path.read_text(encoding="utf-8")
        state = state.replace("STATUS: RUNNING", "STATUS: BLOCKED")
        state = state.replace("PHASE: F1", "PHASE: F4")
        state = state.replace(
            "BLOCKERS:", "BLOCKERS: Target inalcanzable por timeout"
        )
        state_path.write_text(state, encoding="utf-8")
        (campaign / "logs").mkdir(exist_ok=True)
        (campaign / "logs" / "TARGET_HEALTH.json").write_text(
            '{"state": "DEGRADED", "reasons": ["previo"]}\n', encoding="utf-8"
        )
        proc = self._run(campaign, {"TALOS_TARGET_HEALTH": "safe"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertFalse(self.count_file.exists())
        state = state_path.read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)

    def test_healthy_target_is_probed_and_loop_runs(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        campaign = self._create_campaign("healthy", port=port)
        proc = self._run(
            campaign,
            {"TALOS_TARGET_HEALTH": "safe", "FAKE_STOP_ON_CALL": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8").count("call"), 1)
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: RUNNING", state)
        self.assertNotIn("TARGET_UNHEALTHY", state)

    def test_gate_reopen_guard_blocks_sterile_loop(self) -> None:
        campaign = self._create_campaign("loopbox")
        proc = self._run(
            campaign,
            {
                "TALOS_PROOF_GATE": "enforce",
                "TALOS_GATE_REOPEN_MAX": "2",
                "FAKE_SET_DONE": "1",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(self.count_file.read_text(encoding="utf-8").count("call"), 3)
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        self.assertIn("STATUS: BLOCKED", state)
        self.assertIn("GATE_REOPEN_LOOP", state)
        self.assertIn("bucle de reaperturas estériles", self._logs(campaign))


if __name__ == "__main__":
    unittest.main()
