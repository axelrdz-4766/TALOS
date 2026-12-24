#!/usr/bin/env python3
"""End-to-end test of the no-progress guard wired into run.sh.

Uses a fake Pi binary that exits without changing state. After the configured
number of zero-VERIFIED iterations the loop must inject the review prompt and
then stop with STATUS=BLOCKED / SIN_PROGRESO.
"""
from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NEW_TARGET = REPO / "scripts" / "new-target.sh"
RUN = REPO / "scripts" / "run.sh"


class RunLoopNoProgressTests(unittest.TestCase):
    def test_loop_blocks_after_no_progress_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            campaigns = tmp_path / "campaigns"
            campaigns.mkdir()
            fake_pi = tmp_path / "fake-pi"
            fake_pi.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            env = {
                **os.environ,
                "CAMPAIGNS_DIR": str(campaigns),
                "PI_BIN": str(fake_pi),
                "NO_COLOR": "1",
                "MAX_ITERS": "10",
                "TALOS_NO_PROGRESS_WARN": "2",
                "TALOS_NO_PROGRESS_BLOCK": "3",
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.5", "loopbox"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "loopbox"

            proc = subprocess.run(
                ["bash", str(RUN), str(campaign)],
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            self.assertIn("STATUS: BLOCKED", state)
            self.assertIn("SIN_PROGRESO", state)
            self.assertIn("NEXT: SIN_PROGRESO", state)
            logs = "\n".join(
                path.read_text(encoding="utf-8", errors="replace")
                for path in sorted((campaign / "logs").glob("loop-*.log"))
            )
            self.assertIn("NO-PROGRESO: revisión de cobertura agregada", logs)
            self.assertIn("# DIGEST DE ESTADO", logs)
            self.assertIn("STOP: SIN_PROGRESO", logs)
            self.assertIn("=== ITER 3", logs)
            self.assertNotIn("=== ITER 4", logs)
            progress = campaign / "logs" / "progress.json"
            self.assertTrue(progress.exists())
            self.assertIn('"blocked": true', progress.read_text(encoding="utf-8"))
            runmeta = (campaign / "RUNMETA.md").read_text(encoding="utf-8")
            self.assertIn("target=10.0.0.5", runmeta)
            self.assertIn("commit=", runmeta)
            self.assertIn("no_progress=2/3", runmeta)




class RunLoopIntegrityTests(unittest.TestCase):
    def test_fact_deletion_reopens_done_state_and_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            campaigns = tmp_path / "campaigns"
            campaigns.mkdir()
            fake_pi = tmp_path / "fake-pi"
            fake_pi.write_text(
                "#!/usr/bin/env bash\n"
                "case \" $* \" in\n"
                "  *\" --mode json \"*) ;;\n"
                "  *) exit 0 ;;\n"
                "esac\n"
                "if [ ! -f \"$FAKE_CAMPAIGN/logs/fake-corrupted\" ]; then\n"
                "  touch \"$FAKE_CAMPAIGN/logs/fake-corrupted\"\n"
                "  sed -i '/^| F-001 /d' \"$FAKE_CAMPAIGN/FACTS.md\"\n"
                "  sed -i 's/^STATUS: .*/STATUS: DONE/' \"$FAKE_CAMPAIGN/STATE.md\"\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            env = {
                **os.environ,
                "CAMPAIGNS_DIR": str(campaigns),
                "PI_BIN": str(fake_pi),
                "NO_COLOR": "1",
                "MAX_ITERS": "10",
                "TALOS_NO_PROGRESS_WARN": "99",
                "TALOS_NO_PROGRESS_BLOCK": "99",
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.5", "integritybox"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "integritybox"
            env["FAKE_CAMPAIGN"] = str(campaign)

            proc = subprocess.run(
                ["bash", str(RUN), str(campaign)],
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            logs = "\n".join(
                path.read_text(encoding="utf-8", errors="replace")
                for path in sorted((campaign / "logs").glob("loop-*.log"))
            )
            self.assertIn("INTEGRIDAD: estado reabierto a RUNNING", logs)
            self.assertIn("hecho histórico eliminado F-001", logs)
            self.assertIn("VALIDACIÓN FALLIDA", logs)
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            self.assertIn("STATUS: BLOCKED", state)
            self.assertIn("3 validaciones fallidas", state)




class RunLoopFamilyBudgetTests(unittest.TestCase):
    def test_family_failures_block_the_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            campaigns = tmp_path / "campaigns"
            campaigns.mkdir()
            fake_pi = tmp_path / "fake-pi"
            fake_pi.write_text(
                "#!/usr/bin/env bash\n"
                "case \" $* \" in\n"
                "  *\" --mode json \"*) ;;\n"
                "  *) exit 0 ;;\n"
                "esac\n"
                "C=\"$FAKE_CAMPAIGN\"\n"
                "ID=\"$(python3 \"$TALOS_ROOT/scripts/campaign_state.py\" --campaign \"$C\" "
                "intent add --sources F-001 --accion probar --cmd true --effect x --gate no "
                "--alineacion objetivo --familia familyx 2>/dev/null)\" || exit 0\n"
                "python3 \"$TALOS_ROOT/scripts/campaign_state.py\" --campaign \"$C\" "
                "fact add --tag FAILED --hecho resultado --artefacto logs/x --padre \"$ID\" "
                ">/dev/null 2>&1 || true\n"
                "python3 \"$TALOS_ROOT/scripts/campaign_state.py\" --campaign \"$C\" "
                "intent done \"$ID\" >/dev/null 2>&1 || true\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            env = {
                **os.environ,
                "CAMPAIGNS_DIR": str(campaigns),
                "PI_BIN": str(fake_pi),
                "NO_COLOR": "1",
                "MAX_ITERS": "10",
                "TALOS_NO_PROGRESS_WARN": "99",
                "TALOS_NO_PROGRESS_BLOCK": "99",
                "TALOS_FAMILY_FAILS": "3",
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.9", "familybox"],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "familybox"
            env["FAKE_CAMPAIGN"] = str(campaign)

            proc = subprocess.run(
                ["bash", str(RUN), str(campaign)],
                capture_output=True, text=True, env=env, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            self.assertIn("STATUS: BLOCKED", state)
            self.assertIn("FAMILIA_AGOTADA", state)
            logs = "\n".join(
                path.read_text(encoding="utf-8", errors="replace")
                for path in sorted((campaign / "logs").glob("loop-*.log"))
            )
            self.assertIn("STOP: FAMILIA_AGOTADA familyx (3 intentos", logs)
            self.assertNotIn("=== ITER 4", logs)




class RunLoopClosureTests(unittest.TestCase):
    def test_incomplete_close_reopens_a_documentary_iteration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            campaigns = tmp_path / "campaigns"
            campaigns.mkdir()
            fake_pi = tmp_path / "fake-pi"
            fake_pi.write_text(
                "#!/usr/bin/env bash\n"
                "case \" $* \" in\n"
                "  *\" --mode json \"*) ;;\n"
                "  *) exit 0 ;;\n"
                "esac\n"
                "C=\"$FAKE_CAMPAIGN\"\n"
                "if [ ! -f \"$C/logs/fake-close-first\" ]; then\n"
                "  touch \"$C/logs/fake-close-first\"\n"
                "  python3 \"$TALOS_ROOT/scripts/state_set.py\" \"$C\" STATUS DONE >/dev/null\n"
                "  exit 0\n"
                "fi\n"
                "cat > \"$C/FINDINGS.md\" <<'FINDINGS_EOF'\n"
                "# FINDINGS\n\n"
                "| fase | hallazgo | comando | artefacto | ts | impacto |\n"
                "| --- | --- | --- | --- | --- | --- |\n"
                "| F1 | demo | true | logs/x | 2026-01-01 | demo |\n\n"
                "## Cadena\nF-001 -> cierre\n"
                "FINDINGS_EOF\n"
                "cat > \"$C/POSTMORTEM.md\" <<'POST_EOF'\n"
                "# POSTMORTEM — demo\n\n"
                "## 1. Resultado\n- Estado final: DONE\n\n"
                "## 2. Dónde se atoró\n- nada\n\n"
                "## 3. Qué costó más\n- nada\n\n"
                "## 4. Vectores descartados (DEADENDS)\n- ninguno\n\n"
                "## 5. Cambios propuestos\n- protocolo\n\n"
                "## 6. Próxima caja / experimento\n- nada\n"
                "POST_EOF\n"
                "python3 \"$TALOS_ROOT/scripts/state_set.py\" \"$C\" STATUS DONE >/dev/null\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            env = {
                **os.environ,
                "CAMPAIGNS_DIR": str(campaigns),
                "PI_BIN": str(fake_pi),
                "NO_COLOR": "1",
                "MAX_ITERS": "10",
                "TALOS_NO_PROGRESS_WARN": "99",
                "TALOS_NO_PROGRESS_BLOCK": "99",
                "TALOS_FAMILY_FAILS": "99",
                "TALOS_RECON_GATE": "warn",
            }
            created = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.10", "closebox"],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(created.returncode, 0, created.stderr)
            campaign = campaigns / "closebox"
            env["FAKE_CAMPAIGN"] = str(campaign)

            proc = subprocess.run(
                ["bash", str(RUN), str(campaign)],
                capture_output=True, text=True, env=env, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            logs = "\n".join(
                path.read_text(encoding="utf-8", errors="replace")
                for path in sorted((campaign / "logs").glob("loop-*.log"))
            )
            self.assertIn("CIERRE INCOMPLETO (DONE)", logs)
            self.assertIn("CIERRE: prompt documental reemplaza", logs)
            self.assertIn("=== ITER 2", logs)
            state = (campaign / "STATE.md").read_text(encoding="utf-8")
            self.assertIn("STATUS: DONE", state)
            self.assertFalse((campaign / "logs" / "CLOSE_REVIEW.md").exists())


if __name__ == "__main__":
    unittest.main()
