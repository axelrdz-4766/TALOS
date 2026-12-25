#!/usr/bin/env python3
"""Tests for scripts/new-target.sh: campaign links and playbook overlay."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

NEW_TARGET = Path(__file__).resolve().parent.parent / "scripts" / "new-target.sh"


class NewTargetTests(unittest.TestCase):
    def test_private_playbooks_override_and_repo_playbooks_fill_the_rest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaigns = Path(tmp) / "campaigns"
            private = campaigns / "_playbooks"
            private.mkdir(parents=True)
            (private / "README.md").write_text("# indice privado\n", encoding="utf-8")
            (private / "custom.md").write_text("# playbook privado\n", encoding="utf-8")
            (private / "freepbx.md").write_text("# override privado de freepbx\n", encoding="utf-8")

            env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "AUTONOMY": "low"}
            proc = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.5", "demo"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            campaign = campaigns / "demo"
            playbooks = campaign / "_playbooks"
            self.assertTrue(playbooks.is_dir())

            # El repo completa lo que el privado no tiene.
            self.assertTrue((playbooks / "edge-control-plane.md").is_symlink())
            self.assertTrue((playbooks / "packagekit.md").is_symlink())
            self.assertTrue((playbooks / "recon.md").is_symlink())
            self.assertTrue((playbooks / "edge-control-plane.md").resolve().is_file())
            # El privado gana por nombre.
            self.assertEqual((playbooks / "README.md").resolve(), (private / "README.md").resolve())
            self.assertEqual((playbooks / "freepbx.md").resolve(), (private / "freepbx.md").resolve())
            # El override privado no pisa al repo con un archivo distinto.
            self.assertTrue((playbooks / "custom.md").resolve().is_file())
            for item in playbooks.iterdir():
                self.assertTrue(item.is_symlink(), item)
                self.assertTrue(item.resolve().is_file(), item)

    def test_campaign_links_framework_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            campaigns = Path(tmp) / "campaigns"
            env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "AUTONOMY": "low"}
            proc = subprocess.run(
                ["bash", str(NEW_TARGET), "10.0.0.6", "demo2"],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            campaign = campaigns / "demo2"
            for name in ("AGENT.md", "metodologia.md", "herramientas.md"):
                self.assertTrue((campaign / name).is_symlink(), name)
            self.assertTrue((campaign / "STATE.md").is_file())
            self.assertTrue((campaign / "HINTS.md").is_file())
            self.assertTrue((campaign / "ASSETS.md").is_file())
            self.assertTrue((campaign / "HYPOTHESES.md").is_file())
            self.assertTrue((campaign / "SCOPE.md").is_file())
            self.assertIn(
                "| ID | tipo | valor | padre | origen | evidencia | cobertura | hechos | motivo |",
                (campaign / "ASSETS.md").read_text(encoding="utf-8"),
            )
            self.assertIn("10.0.0.6", (campaign / "STATE.md").read_text(encoding="utf-8"))
            self.assertIn(
                "- ALLOWED_HOSTS:",
                (campaign / "TARGET.md").read_text(encoding="utf-8"),
            )
            facts = (campaign / "FACTS.md").read_text(encoding="utf-8")
            self.assertNotIn("{{FECHA}}", facts)


if __name__ == "__main__":
    unittest.main()
