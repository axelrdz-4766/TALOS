#!/usr/bin/env python3
"""Tests for tools/f6-inventory v2 (systemd security properties + candidates)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tools" / "f6-inventory"
sys.path.insert(0, str(REPO / "scripts"))
from campaign_lib import read_table, render_table  # noqa: E402

MARKERS = (
    "== F6 INVENTORY ==",
    "== OS ==",
    "== PACKAGES ==",
    "== SYSTEMD ==",
    "== PROCESSES ==",
    "== SOCKETS ==",
    "== DBUS ==",
    "== POLKIT ==",
    "== TOOLS ==",
    "== SYSTEMD PROPERTIES ==",
    "== F6 CANDIDATES ==",
)


class F6InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / "fake_bin"
        self.bin.mkdir()
        work = self.root / "work"
        work.mkdir()
        self.exec_script = work / "exec_script.sh"
        self.exec_script.write_text("#!/bin/sh\n", encoding="utf-8")
        self.exec_script.chmod(0o666)
        self._write_fake("systemctl", self._systemctl_body())
        self._write_fake("dpkg-query", 'echo "nmap 7.90"\n')
        self._write_fake("busctl", 'echo "NAME PID USER"\n')
        self._write_fake("ss", 'echo "State Recv-Q"\n')
        self._write_fake("ps", 'echo "USER PID"\n')
        self._write_fake("pkaction", 'echo "action fake"\n')
        self.env = {
            **os.environ,
            "PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", ""),
        }

    def _write_fake(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def _systemctl_body(self) -> str:
        return f"""if [ "${{1:-}}" = "list-units" ]; then
  echo "UNIT LOAD ACTIVE SUB DESCRIPTION"
  echo "fw-verify.service loaded active running Firmware verifier"
elif [ "${{1:-}}" = "list-sockets" ]; then
  echo "sockets fake"
elif [ "${{1:-}}" = "show" ]; then
  cat <<'EOF'
Id=incron.service
ActiveState=active
User=
PrivateTmp=yes
ProtectSystem=no
AmbientCapabilities=
ExecStart={{ path={self.exec_script} ; argv[]={self.exec_script} ; ignore_errors=no }}

Id=other.service
ActiveState=active
User=www-data
PrivateTmp=no
ProtectSystem=strict
AmbientCapabilities=cap_net_bind_service
ExecStart={{ path=/usr/bin/other ; argv[]=/usr/bin/other }}
EOF
else
  exit 1
fi
exit 0
"""

    def run_inventory(self, out: Path, cwd: Path | None = None):
        return subprocess.run(
            ["sh", str(SCRIPT), str(out)],
            cwd=str(cwd or self.root),
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )

    def test_sections_findings_and_cleanup(self) -> None:
        out = self.root / "inventory.txt"
        proc = self.run_inventory(out)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), str(out))
        text = out.read_text(encoding="utf-8", errors="replace")
        for marker in MARKERS:
            self.assertIn(marker, text)
        self.assertLess(text.index("== SYSTEMD =="), text.index("== DBUS =="))
        self.assertLess(text.index("== DBUS =="), text.index("== SYSTEMD PROPERTIES =="))
        self.assertLess(
            text.index("== SYSTEMD PROPERTIES =="), text.index("== F6 CANDIDATES ==")
        )
        self.assertIn("FINDING private-tmp unit=incron.service", text)
        self.assertIn("FINDING ambient-caps unit=other.service", text)
        self.assertIn("FINDING writable-exec unit=incron.service", text)
        left = list(out.parent.glob(".f6-sysprops-*.tmp"))
        self.assertEqual(left, [])

    def test_gate_accepts_generated_inventory(self) -> None:
        campaigns = self.root / "campaigns"
        campaigns.mkdir()
        env = {**self.env, "CAMPAIGNS_DIR": str(campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(REPO / "scripts" / "new-target.sh"), "10.0.0.5", "rootbox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        campaign = campaigns / "rootbox"
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        state = state.replace("PHASE: F1", "PHASE: F6")
        state = state.replace("FOOTHOLD: no", "FOOTHOLD: yes")
        (campaign / "STATE.md").write_text(state, encoding="utf-8")
        out = campaign / "notes" / "f6-inventory-v2.txt"
        proc = self.run_inventory(out, cwd=campaign)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        header, rows = read_table(campaign / "FACTS.md")
        rows.append(
            [
                f"F-{len(rows) + 1:03d}",
                "VERIFIED",
                "ROOTSVC: packages=2 units=1 dbus=0; inventario root/D-Bus",
                "tools/f6-inventory",
                "notes/f6-inventory-v2.txt",
                "2026-01-01",
                "—",
            ]
        )
        (campaign / "FACTS.md").write_text(
            render_table(header, rows) + "\n", encoding="utf-8"
        )
        gate = subprocess.run(
            [
                sys.executable,
                str(REPO / "scripts" / "root_svc_gate.py"),
                str(campaign),
                "--mode",
                "enforce",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)


if __name__ == "__main__":
    unittest.main()
