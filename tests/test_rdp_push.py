#!/usr/bin/env python3
"""Tests for tools/rdp-push (chunks, command generation and fake nxc)."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "rdp-push"
SECRET = "RDP" + "-Plan-77"


def load_tool():
    loader = SourceFileLoader("talos_rdp_push", str(TOOL))
    spec = importlib.util.spec_from_loader("talos_rdp_push", loader)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FAKE_NXC = r'''#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import re
import sys
from pathlib import Path

argv = sys.argv[1:]
if os.environ.get("FAKE_NXC_ARGV"):
    with open(os.environ["FAKE_NXC_ARGV"], "a", encoding="utf-8") as handle:
        handle.write(json.dumps(argv) + "\n")
if "-p" in argv and os.environ.get("FAKE_NXC_PASSWORD_INFO"):
    password_path = Path(argv[argv.index("-p") + 1])
    info = {
        "mode": oct(password_path.stat().st_mode & 0o777),
        "content": password_path.read_text(encoding="utf-8"),
    }
    Path(os.environ["FAKE_NXC_PASSWORD_INFO"]).write_text(
        json.dumps(info), encoding="utf-8"
    )

root = Path(os.environ["FAKE_NXC_ROOT"])

def mapped(raw):
    text = str(raw).replace("\\", "/")
    if re.match(r"^[A-Za-z]:", text):
        text = text[3:]
    return root / text.lstrip("/")

def unescape(raw):
    return raw.replace("''", "'")

command = argv[argv.index("-X") + 1] if "-X" in argv else ""

chunk_match = re.match(
    r"^(Set|Add)-Content -Path '((?:[^']|'')*)' -Value '((?:[^']|'')*)' "
    r"-Encoding ASCII; Write-Output 'TALOS-CHUNK-OK'$",
    command,
)
if chunk_match:
    operation, raw_path, raw_value = chunk_match.groups()
    target = mapped(unescape(raw_path))
    target.parent.mkdir(parents=True, exist_ok=True)
    if operation == "Set":
        target.write_text(raw_value + "\n", encoding="ascii")
    else:
        with target.open("a", encoding="ascii") as handle:
            handle.write(raw_value + "\n")
    print("TALOS-CHUNK-OK")
    raise SystemExit(0)

if command.startswith("certutil -decode "):
    match = re.match(r"^certutil -decode '(.+?)' '(.+?)'; ", command)
    expected_match = re.search(r"\$h -ne '([0-9a-f]{64})'", command)
    if not match or not expected_match:
        print("bad decode command", file=sys.stderr)
        raise SystemExit(2)
    source = mapped(unescape(match.group(1)))
    target = mapped(unescape(match.group(2)))
    payload = base64.b64decode("".join(source.read_text(encoding="ascii").split()))
    if os.environ.get("FAKE_NXC_CORRUPT") == "1":
        payload = payload[:-1] + bytes([payload[-1] ^ 1])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    if digest != expected_match.group(1):
        print("TALOS-SHA256-MISMATCH", file=sys.stderr)
        raise SystemExit(1)
    print(f"TALOS-SHA256-OK {digest}")
    raise SystemExit(0)

if command.startswith("Move-Item -Force -ErrorAction Stop "):
    match = re.match(
        r"^Move-Item -Force -ErrorAction Stop -LiteralPath '(.+?)' "
        r"-Destination '(.+?)'; ",
        command,
    )
    if not match:
        print("bad move command", file=sys.stderr)
        raise SystemExit(2)
    source = mapped(unescape(match.group(1)))
    target = mapped(unescape(match.group(2)))
    target.parent.mkdir(parents=True, exist_ok=True)
    os.replace(source, target)
    print("TALOS-MOVE-OK")
    raise SystemExit(0)

if command.startswith("Remove-Item -Force -ErrorAction SilentlyContinue "):
    for raw in re.findall(r"-LiteralPath '((?:[^']|'')*)'", command):
        mapped(unescape(raw)).unlink(missing_ok=True)
    print("TALOS-CLEANUP-OK")
    raise SystemExit(0)

print("unsupported command", file=sys.stderr)
raise SystemExit(2)
'''


class RdpPushTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.local = self.root / "payload.bin"
        self.local.write_bytes(b"talos-rdp-push\n" + bytes(range(64)))
        self.password = self.root / "password.txt"
        self.password.write_text(SECRET + "\n", encoding="utf-8")
        self.password.chmod(0o600)
        self.remote = r"C:\tmp\payload.bin"
        self.fake_root = self.root / "remote"
        self.fake_root.mkdir()
        self.argv_file = self.root / "argv.jsonl"
        self.password_info = self.root / "password-info.json"
        self.fake_bin = self.root / "bin"
        self.fake_bin.mkdir()
        fake = self.fake_bin / "nxc"
        fake.write_text(FAKE_NXC, encoding="utf-8")
        fake.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": str(self.fake_bin) + os.pathsep + os.environ.get("PATH", ""),
            "FAKE_NXC_ROOT": str(self.fake_root),
            "FAKE_NXC_ARGV": str(self.argv_file),
            "FAKE_NXC_PASSWORD_INFO": str(self.password_info),
        }

    def run_tool(self, *args: str, env: dict | None = None):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            cwd=str(self.root),
            capture_output=True,
            text=True,
            env=env or self.env,
            timeout=60,
        )

    def mapped(self, remote: str) -> Path:
        text = remote.replace("\\", "/")
        if text.startswith("C:/"):
            text = text[3:]
        return self.fake_root / text.lstrip("/")

    def test_chunk_math_reconstructs_exactly(self) -> None:
        tool = load_tool()
        data = bytes(range(256)) * 3
        chunks = tool.base64_chunks(data, 17)
        self.assertGreater(len(chunks), 1)
        self.assertEqual(base64.b64decode("".join(chunks)), data)

    def test_command_generation_quotes_paths_and_hash(self) -> None:
        tool = load_tool()
        command = tool.build_chunk_command(
            r"C:\tmp\o'brien.b64", "QUJD", append=False
        )
        self.assertIn("Set-Content -Path 'C:\\tmp\\o''brien.b64'", command)
        decode = tool.build_decode_verify_command(
            r"C:\tmp\x.b64", r"C:\tmp\x.bin", "a" * 64
        )
        self.assertIn("certutil -decode", decode)
        self.assertIn("TALOS-SHA256-OK " + "a" * 64, decode)
        cleanup = tool.build_cleanup_command([r"C:\tmp\x.b64", r"C:\tmp\x.bin"])
        self.assertIn("TALOS-CLEANUP-OK", cleanup)
        self.assertEqual(cleanup.count("Remove-Item"), 2)

    def test_transfer_reconstructs_file_with_fake_nxc(self) -> None:
        proc = self.run_tool(
            str(self.local),
            "--host",
            "127.0.0.1",
            "--user",
            "tester",
            "--password-file",
            str(self.password),
            "--remote",
            self.remote,
            "--chunk",
            "24",
            "--timeout",
            "10",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        result = json.loads(proc.stdout)
        self.assertTrue(result["ok"])
        self.assertTrue(result["temp_removed"])
        self.assertTrue(result["cleanup_ok"])
        self.assertEqual(result["sha256"], hashlib.sha256(self.local.read_bytes()).hexdigest())
        self.assertEqual(self.mapped(self.remote).read_bytes(), self.local.read_bytes())
        self.assertFalse(self.mapped(result["temp_b64"]).exists())
        self.assertFalse(self.mapped(result["temp_bin"]).exists())
        self.assertNotIn(SECRET, proc.stdout)
        self.assertNotIn(SECRET, proc.stderr)
        argv_lines = self.argv_file.read_text(encoding="utf-8").splitlines()
        self.assertGreater(len(argv_lines), 3)
        for line in argv_lines:
            self.assertNotIn(SECRET, line)
        info = json.loads(self.password_info.read_text(encoding="utf-8"))
        self.assertEqual(info["mode"], "0o600")
        self.assertEqual(info["content"], SECRET + "\n")

    def test_keep_temp_leaves_b64_on_target(self) -> None:
        proc = self.run_tool(
            str(self.local),
            "--host",
            "127.0.0.1",
            "--user",
            "tester",
            "--password-file",
            str(self.password),
            "--remote",
            self.remote,
            "--chunk",
            "32",
            "--keep-temp",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        result = json.loads(proc.stdout)
        self.assertTrue(result["keep_temp"])
        self.assertFalse(result["temp_removed"])
        self.assertTrue(self.mapped(result["temp_b64"]).exists())
        self.assertEqual(self.mapped(self.remote).read_bytes(), self.local.read_bytes())

    def test_corrupt_transfer_fails_and_cleans_temporaries(self) -> None:
        proc = self.run_tool(
            str(self.local),
            "--host",
            "127.0.0.1",
            "--user",
            "tester",
            "--password-file",
            str(self.password),
            "--remote",
            self.remote,
            "--chunk",
            "48",
            env={**self.env, "FAKE_NXC_CORRUPT": "1"},
        )
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
        result = json.loads(proc.stdout)
        self.assertFalse(result["ok"])
        self.assertIn("SHA256", result["failure"])
        self.assertTrue(result["cleanup_ok"])
        self.assertFalse(self.mapped(result["temp_b64"]).exists())
        self.assertFalse(self.mapped(result["temp_bin"]).exists())
        self.assertFalse(self.mapped(self.remote).exists())

    def test_dry_run_does_not_call_nxc(self) -> None:
        empty_bin = self.root / "empty-bin"
        empty_bin.mkdir()
        proc = self.run_tool(
            str(self.local),
            "--host",
            "127.0.0.1",
            "--user",
            "tester",
            "--password-file",
            str(self.password),
            "--remote",
            self.remote,
            "--dry-run",
            env={**self.env, "PATH": str(empty_bin)},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        result = json.loads(proc.stdout)
        self.assertTrue(result["dry_run"])
        self.assertTrue(result["ok"])
        self.assertFalse(self.argv_file.exists())
        self.assertNotIn(SECRET, proc.stdout)

    def test_scope_block_does_not_call_nxc(self) -> None:
        campaign = self.root / "campaign"
        campaign.mkdir()
        (campaign / "TARGET.md").write_text(
            "- IP: 127.0.0.1\n- ALLOWED_IPS: 127.0.0.1\n", encoding="utf-8"
        )
        proc = self.run_tool(
            str(self.local),
            "--host",
            "192.0.2.77",
            "--user",
            "tester",
            "--password-file",
            str(self.password),
            "--remote",
            self.remote,
            "--campaign",
            str(campaign),
        )
        self.assertEqual(proc.returncode, 4, proc.stderr + proc.stdout)
        result = json.loads(proc.stdout)
        self.assertTrue(result["scope_blocked"])
        self.assertFalse(self.argv_file.exists())

    def test_password_file_permissions_are_enforced(self) -> None:
        self.password.chmod(0o644)
        proc = self.run_tool(
            str(self.local),
            "--host",
            "127.0.0.1",
            "--user",
            "tester",
            "--password-file",
            str(self.password),
            "--remote",
            self.remote,
            "--dry-run",
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("0600", proc.stderr)


if __name__ == "__main__":
    unittest.main()
