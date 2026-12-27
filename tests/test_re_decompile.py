#!/usr/bin/env python3
"""Tests for cached headless decompilation helpers (no real Ghidra)."""
from __future__ import annotations

import json
import os
import py_compile
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from re_decompile import (  # noqa: E402
    MAX_SUMMARY_CHARS,
    decompile,
    ghidra_required_java,
    parse_java_major,
)


def make_fake_ghidra(root: Path, java_min: int = 3) -> Path:
    (root / "Ghidra").mkdir(parents=True)
    (root / "support").mkdir()
    (root / "Ghidra" / "application.properties").write_text(
        f"application.java.min={java_min}\n", encoding="utf-8"
    )
    headless = root / "support" / "analyzeHeadless"
    headless.write_text(
        f"""#!{sys.executable}
import os
import sys
from pathlib import Path

args = sys.argv
i = args.index("-import")
assert Path(args[i + 1]).is_file()
i = args.index("-postScript")
assert args[i + 1] == "ExportDecomp.java"
out = Path(args[i + 2])
out.mkdir(parents=True, exist_ok=True)
(out / "decompiled.c").write_text(
    "// fake C decomp\\nint main(void) {{ return 0; }}\\n", encoding="utf-8"
)
(out / "functions.tsv").write_text(
    "00001\\tmain\\t10\\n00002\\tsave_handler\\t44\\n", encoding="utf-8"
)
count_file = os.environ.get("FAKE_GHIDRA_COUNT")
if count_file:
    path = Path(count_file)
    count = int(path.read_text(encoding="utf-8") or 0) if path.exists() else 0
    path.write_text(str(count + 1), encoding="utf-8")
""",
        encoding="utf-8",
    )
    headless.chmod(0o755)
    return headless


class ReDecompileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        self.campaign.mkdir()
        self.binary = self.root / "target.bin"
        self.binary.write_bytes(b"\x7fELF" + b"\x00" * 100)

    def test_py_compile(self) -> None:
        py_compile.compile(str(SCRIPTS / "re_decompile.py"), doraise=True)

    def test_parse_java_major(self) -> None:
        self.assertEqual(
            parse_java_major('openjdk version "27.0.1.1" 2026-11-17'), 27
        )
        self.assertEqual(parse_java_major('java version "1.8.0_382"'), 8)
        self.assertEqual(parse_java_major('openjdk version "21.0.5"'), 21)
        self.assertIsNone(parse_java_major("basura"))

    def test_ghidra_required_java(self) -> None:
        ghidra = self.root / "ghidra_fake"
        headless = make_fake_ghidra(ghidra, java_min=25)
        self.assertEqual(ghidra_required_java(headless), 25)

    def test_fake_ghidra_cache_and_force(self) -> None:
        ghidra = self.root / "ghidra_fake"
        headless = make_fake_ghidra(ghidra, java_min=3)
        count_file = self.root / "ghidra-count"
        env = {
            **os.environ,
            "TALOS_GHIDRA_HEADLESS": str(headless),
            "TALOS_GHIDRA_JAVA_SKIP_CHECK": "1",
            "FAKE_GHIDRA_COUNT": str(count_file),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            first = decompile(
                self.binary, self.campaign, prefer_backend="ghidra"
            )
            self.assertTrue(first["ok"], first)
            self.assertEqual(first["backend"], "ghidra")
            self.assertFalse(first["cached"])
            self.assertIn("save_handler", first["summary"])
            self.assertIn("decompiled.c", first["summary"])
            self.assertEqual(count_file.read_text(encoding="utf-8"), "1")
            second = decompile(
                self.binary, self.campaign, prefer_backend="ghidra"
            )
            self.assertTrue(second["cached"])
            self.assertEqual(count_file.read_text(encoding="utf-8"), "1")
            third = decompile(
                self.binary, self.campaign, prefer_backend="ghidra", force=True
            )
            self.assertFalse(third["cached"])
            self.assertEqual(count_file.read_text(encoding="utf-8"), "2")

    def test_java_too_old_falls_back_to_objdump(self) -> None:
        ghidra = self.root / "ghidra_fake25"
        headless = make_fake_ghidra(ghidra, java_min=25)
        java_bin = self.root / "bin" / "java"
        java_bin.parent.mkdir(parents=True)
        java_bin.write_text(
            "#!/usr/bin/env bash\n"
            'if [ "${1:-}" = "-version" ]; then\n'
            "  echo 'openjdk version \"17.0.1\"' >&2\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        java_bin.chmod(0o755)
        env = {
            **os.environ,
            "TALOS_GHIDRA_HEADLESS": str(headless),
            "PATH": str(java_bin.parent) + os.pathsep + os.environ.get("PATH", ""),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("TALOS_GHIDRA_JAVA_SKIP_CHECK", None)
            result = decompile(self.binary, self.campaign, prefer_backend="auto")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["backend"], "objdump")
        self.assertFalse(result["cached"])
        manifest = json.loads(
            (Path(result["dir"]) / "manifest.json").read_text(encoding="utf-8")
        )
        ghidra_attempt = next(
            item for item in manifest["attempts"] if item["backend"] == "ghidra"
        )
        self.assertFalse(ghidra_attempt["ok"])
        self.assertIn("Java", ghidra_attempt["message"])
        self.assertEqual(manifest["code_file"], "disasm.asm")
        self.assertTrue((Path(result["dir"]) / "disasm.asm").is_file())
        self.assertLessEqual(len(result["summary"]), MAX_SUMMARY_CHARS)
        self.assertIn("backend=objdump", result["summary"])

    def test_export_decomp_java_structure(self) -> None:
        java = (REPO / "tools" / "ghidra" / "ExportDecomp.java").read_text(
            encoding="utf-8"
        )
        self.assertIn("class ExportDecomp extends GhidraScript", java)
        self.assertIn("DecompInterface", java)
        self.assertIn('"decompiled.c"', java)
        self.assertIn('"functions.tsv"', java)
        self.assertEqual(java.count("{"), java.count("}"))


if __name__ == "__main__":
    unittest.main()
