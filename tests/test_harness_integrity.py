#!/usr/bin/env python3
"""Tests for harness code integrity manifests and shared quarantine."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from harness_integrity import check_manifest, compute_manifest, main as integrity_main  # noqa: E402
from quarantine import (  # noqa: E402
    is_quarantined,
    load_quarantine,
    mark_quarantine,
    release_quarantine,
)


def _make_repo(root: Path) -> Path:
    repo = root / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "framework" / "extensions").mkdir(parents=True)
    (repo / "framework" / "templates").mkdir(parents=True)
    (repo / "tools" / "ghidra").mkdir(parents=True)
    (repo / "tools" / "sub").mkdir(parents=True)
    (repo / "scripts" / "a.py").write_text("print('a')\n", encoding="utf-8")
    (repo / "scripts" / "t.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "scripts" / "talos").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "framework" / "extensions" / "bash-guard.ts").write_text(
        "// guard\n", encoding="utf-8"
    )
    (repo / "framework" / "AGENT.md").write_text("# AGENT\n", encoding="utf-8")
    (repo / "framework" / "metodologia.md").write_text("# MET\n", encoding="utf-8")
    (repo / "framework" / "templates" / "PROMPT.md").write_text(
        "# PROMPT\n", encoding="utf-8"
    )
    (repo / "tools" / "x").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "tools" / "sub" / "y").write_text("y\n", encoding="utf-8")
    (repo / "tools" / "ghidra" / "Decomp.java").write_text(
        "class Decomp {}\n", encoding="utf-8"
    )
    (repo / "tools" / "ghidra" / "helper.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "tools" / "ignore.log").write_text("log\n", encoding="utf-8")
    (repo / "harness.env").write_text("demo_value=1\n", encoding="utf-8")
    return repo


class HarnessIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = _make_repo(self.root)
        self.out = self.root / "manifest.json"

    def _init(self) -> dict:
        rc = integrity_main(
            ["init", "--repo", str(self.repo), "--out", str(self.out)]
        )
        self.assertEqual(rc, 0)
        return json.loads(self.out.read_text(encoding="utf-8"))

    def test_manifest_set_and_exclusions(self) -> None:
        manifest = compute_manifest(self.repo)
        self.assertEqual(
            sorted(manifest),
            [
                "framework/AGENT.md",
                "framework/extensions/bash-guard.ts",
                "framework/metodologia.md",
                "framework/templates/PROMPT.md",
                "scripts/a.py",
                "scripts/t.sh",
                "scripts/talos",
                "tools/ghidra/Decomp.java",
                "tools/ghidra/helper.py",
                "tools/x",
            ],
        )
        self.assertNotIn("harness.env", manifest)
        self.assertNotIn("tools/sub/y", manifest)
        self.assertNotIn("tools/ignore.log", manifest)

    def test_init_and_verify_ok(self) -> None:
        data = self._init()
        self.assertEqual(set(data), {"commit", "created_at", "files"})
        self.assertEqual(data["commit"], "")
        self.assertEqual(
            integrity_main(
                ["verify", "--repo", str(self.repo), "--manifest", str(self.out)]
            ),
            0,
        )
        ok, diffs = check_manifest(self.repo, data["files"])
        self.assertTrue(ok)
        self.assertEqual(diffs, [])

    def test_modified_added_missing_diffs(self) -> None:
        data = self._init()
        (self.repo / "scripts" / "a.py").write_text("print('tamper')\n", encoding="utf-8")
        ok, diffs = check_manifest(self.repo, data["files"])
        self.assertFalse(ok)
        self.assertEqual(diffs, ["scripts/a.py: modified"])
        self.assertEqual(
            integrity_main(
                ["verify", "--repo", str(self.repo), "--manifest", str(self.out)]
            ),
            1,
        )

        data = self._init()
        (self.repo / "scripts" / "b.py").write_text("print('b')\n", encoding="utf-8")
        ok, diffs = check_manifest(self.repo, data["files"])
        self.assertFalse(ok)
        self.assertEqual(diffs, ["scripts/b.py: added"])
        self.assertEqual(
            integrity_main(
                ["verify", "--repo", str(self.repo), "--manifest", str(self.out)]
            ),
            1,
        )

        (self.repo / "scripts" / "b.py").unlink()
        data = self._init()
        (self.repo / "tools" / "x").unlink()
        ok, diffs = check_manifest(self.repo, data["files"])
        self.assertFalse(ok)
        self.assertEqual(diffs, ["tools/x: missing"])
        self.assertEqual(
            integrity_main(
                ["verify", "--repo", str(self.repo), "--manifest", str(self.out)]
            ),
            1,
        )

    def test_harness_env_changes_are_not_watched(self) -> None:
        self._init()
        (self.repo / "harness.env").write_text("demo_value=2\n", encoding="utf-8")
        self.assertEqual(
            integrity_main(
                ["verify", "--repo", str(self.repo), "--manifest", str(self.out)]
            ),
            0,
        )

    def test_invalid_manifest_exits_2(self) -> None:
        self.assertEqual(
            integrity_main(
                ["verify", "--repo", str(self.repo), "--manifest", str(self.root / "nope")]
            ),
            2,
        )
        bad = self.root / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        self.assertEqual(
            integrity_main(
                ["verify", "--repo", str(self.repo), "--manifest", str(bad)]
            ),
            2,
        )


class QuarantineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        self.campaign.mkdir()
        self.payload = self.root / "payload.sh"
        self.payload.write_text("#!/bin/sh\necho payload\n", encoding="utf-8")

    def test_mark_creates_hash_chmod_and_lookup(self) -> None:
        entry = mark_quarantine(
            self.campaign, self.payload, "  artefacto   sospechoso  ", "tip"
        )
        expected_sha = hashlib.sha256(self.payload.read_bytes()).hexdigest()
        self.assertEqual(entry["sha256"], expected_sha)
        self.assertEqual(entry["reason"], "artefacto sospechoso")
        self.assertEqual(entry["source"], "tip")
        self.assertEqual(entry["paths"], [str(self.payload.resolve())])
        qpath = self.campaign / "logs" / "quarantine.json"
        self.assertEqual(stat.S_IMODE(qpath.stat().st_mode), 0o600)
        data = json.loads(qpath.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 1)
        self.assertEqual(len(data["entries"]), 1)
        self.assertIsNotNone(is_quarantined(self.campaign, self.payload))
        same = self.root / "copy-payload.sh"
        same.write_text("#!/bin/sh\necho payload\n", encoding="utf-8")
        self.assertIsNotNone(is_quarantined(self.campaign, same))
        other = self.root / "other.sh"
        other.write_text("#!/bin/sh\necho other\n", encoding="utf-8")
        self.assertIsNone(is_quarantined(self.campaign, other))

    def test_same_hash_dedupes_paths_sorted(self) -> None:
        second = self.root / "second" / "payload.sh"
        second.parent.mkdir()
        shutil.copy2(self.payload, second)
        mark_quarantine(self.campaign, self.payload, "sospechoso")
        mark_quarantine(self.campaign, second, "otra razon")
        entries = load_quarantine(self.campaign)
        self.assertEqual(len(entries), 1)
        self.assertEqual(
            entries[0]["paths"],
            sorted([str(self.payload.resolve()), str(second.resolve())]),
        )
        self.assertEqual(entries[0]["reason"], "sospechoso")

    def test_concurrent_marks_are_not_lost(self) -> None:
        files = []
        for index in range(12):
            path = self.root / f"file-{index}.sh"
            path.write_text(f"contenido {index}\n", encoding="utf-8")
            files.append(path)
        with ThreadPoolExecutor(max_workers=12) as pool:
            list(
                pool.map(
                    lambda item: mark_quarantine(self.campaign, item, "lote"),
                    files,
                )
            )
        entries = load_quarantine(self.campaign)
        self.assertEqual(len(entries), 12)
        stored = {path for entry in entries for path in entry["paths"]}
        self.assertEqual(stored, {str(path.resolve()) for path in files})

    def test_release_requires_operator_confirm(self) -> None:
        mark_quarantine(self.campaign, self.payload, "sospechoso")
        script = SCRIPTS / "quarantine.py"
        without = subprocess.run(
            [
                sys.executable,
                str(script),
                "release",
                str(self.campaign),
                str(self.payload),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(without.returncode, 2)
        self.assertIsNotNone(is_quarantined(self.campaign, self.payload))
        with_confirm = subprocess.run(
            [
                sys.executable,
                str(script),
                "release",
                str(self.campaign),
                str(self.payload),
                "--operator-confirm",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(with_confirm.returncode, 0, with_confirm.stderr)
        self.assertIsNone(is_quarantined(self.campaign, self.payload))

    def test_cli_mark_check_list_and_errors(self) -> None:
        script = SCRIPTS / "quarantine.py"
        marked = subprocess.run(
            [
                sys.executable,
                str(script),
                "mark",
                str(self.campaign),
                str(self.payload),
                "--reason",
                "payload sospechoso",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(marked.returncode, 0, marked.stderr)
        sha = hashlib.sha256(self.payload.read_bytes()).hexdigest()
        self.assertEqual(marked.stdout.strip(), "QUARANTINED " + sha[:8])
        checked = subprocess.run(
            [
                sys.executable,
                str(script),
                "check",
                str(self.campaign),
                str(self.payload),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(checked.returncode, 0)
        self.assertIn("QUARANTINED: payload sospechoso", checked.stdout)
        listed = subprocess.run(
            [sys.executable, str(script), "list", str(self.campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(listed.returncode, 0)
        self.assertEqual(len(json.loads(listed.stdout)), 1)
        missing = subprocess.run(
            [
                sys.executable,
                str(script),
                "mark",
                str(self.campaign),
                str(self.root / "missing.sh"),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(missing.returncode, 1)
        directory = subprocess.run(
            [
                sys.executable,
                str(script),
                "mark",
                str(self.campaign),
                str(self.root),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(directory.returncode, 1)

    def test_release_function_removes_entry(self) -> None:
        mark_quarantine(self.campaign, self.payload, "sospechoso")
        self.assertTrue(release_quarantine(self.campaign, self.payload))
        self.assertEqual(load_quarantine(self.campaign), [])
        self.assertFalse(release_quarantine(self.campaign, self.payload))

    def test_quarantine_file_env_override_for_branches(self) -> None:
        branch = self.root / "branch"
        branch.mkdir()
        canonical_q = self.campaign / "logs" / "quarantine.json"
        with mock.patch.dict(
            os.environ, {"TALOS_QUARANTINE_FILE": str(canonical_q)}, clear=False
        ):
            mark_quarantine(branch, self.payload, "compartida")
            self.assertEqual(len(load_quarantine(self.campaign)), 1)
            self.assertEqual(len(load_quarantine(branch)), 1)
        self.assertTrue(canonical_q.is_file())
        self.assertFalse((branch / "logs" / "quarantine.json").exists())
        self.assertTrue(Path(str(canonical_q) + ".lock").exists())


if __name__ == "__main__":
    unittest.main()
