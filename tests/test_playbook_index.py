#!/usr/bin/env python3
"""Tests for tag-based playbook suggestions from VERIFIED facts."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import FACT_COLUMNS, render_table  # noqa: E402
from playbook_index import (  # noqa: E402
    GENERIC_FORBIDDEN_TAGS,
    parse_playbook_meta,
    suggest_playbooks,
    tag_pattern,
)

SCRIPT = SCRIPTS / "playbook_index.py"


def make_facts(campaign: Path, rows: list[list[str]]) -> None:
    campaign.mkdir(parents=True, exist_ok=True)
    (campaign / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(FACT_COLUMNS, rows) + "\n", encoding="utf-8"
    )


def fact(fid: str, hecho: str, tag: str = "VERIFIED") -> list[str]:
    return [fid, tag, hecho, "cmd", "notes/x", "2026-01-01", "—"]


class PlaybookIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_parse_playbook_meta(self) -> None:
        text = (
            "<!-- talos-playbook tags: Polkit, packagekit,http,root, polkit,bad!tag -->\n"
            "# Playbook — demo title\n\nbody\n"
        )
        tags, title = parse_playbook_meta(text)
        self.assertEqual(tags, ["polkit", "packagekit"])
        self.assertEqual(title, "Playbook — demo title")
        for forbidden in GENERIC_FORBIDDEN_TAGS:
            self.assertNotIn(forbidden, tags)
        plain_tags, plain_title = parse_playbook_meta("# Otro título\n\nsin meta\n")
        self.assertEqual(plain_tags, [])
        self.assertEqual(plain_title, "Otro título")

    def test_tag_pattern_boundaries(self) -> None:
        x11 = tag_pattern("x11")
        self.assertTrue(x11.search("uso de X11 en sesion"))
        self.assertFalse(x11.search("cadena 0x11 en hex"))
        self.assertFalse(x11.search("x111"))
        ipp = tag_pattern("ipp")
        self.assertFalse(ipp.search("clipped"))
        self.assertTrue(ipp.search("servicio IPP en puerto"))

    def test_suggest_playbooks_scoring_and_failed_exclusion(self) -> None:
        pdir = self.root / "playbooks"
        pdir.mkdir()
        (pdir / "pkg-fake.md").write_text(
            "<!-- talos-playbook tags: polkit,packagekit -->\n# Pkg fake\n",
            encoding="utf-8",
        )
        (pdir / "cups-fake.md").write_text(
            "<!-- talos-playbook tags: cups,printer -->\n# Cups fake\n",
            encoding="utf-8",
        )
        (pdir / "dbus-fake.md").write_text(
            "<!-- talos-playbook tags: dbus -->\n# Dbus fake\n",
            encoding="utf-8",
        )
        campaign = self.root / "box"
        make_facts(
            campaign,
            [
                fact("F-001", "servicio polkit packagekit activo"),
                fact("F-002", "packagekit dbus expuesto"),
                fact("F-003", "cups printer en puerto"),
            ],
        )
        suggested = suggest_playbooks(campaign, playbooks_dir=pdir)
        files = [item["file"] for item in suggested]
        self.assertIn("pkg-fake.md", files)
        self.assertNotIn("cups-fake.md", files)
        self.assertNotIn("dbus-fake.md", files)
        pkg = next(item for item in suggested if item["file"] == "pkg-fake.md")
        self.assertEqual(pkg["score"], 2)
        self.assertEqual(pkg["facts"], ["F-001", "F-002"])
        self.assertEqual(pkg["tags"], ["polkit", "packagekit"])

        make_facts(
            campaign,
            [
                fact("F-001", "servicio polkit packagekit activo"),
                fact("F-002", "packagekit dbus expuesto"),
                fact("F-003", "cups printer en puerto", tag="FAILED"),
            ],
        )
        suggested_failed = suggest_playbooks(campaign, playbooks_dir=pdir)
        self.assertNotIn("cups-fake.md", [i["file"] for i in suggested_failed])

    def test_repetition_inside_one_fact_counts_once(self) -> None:
        pdir = self.root / "playbooks"
        pdir.mkdir()
        (pdir / "dbus-fake.md").write_text(
            "<!-- talos-playbook tags: dbus -->\n# Dbus\n", encoding="utf-8"
        )
        campaign = self.root / "box"
        make_facts(campaign, [fact("F-001", "dbus dbus dbus dbus")])
        self.assertEqual(suggest_playbooks(campaign, playbooks_dir=pdir), [])
        make_facts(
            campaign,
            [fact("F-001", "dbus activo"), fact("F-002", "otro dbus expuesto")],
        )
        suggested = suggest_playbooks(campaign, playbooks_dir=pdir)
        self.assertEqual(suggested[0]["file"], "dbus-fake.md")
        self.assertEqual(suggested[0]["score"], 2)

    def test_order_and_limit(self) -> None:
        pdir = self.root / "playbooks"
        pdir.mkdir()
        for name in ("b.md", "a.md"):
            (pdir / name).write_text(
                "<!-- talos-playbook tags: xyz -->\n# X\n", encoding="utf-8"
            )
        campaign = self.root / "box"
        make_facts(
            campaign,
            [fact("F-001", "xyz uno"), fact("F-002", "xyz dos")],
        )
        all_results = suggest_playbooks(campaign, playbooks_dir=pdir)
        self.assertEqual([item["file"] for item in all_results], ["a.md", "b.md"])
        limited = suggest_playbooks(campaign, limit=1, playbooks_dir=pdir)
        self.assertEqual([item["file"] for item in limited], ["a.md"])

    def test_real_playbook_and_cli(self) -> None:
        campaign = self.root / "realbox"
        make_facts(
            campaign,
            [
                fact("F-001", "servicio polkit packagekit presente"),
                fact("F-002", "dbus packagekit expuesto en el host"),
            ],
        )
        suggested = suggest_playbooks(campaign)
        self.assertIn("packagekit.md", [item["file"] for item in suggested])
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "suggest", str(campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("packagekit.md", json.loads(proc.stdout)[0]["file"])
        empty = suggest_playbooks(self.root / "missing")
        self.assertEqual(empty, [])


if __name__ == "__main__":
    unittest.main()
