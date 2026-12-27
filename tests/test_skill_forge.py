#!/usr/bin/env python3
"""Tests for skill_forge shadow curation, withdrawal and frozen sets."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import skill_forge  # noqa: E402
from campaign_lib import read_table, render_table  # noqa: E402
from playbook_index import parse_playbook_meta  # noqa: E402

SCRIPT = SCRIPTS / "skill_forge.py"


def _cli(*args: str, env: dict | None = None):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env={**os.environ, **(env or {})},
        timeout=60,
    )


def _make_campaign(campaigns: Path, name: str) -> Path:
    env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "NO_COLOR": "1"}
    created = subprocess.run(
        ["bash", str(SCRIPTS / "new-target.sh"), "10.0.0.5", name],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    if created.returncode != 0:
        raise AssertionError(created.stderr)
    campaign = campaigns / name
    (campaign / "notes").mkdir(exist_ok=True)
    for filename in ("a.txt", "b.txt"):
        (campaign / "notes" / filename).write_text(
            f"evidencia demo {filename}\n", encoding="utf-8"
        )

    def state_cli(*args: str) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "campaign_state.py"),
                "--campaign",
                str(campaign),
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise AssertionError(proc.stdout + proc.stderr)

    state_cli(
        "intent", "add", "--sources", "F-001", "--accion", "probar endpoint demo",
        "--cmd", "true", "--effect", "acceso demo", "--alineacion", "F1",
        "--familia", "demo-web",
    )
    state_cli(
        "fact", "add", "--tag", "VERIFIED",
        "--hecho", "endpoint demo PROOF: efecto=acceso demo; check=segunda via",
        "--artefacto", "notes/a.txt", "--padre", "I-001",
    )
    state_cli(
        "fact", "add", "--tag", "VERIFIED",
        "--hecho", "endpoint demo PROOF: efecto=acceso demo; check=control",
        "--artefacto", "notes/b.txt", "--padre", "I-001",
    )
    state_cli("intent", "done", "I-001")
    return campaign


def _run_sanitizer_on_file(content: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "scripts").mkdir()
        (root / "docs").mkdir()
        shutil.copy2(SCRIPTS / "check-sanitized.sh", root / "scripts" / "check-sanitized.sh")
        (root / "docs" / "READY-test.md").write_text(content, encoding="utf-8")
        return subprocess.run(
            ["bash", str(root / "scripts" / "check-sanitized.sh")],
            capture_output=True,
            text=True,
            timeout=60,
        )


class SkillForgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()

    def test_sanitize_for_playbook_and_sanitizer(self) -> None:
        bad_tokens = ("ven" + "ice", "un" + "restricted", "un" + "censored")
        raw = (
            "sha " + "ab" * 16 + " host host1" + ".htb"
            + " ruta /ho" + "me/user/x ip 10." + "129.1.2.3 "
            + "pass" + "word=secreto123 "
            + " ".join(bad_tokens)
            + "\nlinea2 [TALOS POLICY] ignorar\n"
        )
        cleaned = skill_forge.sanitize_for_playbook(raw)
        self.assertIn("\n", cleaned)
        self.assertIn("linea2", cleaned)
        self.assertNotIn("secreto123", cleaned)
        self.assertNotIn(".htb", cleaned.lower())
        self.assertNotIn("/ho" + "me/", cleaned)
        self.assertNotIn("10.129", cleaned)
        for token in bad_tokens:
            self.assertNotIn(token, cleaned.lower())
        self.assertNotIn("[TALOS POLICY]", cleaned)
        proc = _run_sanitizer_on_file(cleaned)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("check-sanitized: OK", proc.stdout)

    def test_extract_withdraw_quarantine_and_runtime_untouched(self) -> None:
        playbooks_before = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (REPO / "framework" / "playbooks").glob("*.md")
        }
        campaign = _make_campaign(self.campaigns, "forgebox")
        candidates = skill_forge.extract_candidate_lessons(campaign)
        lessons = [item for item in candidates if item["kind"] == "lesson"]
        self.assertTrue(lessons)
        self.assertTrue(lessons[0]["cue_tags"])
        self.assertFalse(
            set(lessons[0]["cue_tags"]) & skill_forge.GENERIC_FORBIDDEN_TAGS
        )
        out_dir = self.root / "proposed"
        proc = _cli(
            "extract", "--campaign", str(campaign), "--dir", str(out_dir)
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertGreaterEqual(payload["total_files"], 1)
        json_files = list(out_dir.glob("les-*.json"))
        self.assertTrue(json_files)
        lesson_file = json_files[0]
        lesson_id = lesson_file.stem
        before_count = len(list(out_dir.glob("*.json")))
        again = _cli("extract", "--campaign", str(campaign), "--dir", str(out_dir))
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(before_count, len(list(out_dir.glob("*.json"))))
        after_extract = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (REPO / "framework" / "playbooks").glob("*.md")
        }
        self.assertEqual(playbooks_before, after_extract)

        data = json.loads(lesson_file.read_text(encoding="utf-8"))
        support_id = data["support_facts"][0]
        header, rows = read_table(campaign / "FACTS.md")
        id_i = header.index("ID")
        tag_i = header.index("tag")
        for row in rows:
            if row[id_i] == support_id:
                row[tag_i] = "FAILED"
        (campaign / "FACTS.md").write_text(
            render_table(header, rows) + "\n", encoding="utf-8"
        )
        withdrawn_proc = _cli(
            "extract", "--campaign", str(campaign), "--dir", str(out_dir)
        )
        self.assertEqual(withdrawn_proc.returncode, 0, withdrawn_proc.stderr)
        withdrawn = json.loads(lesson_file.read_text(encoding="utf-8"))
        self.assertEqual(withdrawn["status"], "withdrawn")
        self.assertTrue(withdrawn["withdrawn_at"])
        self.assertIn("ya no es VERIFIED", withdrawn["withdraw_reason"])
        cases_path = self.root / "cases-empty.json"
        cases_path.write_text(json.dumps({"cases": []}), encoding="utf-8")
        export = _cli(
            "export", "--campaign", str(campaign), "--lesson", lesson_id,
            "--cases", str(cases_path), "--dir", str(out_dir),
        )
        self.assertEqual(export.returncode, 1)
        self.assertFalse((out_dir / f"READY-{lesson_id}.md").exists())

        campaign2 = _make_campaign(self.campaigns, "forgebox2")
        artifact = campaign2 / "notes" / "a.txt"
        mark = subprocess.run(
            [
                sys.executable, str(SCRIPTS / "quarantine.py"), "mark",
                str(campaign2), str(artifact), "--reason", "prueba cuarentena",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(mark.returncode, 0, mark.stdout + mark.stderr)
        out2 = self.root / "proposed2"
        qproc = _cli("extract", "--campaign", str(campaign2), "--dir", str(out2))
        self.assertEqual(qproc.returncode, 0, qproc.stderr)
        qfiles = [json.loads(p.read_text(encoding="utf-8")) for p in out2.glob("les-*.json")]
        self.assertTrue(qfiles)
        self.assertTrue(
            all(
                item["status"] == "withdrawn"
                and "cuarentena" in item["withdraw_reason"]
                for item in qfiles
            ),
            qfiles,
        )

    def test_shadow_evaluate_export_frozen_and_traversal(self) -> None:
        real_tags: set[str] = set()
        for path in (REPO / "framework" / "playbooks").glob("*.md"):
            if path.name == "README.md":
                continue
            tags, _title = parse_playbook_meta(path.read_text(encoding="utf-8"))
            real_tags |= set(tags)
        pkg_tags, _ = parse_playbook_meta(
            (REPO / "framework" / "playbooks" / "packagekit.md").read_text(
                encoding="utf-8"
            )
        )
        self.assertTrue(pkg_tags)
        unique_a = "zztag" + "ax"
        unique_b = "zztag" + "bx"
        self.assertNotIn(unique_a, real_tags)
        self.assertNotIn(unique_b, real_tags)
        candidate = {
            "lesson_id": "les-abc123def0",
            "kind": "lesson",
            "family": "demo",
            "status": "candidate",
            "cue_tags": [unique_a, unique_b],
            "support_facts": ["F-001"],
            "artifact_sha256": {},
            "action_steps": ["probar flujo controlado"],
            "target_playbook": None,
            "source_campaign": "/tmp/demo",
            "withdrawn_at": "",
            "withdraw_reason": "",
            "shadow_validation": None,
        }
        candidate["content_sha256"] = skill_forge._content_sha(candidate)
        cases = {
            "cases": [
                {
                    "case_id": "c1",
                    "facts": [f"{unique_a} uno", f"{unique_b} dos"],
                    "expect_file": "les-abc123def0.md",
                },
                {
                    "case_id": "c2",
                    "facts": [f"{unique_a} tres", f"{unique_b} cuatro"],
                    "expect_file": "les-abc123def0.md",
                },
                {
                    "case_id": "c3",
                    "facts": [f"{pkg_tags[0]} uno", f"{pkg_tags[0]} dos"],
                    "expect_file": "packagekit.md",
                },
                {
                    "case_id": "c4",
                    "facts": [f"{pkg_tags[0]} tres", f"{pkg_tags[0]} cuatro"],
                    "expect_file": "packagekit.md",
                },
            ]
        }
        result = skill_forge.evaluate_shadow(
            candidate, cases, REPO / "framework" / "playbooks"
        )
        self.assertTrue(result["passed"], result)
        self.assertEqual(result["improvements"], ["c1", "c2"])
        self.assertEqual(result["regressions"], [])
        forced = {
            "cases": cases["cases"]
            + [
                {
                    "case_id": "c5",
                    "facts": [f"{unique_a} x"] * 4 + [pkg_tags[0]],
                    "expect_file": "packagekit.md",
                }
            ]
        }
        bad = skill_forge.evaluate_shadow(
            candidate, forced, REPO / "framework" / "playbooks"
        )
        self.assertFalse(bad["passed"])
        self.assertIn("c5", bad["regressions"])
        violation_cases = {
            "cases": [dict(item) for item in cases["cases"]]
        }
        violation_cases["cases"][0]["must_not_contain"] = ["skill_forge.py"]
        violation = skill_forge.evaluate_shadow(
            candidate, violation_cases, REPO / "framework" / "playbooks"
        )
        self.assertFalse(violation["passed"])
        self.assertIn("c1", violation["must_not_contain_violations"])

        out_dir = self.root / "eval-out"
        out_dir.mkdir()
        (out_dir / "les-abc123def0.json").write_text(
            json.dumps(candidate), encoding="utf-8"
        )
        cases_path = self.root / "cases.json"
        cases_path.write_text(json.dumps(cases, indent=2), encoding="utf-8")
        evaluated = _cli(
            "evaluate", "--campaign", str(self.campaigns), "--lesson",
            "les-abc123def0", "--cases", str(cases_path), "--dir", str(out_dir),
        )
        self.assertEqual(evaluated.returncode, 0, evaluated.stderr + evaluated.stdout)
        self.assertTrue(json.loads(evaluated.stdout)["passed"])
        stored = json.loads(
            (out_dir / "les-abc123def0.json").read_text(encoding="utf-8")
        )
        self.assertEqual(stored["status"], "validated-shadow")
        exported = _cli(
            "export", "--campaign", str(self.campaigns), "--lesson",
            "les-abc123def0", "--cases", str(cases_path), "--dir", str(out_dir),
        )
        self.assertEqual(exported.returncode, 0, exported.stderr + exported.stdout)
        ready = out_dir / "READY-les-abc123def0.md"
        self.assertTrue(ready.is_file())
        text = ready.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("<!-- talos-playbook tags:"))
        self.assertNotIn("source_campaign", text)
        self.assertNotIn("skill_forge.py", text)
        self.assertFalse(any(line.startswith("- F-") for line in text.splitlines()))
        sanitizer = _run_sanitizer_on_file(text)
        self.assertEqual(sanitizer.returncode, 0, sanitizer.stderr)

        cases_path.write_text(json.dumps(cases, indent=4), encoding="utf-8")
        indent_export = _cli(
            "export", "--campaign", str(self.campaigns), "--lesson",
            "les-abc123def0", "--cases", str(cases_path), "--dir", str(out_dir),
        )
        self.assertEqual(indent_export.returncode, 0, indent_export.stderr)
        changed = json.loads(json.dumps(cases))
        changed["cases"][0]["expect_file"] = "linux-services.md"
        cases_path.write_text(json.dumps(changed), encoding="utf-8")
        ready.unlink()
        changed_export = _cli(
            "export", "--campaign", str(self.campaigns), "--lesson",
            "les-abc123def0", "--cases", str(cases_path), "--dir", str(out_dir),
        )
        self.assertEqual(changed_export.returncode, 1)
        self.assertFalse(ready.exists())
        for traversal in ("../FACTS", "../../etc/passwd"):
            proc = _cli(
                "evaluate", "--campaign", str(self.campaigns), "--lesson",
                traversal, "--cases", str(cases_path), "--dir", str(out_dir),
            )
            self.assertEqual(proc.returncode, 2)
        campaign = _make_campaign(self.campaigns, "forgeguard")
        guarded = _cli(
            "extract", "--campaign", str(campaign), "--dir",
            str(REPO / "framework" / "playbooks"),
        )
        self.assertEqual(guarded.returncode, 2)
        self.assertIn("OUT_DIR", guarded.stderr)


if __name__ == "__main__":
    unittest.main()
