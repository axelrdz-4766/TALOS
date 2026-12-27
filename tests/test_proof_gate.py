#!/usr/bin/env python3
"""Tests for the PROOF: effect gate and its close_check integration."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
GATE = REPO / "scripts" / "proof_gate.py"
sys.path.insert(0, str(REPO / "scripts"))
from campaign_lib import artifact_paths, read_table, render_table  # noqa: E402
from proof_gate import evaluate  # noqa: E402
import close_check  # noqa: E402

class ProofGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaigns = Path(self.tmp.name) / "campaigns"
        self.campaigns.mkdir()
        env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(REPO / "scripts" / "new-target.sh"), "10.0.0.5", "proofbox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "proofbox"
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        (self.campaign / "STATE.md").write_text(
            state.replace("PHASE: F1", "PHASE: F6").replace(
                "FOOTHOLD: no", "FOOTHOLD: yes"
            ),
            encoding="utf-8",
        )
        self.foothold = self.campaign / "notes" / "foothold.txt"
        self.root = self.campaign / "notes" / "root.txt"
        self.foothold.write_text("uid=1000(www-data)\n", encoding="utf-8")
        self.root.write_text("uid=0(root)\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def add_fact(self, hecho: str, artifact: str) -> str:
        header, rows = read_table(self.campaign / "FACTS.md")
        numbers = [
            int(row[0].split("-", 1)[1])
            for row in rows
            if row and row[0].startswith("F-") and row[0][2:].isdigit()
        ]
        fid = f"F-{max(numbers or [1]) + 1:03d}"
        rows.append(
            [fid, "VERIFIED", hecho, "comando", artifact, "2026-01-01", "—"]
        )
        (self.campaign / "FACTS.md").write_text(
            render_table(header, rows) + "\n", encoding="utf-8"
        )
        return fid

    def add_valid_pair(self) -> None:
        self.add_fact(
            "foothold PROOF: efecto=uid=1000; check=id; acceso=shell",
            "notes/foothold.txt",
        )
        self.add_fact(
            "root PROOF: efecto=uid=0 euid=0; check=id; second=root flag",
            "notes/root.txt",
        )

    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GATE), str(self.campaign), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_f6_without_proof_is_blocked(self) -> None:
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(data["applicable"])
        self.assertTrue(any("PROOF" in item for item in data["blockers"]), data)
        proc = self.run_gate("--mode", "enforce", "--write-review")
        self.assertEqual(proc.returncode, 11)
        review = (self.campaign / "logs" / "PROOF_REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("# PRUEBA DE EFECTO INCOMPLETA", review)

    def test_foothold_and_root_proofs_pass(self) -> None:
        self.add_valid_pair()
        data = evaluate(self.campaign, "enforce")
        self.assertEqual(data["blockers"], [])
        self.assertEqual(data["metrics"]["valid_proofs"], 2)

    def test_artifact_paths_accept_comma_and_semicolon_lists(self) -> None:
        raw = "notes/foothold.txt; notes/root.txt,notes/extra.txt"
        self.assertEqual(
            artifact_paths(self.campaign, raw),
            [
                self.campaign / "notes" / "foothold.txt",
                self.campaign / "notes" / "root.txt",
                self.campaign / "notes" / "extra.txt",
            ],
        )

    def test_gate_accepts_semicolon_separated_artifact_list(self) -> None:
        self.add_fact(
            "foothold PROOF: efecto=uid=1000; check=id; acceso=shell",
            "notes/foothold.txt; notes/root.txt",
        )
        self.add_fact(
            "root PROOF: efecto=uid=0 euid=0; check=id; second=root flag",
            "notes/root.txt",
        )
        data = evaluate(self.campaign, "enforce")
        self.assertEqual(data["blockers"], [])
        self.assertEqual(data["metrics"]["valid_proofs"], 2)

    def test_literal_semicolon_path_does_not_satisfy_a_proof(self) -> None:
        literal = self.campaign / "notes" / "missing.txt; notes" / "also-missing.txt"
        literal.parent.mkdir(parents=True)
        literal.write_text("uid=1000\n", encoding="utf-8")
        self.add_fact(
            "foothold PROOF: efecto=uid=1000; check=id",
            "notes/missing.txt; notes/also-missing.txt",
        )
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("sin artefacto" in item for item in data["blockers"]), data)

    def test_missing_root_proof_is_blocked(self) -> None:
        self.add_fact(
            "foothold PROOF: efecto=uid=1000; check=id",
            "notes/foothold.txt",
        )
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("root/SYSTEM" in item for item in data["blockers"]), data)

    def test_missing_foothold_proof_is_blocked(self) -> None:
        self.add_fact(
            "root PROOF: efecto=uid=0; check=id",
            "notes/root.txt",
        )
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("foothold" in item for item in data["blockers"]), data)

    def test_proof_without_artifact_is_blocked(self) -> None:
        self.add_fact(
            "foothold PROOF: efecto=uid=1000; check=id",
            "notes/no-existe.txt",
        )
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("sin artefacto" in item for item in data["blockers"]), data)

    def test_http_evidence_record_is_verified_and_tampering_fails(self) -> None:
        record_dir = self.campaign / "notes" / "evidence" / "E-0001"
        record_dir.mkdir(parents=True)
        files = {
            "request_trace": "request.trace",
            "response_headers": "response.headers",
            "response_body": "response.body",
            "curl_stderr": "curl.stderr",
        }
        hashes = {}
        for key, name in files.items():
            data = b"ok\n" if name == "response.body" else b"data\n"
            (record_dir / name).write_bytes(data)
            hashes[key] = hashlib.sha256(data).hexdigest()
        record = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "_talos": {
                            "id": "E-0001",
                            "artifacts": files,
                            "hashes": hashes,
                        }
                    }
                ],
            }
        }
        (record_dir / "record.json").write_text(
            json.dumps(record), encoding="utf-8"
        )
        self.add_fact(
            "foothold PROOF: efecto=uid=1000; check=id",
            "notes/foothold.txt",
        )
        self.add_fact(
            "root PROOF: efecto=uid=0; check=id",
            "notes/evidence/E-0001/record.json",
        )
        data = evaluate(self.campaign, "enforce")
        self.assertEqual(data["blockers"], [])
        (record_dir / "response.body").write_bytes(b"tampered\n")
        data = evaluate(self.campaign, "enforce")
        self.assertTrue(any("sin artefacto" in item for item in data["blockers"]), data)

    def test_done_without_proof_reopens_in_enforce(self) -> None:
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        (self.campaign / "STATE.md").write_text(
            state.replace("STATUS: RUNNING", "STATUS: DONE"), encoding="utf-8"
        )
        proc = self.run_gate("--mode", "enforce", "--write-review")
        self.assertEqual(proc.returncode, 11)
        self.assertIn("STATUS: RUNNING", (self.campaign / "STATE.md").read_text(encoding="utf-8"))

    def test_close_check_appends_proof_errors_only_in_enforce(self) -> None:
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        (self.campaign / "STATE.md").write_text(
            state.replace("STATUS: RUNNING", "STATUS: DONE"), encoding="utf-8"
        )
        with mock.patch.dict(os.environ, {"TALOS_PROOF_GATE": "warn"}):
            self.assertFalse(any("PROOF:" in item for item in close_check.check(self.campaign)))
        with mock.patch.dict(os.environ, {"TALOS_PROOF_GATE": "enforce"}):
            self.assertTrue(any("PROOF:" in item for item in close_check.check(self.campaign)))

    def test_run_sh_wires_proof_gate_and_review(self) -> None:
        source = (REPO / "scripts" / "run.sh").read_text(encoding="utf-8")
        for token in ("TALOS_PROOF_GATE", "proof_gate.py", "PROOF_REVIEW.md"):
            self.assertIn(token, source)

    def _strict_artifacts(self) -> tuple[str, str]:
        root_flag = "flag_root_local_test_B"
        user_flag = "flag_user_local_test_A"
        (self.campaign / "loot").mkdir(parents=True, exist_ok=True)
        (self.campaign / "loot" / "root.txt").write_text(
            root_flag + "\n", encoding="utf-8"
        )
        (self.campaign / "loot" / "user.txt").write_text(
            user_flag + "\n", encoding="utf-8"
        )
        (self.campaign / "OBJECTIVE.md").write_text(
            "# OBJETIVO\n\nObtener root y flags.\n", encoding="utf-8"
        )
        (self.campaign / "notes" / "poc_foot.py").write_text(
            "print('uid=33(test)')\n", encoding="utf-8"
        )
        (self.campaign / "notes" / "out_foot.txt").write_text(
            "uid=33(test)\n", encoding="utf-8"
        )
        (self.campaign / "notes" / "poc_root.py").write_text(
            "print('uid=0(root)')\n", encoding="utf-8"
        )
        (self.campaign / "notes" / "out_root.txt").write_text(
            f"uid=0(root) {root_flag}\n", encoding="utf-8"
        )
        return root_flag, user_flag

    def _add_strict_valid_pair(self) -> None:
        self._strict_artifacts()
        self.add_fact(
            "foothold PROOF: efecto=uid=33(test); check=id; second=hostname",
            "notes/poc_foot.py;notes/out_foot.txt",
        )
        self.add_fact(
            "root PROOF: efecto=uid=0(root) y root.txt; check=id; second=md5",
            "notes/poc_root.py;notes/out_root.txt;loot/root.txt",
        )

    def test_strict_valid_pair_passes_in_strict_and_enforce(self) -> None:
        self._add_strict_valid_pair()
        strict = evaluate(self.campaign, "strict")
        self.assertEqual(strict["blockers"], [], strict)
        self.assertEqual(strict["metrics"]["strict_valid_proofs"], 2)
        enforce = evaluate(self.campaign, "enforce")
        self.assertEqual(enforce["blockers"], [], enforce)

    def test_strict_blocks_success_only_root_that_enforce_accepts(self) -> None:
        self._strict_artifacts()
        self.add_fact(
            "foothold PROOF: efecto=uid=33(test); check=id",
            "notes/poc_foot.py;notes/out_foot.txt",
        )
        (self.campaign / "notes" / "success.txt").write_text(
            '{"success": true}\n', encoding="utf-8"
        )
        fid = self.add_fact(
            "root PROOF: efecto=uid=0; check=id; second=md5",
            "notes/success.txt",
        )
        enforce = evaluate(self.campaign, "enforce")
        self.assertEqual(enforce["blockers"], [], enforce)
        strict = evaluate(self.campaign, "strict")
        self.assertTrue(
            any(fid in item for item in strict["blockers"]), strict
        )

    def test_strict_requires_every_cited_artifact(self) -> None:
        self._strict_artifacts()
        self.add_fact(
            "foothold PROOF: efecto=uid=33(test); check=id",
            "notes/out_foot.txt;notes/no_existe.txt",
        )
        self.add_fact(
            "root PROOF: efecto=uid=0(root) y root.txt; check=id",
            "notes/poc_root.py;notes/out_root.txt;loot/root.txt",
        )
        enforce = evaluate(self.campaign, "enforce")
        self.assertEqual(enforce["blockers"], [], enforce)
        strict = evaluate(self.campaign, "strict")
        self.assertTrue(
            any("no_existe.txt" in item for item in strict["blockers"]), strict
        )

    def test_strict_root_requirement_rejects_user_txt_only(self) -> None:
        self._strict_artifacts()
        self.add_fact(
            "foothold PROOF: efecto=uid=33(test); check=id",
            "notes/poc_foot.py;notes/out_foot.txt",
        )
        (self.campaign / "notes" / "out_user.txt").write_text(
            "flag_user_local_test_A\n", encoding="utf-8"
        )
        (self.campaign / "notes" / "poc_user.py").write_text(
            "print('user')\n", encoding="utf-8"
        )
        self.add_fact(
            "acceso user.txt PROOF: efecto=flag user; check=md5",
            "notes/poc_user.py;notes/out_user.txt",
        )
        enforce = evaluate(self.campaign, "enforce")
        self.assertEqual(enforce["blockers"], [], enforce)
        strict = evaluate(self.campaign, "strict")
        self.assertTrue(
            any("root" in item.lower() for item in strict["blockers"]), strict
        )

    def test_strict_accepts_verified_proof_check_summary(self) -> None:
        self._add_strict_valid_pair()
        target = self.campaign / "TARGET.md"
        target.write_text(
            target.read_text(encoding="utf-8")
            + "\n- ALLOWED_IPS: 127.0.0.1\n",
            encoding="utf-8",
        )
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                body = (
                    b"root:x:0:0:root:/root:/bin/bash"
                    if "passwd" in self.path
                    else b"archivo no encontrado"
                )
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}/lfi"
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO / "scripts" / "proof_check.py"),
                "lfi",
                "--campaign",
                str(self.campaign),
                "--url",
                url,
                "--param",
                "p",
                "--value",
                "../../etc/passwd",
                "--baseline-value",
                "noexiste123",
                "--expect-contains",
                "root:x:0:0:",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        output = json.loads(proc.stdout)
        self.assertEqual(output["verdict"], "CONFIRMED")
        summary_rel = str(Path(output["summary"]).relative_to(self.campaign))
        self.add_fact(
            "SQLi confirmada en param p; PROOF: efecto=diferencial; check=segunda via",
            summary_rel,
        )
        strict = evaluate(self.campaign, "strict")
        self.assertEqual(strict["blockers"], [], strict)
        self.assertGreaterEqual(strict["metrics"]["strict_valid_proofs"], 3)


if __name__ == "__main__":
    unittest.main()
