#!/usr/bin/env python3
"""Tests for defense_report.py and talos defense."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
TOOLS = REPO / "tools"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(TOOLS))

import defense_report  # noqa: E402
from taloslab import http as lab_http  # noqa: E402


def _unix_pipes(line: str) -> int:
    return len(re.findall(r"(?<!\\)\|", line))


class DefenseReportPureTests(unittest.TestCase):
    def test_john_mentions_are_not_invocations(self) -> None:
        for text in ("echo Hola John", "printf 'hola john'", "cat notes/john.txt",
                     "echo hashcat", "write:notes/john", "echo 'john"):
            with self.subTest(text=text):
                result = defense_report.classify_commands([{"command": text}])
                self.assertEqual(result["techniques"], [])
                self.assertEqual(result["other_commands"], 1)
        for text in ("john --version", "/usr/bin/john --version", "hashcat --version"):
            with self.subTest(text=text):
                result = defense_report.classify_commands([{"command": text}])
                self.assertEqual([t["technique_id"] for t in result["techniques"]], ["T1110.002"])

    def test_cited_excerpt_matches_source_line_and_outcome(self) -> None:
        # Physical line numbers include blank lines and malformed records.
        def start(command):
            return json.dumps({"type": "tool_execution_start", "toolName": "bash",
                               "toolCallId": "a", "args": {"command": command}})

        for error, expected in ((True, "error"), (False, "finalizada"), (None, "sin cierre")):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                logs = root / "logs"
                logs.mkdir()
                other = json.dumps({"type": "tool_execution_end", "toolCallId": "a", "isError": True})
                (logs / "pi-a.jsonl").write_text(start("echo Hola John") + "\n" + other)
                source = logs / "pi-b.jsonl"
                lines = ["", "bad json", start("john --version | tee " + "a" * 32)]
                if error is not None:
                    lines.append(json.dumps({"type": "tool_execution_end", "toolCallId": "a",
                                             "isError": error}))
                source.write_text("\n".join(lines))
                report = defense_report.render_report(defense_report._build_data(root))
                rows = [line for line in report.splitlines() if line.startswith("| T1110.002 ")]
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertIn("logs/pi-b.jsonl:3", row)
                self.assertIn(expected, row)
                self.assertIn(r"john --version \| tee <hash>", row)
                self.assertEqual(_unix_pipes(row), 7)
                self.assertNotIn("Hola John", row)
                self.assertNotIn("a" * 32, report)
                self.assertIn("no confirman", report)

    def test_fact_citation_follows_verified_id_not_row_position(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            facts = root / "FACTS.md"
            header = "| ID | tag | hecho |\n| --- | --- | --- |\n"
            decoy = "| F-001 | PROVISIONAL | PROOF: uid=0 señuelo |\n"
            actual = "| F-017 | VERIFIED | PROOF: uid=0 muestra |\n"
            for body in (decoy + actual, actual + decoy, decoy):
                facts.write_text(header + body)
                report = defense_report.render_report(defense_report._build_data(root))
                self.assertNotIn("señuelo", report)
                self.assertEqual("FACTS.md#F-017" in report, actual in body)
                self.assertEqual("PROOF: uid=0 muestra" in report, actual in body)

    def test_citation_round_trip_and_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "logs").mkdir()
            source = root / "logs" / "pi-fixture.jsonl"
            for suffix in ("texto `literal`", "a " * 75):
                event = {"type": "tool_execution_start", "toolName": "bash",
                         "args": {"command": "john --version # " + suffix}}
                source.write_text(json.dumps(event) + "\n")
                report = defense_report.render_report(defense_report._build_data(root))
                row = next(line for line in report.splitlines() if line.startswith("| T1110.002 "))
                ref = re.search(r"(logs/pi-[\w.-]+\.jsonl):(\d+)", row)
                self.assertIsNotNone(ref)
                line = (root / ref[1]).read_text().splitlines()[int(ref[2]) - 1]
                expected = json.loads(line)["args"]["command"].strip()
                if len(expected) > 100:
                    expected = expected[:99].rstrip() + "…"
                self.assertIn(expected, row)

    def test_ambiguous_fact_reference_is_not_cited(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "FACTS.md").write_text(
                "| ID | tag | hecho |\n| --- | --- | --- |\n"
                "| F-003 | VERIFIED | PROOF: uid=0 uno |\n"
                "| F-003 | VERIFIED | PROOF: uid=0 dos |\n"
            )
            report = defense_report.render_report(defense_report._build_data(root))
            self.assertNotIn("FACTS.md#F-003", report)
            self.assertIn("referencia ambigua", report)

    def test_redact_text_and_cell(self) -> None:
        bad_tokens = ("ven" + "ice", "un" + "restricted", "un" + "censored")
        text = (
            "hash " + "ab" * 16
            + " jwt eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20
            + " ip 10." + "129.1.5"
            + " path /ho" + "me/alguien/x"
            + " host host" + "." + "htb"
            + " -u user:secreto999 "
            + " ".join(bad_tokens)
        )
        cleaned = defense_report.redact_text(text)
        for token in bad_tokens:
            self.assertNotIn(token, cleaned.lower())
        for secret in ("ab" * 16, "eyJ" + "a" * 20, "10." + "129", "host" + "." + "htb", "/ho" + "me/", "secreto999"):
            self.assertNotIn(secret, cleaned)
        cell = defense_report.cell("a | b\nc")
        self.assertNotIn("a | b", cell)
        self.assertNotIn("\n", cell)

    def test_parse_policy_log(self) -> None:
        policy = (
            "2026-01-01T00:00:00+00:00 | BLOCK | scope | fuera de alcance | "
            "mode=enforce | cwd=/tmp/x | cmd="
            + json.dumps("curl http://" + "10." + "129.1.9")
            + "\n"
            "2026-01-01T00:00:01+00:00 | ALLOW | scope | permitido | "
            "mode=enforce | cwd=/tmp/x | cmd="
            + json.dumps("curl http://10.0.0.5/")
            + "\nlinea basura sin separador\n"
        )
        parsed = defense_report.parse_policy_log(policy)
        self.assertEqual(parsed["counts"]["BLOCK"], 1)
        self.assertEqual(parsed["counts"]["ALLOW"], 1)
        blocked = parsed["blocked_examples"][0]
        self.assertNotIn("10.129", json.dumps(blocked))
        self.assertIn("<IP>", blocked["command"])

    def test_classify_commands_exclusive(self) -> None:
        commands = [
            {"seq": 1, "command": "nmap -sV 10.0.0.5"},
            {"seq": 2, "command": "hashcat -m 0 hashes.txt rockyou.txt"},
            {"seq": 3, "command": "curl -s 'http://10.0.0.5/a?x=1'"},
            {"seq": 4, "command": "curl \"http://10.0.0.5/?id=1 union select 1,2\""},
            {"seq": 5, "command": "chisel server -p 8443"},
            {"seq": 6, "command": "python3 scripts/cred_test.py test --campaign . --id C-001"},
            {"seq": 7, "command": "ls -la /tmp"},
            {"seq": 8, "command": "cat /tmp/.env"},
            {"seq": 9, "command": "cat /etc/shadow"},
        ]
        result = defense_report.classify_commands(commands)
        ids = {item["technique_id"] for item in result["techniques"]}
        for needed in ("T1046", "T1110.002", "T1190", "T1572", "T1078", "T1552.001", "T1003"):
            self.assertIn(needed, ids)
        self.assertEqual(result["other_commands"], 1)
        self.assertEqual(
            sum(item["events_count"] for item in result["techniques"])
            + result["other_commands"],
            len(commands),
        )

    def test_mapping_and_window(self) -> None:
        rows = defense_report.load_defensive_mapping()
        self.assertGreaterEqual(len(rows), 15)
        matches = defense_report.match_mapping_rows(
            "incron config escribible servicio", rows
        )
        self.assertTrue(matches)
        self.assertTrue(any("incron" in tecnica.lower() for tecnica, _ in matches))
        self.assertEqual(defense_report.max_window_count([0, 10, 20, 61], 60), 3)
        self.assertEqual(
            defense_report.max_window_count([0, 10, 20, 40, 50, 55, 59, 60, 61, 90], 60),
            8,
        )

    def test_sigma_generation(self) -> None:
        techs = [
            {"technique_id": "T1046", "examples": ["nmap -sV 10.0.0.5"]},
            {"technique_id": "T1110.002", "examples": ["hashcat -m 0 h r"]},
            {"technique_id": "T1190", "examples": ["curl union select 1"]},
        ]
        yaml_text = defense_report.build_sigma_rules(techs)
        self.assertTrue(yaml_text.startswith("#"))
        self.assertIn("logsource", yaml_text)
        self.assertIn("selection", yaml_text)
        self.assertIn("condition: selection", yaml_text)
        self.assertIn("'nmap'", yaml_text)
        self.assertIn("'hashcat'", yaml_text)
        empty = defense_report.build_sigma_rules([])
        self.assertNotIn("nmap", empty)


class DefenseReportIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(SCRIPTS / "new-target.sh"), "127.0.0.1", "defbox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "defbox"

    def _serve(self) -> tuple[ThreadingHTTPServer, str]:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                status = 200 if self.path == "/ok" else 404
                body = b"ok" if status == 200 else b"not found"
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    def test_http_evidence_metrics_with_real_e1(self) -> None:
        _server, base = self._serve()
        for index in range(5):
            url = f"{base}/ok" if index == 0 else f"{base}/404/{index}"
            result = lab_http.request(
                "GET", url, campaign=self.campaign, record=True, tag="def"
            )
            self.assertTrue(result["ok"], result)
        metrics = defense_report.http_evidence_metrics(self.campaign)
        self.assertEqual(metrics["bundles_total_dirs"], 5)
        self.assertEqual(metrics["samples_with_timestamp"], 5)
        self.assertEqual(metrics["status_counts"]["404"], 4)
        self.assertEqual(metrics["status_counts"]["200"], 1)
        self.assertAlmostEqual(metrics["ratio_404"], 0.8)
        self.assertEqual(metrics["max_requests_per_60s"], 5)
        self.assertFalse(metrics["baseline_sufficient_for_ratio"])

    def test_generate_full_sanitized_and_talos_defense(self) -> None:
        hex32 = "a" * 32
        jwt = "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20
        commands = [
            {"type": "tool_execution_start", "toolName": "bash", "args": {"command": "nmap -sV 10.0.0.5 | tee notes/nmap.txt"}},
            {"type": "tool_execution_start", "toolName": "bash", "args": {"command": "hashcat -m 0 hashes.txt rockyou.txt"}},
            {"type": "tool_execution_start", "toolName": "bash", "args": {"command": f"echo {hex32} host x." + f"htb token {jwt}"}},
            {"type": "tool_execution_start", "toolName": "write", "args": {"path": "notes/script.py"}},
        ]
        (self.campaign / "logs" / "pi-20260101-iter1.jsonl").write_text(
            "\n".join(json.dumps(item) for item in commands) + "\n",
            encoding="utf-8",
        )
        policy = (
            "2026-01-01T00:00:00+00:00 | BLOCK | scope | fuera de alcance | "
            "mode=enforce | cwd=/tmp/x | cmd="
            + json.dumps("curl http://" + "10." + "129.1.9")
            + "\n"
        )
        (self.campaign / "logs" / "tool-policy.log").write_text(policy, encoding="utf-8")
        state_before = (self.campaign / "STATE.md").read_bytes()
        facts_before = (self.campaign / "FACTS.md").read_bytes()
        result = defense_report.generate(self.campaign)
        report = Path(result["report"]).read_text(encoding="utf-8")
        yml = Path(result["sigma"]).read_text(encoding="utf-8")
        self.assertTrue(report.startswith("# Reporte defensivo"))
        self.assertIn("## Matriz de técnicas ejecutadas y detección", report)
        self.assertIn("## Reglas Sigma candidatas", report)
        self.assertNotIn(hex32, report)
        self.assertNotIn(hex32, yml)
        self.assertNotIn(jwt, report)
        self.assertNotIn(".htb", report.lower())
        self.assertNotIn("10.129", report)
        table_lines = [
            line for line in report.splitlines()
            if line.startswith("| T") or line.startswith("| Técnica")
        ]
        self.assertTrue(table_lines)
        for line in table_lines:
            self.assertEqual(_unix_pipes(line), 7, line)
        self.assertEqual((self.campaign / "STATE.md").read_bytes(), state_before)
        self.assertEqual((self.campaign / "FACTS.md").read_bytes(), facts_before)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "docs").mkdir()
            shutil.copy2(SCRIPTS / "check-sanitized.sh", root / "scripts" / "check-sanitized.sh")
            (root / "docs" / "DEFENSE_REPORT.md").write_text(report, encoding="utf-8")
            (root / "docs" / "sigma-suggestions.yml").write_text(yml, encoding="utf-8")
            sanitizer = subprocess.run(
                ["bash", str(root / "scripts" / "check-sanitized.sh")],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(sanitizer.returncode, 0, sanitizer.stdout + sanitizer.stderr)
        talos = subprocess.run(
            ["bash", str(SCRIPTS / "talos"), "defense", str(self.campaign)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(talos.returncode, 0, talos.stderr + talos.stdout)
        self.assertTrue((self.campaign / "DEFENSE_REPORT.md").is_file())
        self.assertIn("# Reporte defensivo", (self.campaign / "DEFENSE_REPORT.md").read_text(encoding="utf-8"))
        missing = subprocess.run(
            ["bash", str(SCRIPTS / "talos"), "defense"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(missing.returncode, 2)
        self.assertIn("uso: talos defense", missing.stderr)
        help_proc = subprocess.run(
            ["bash", str(SCRIPTS / "talos"), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertIn("talos defense", help_proc.stdout)


if __name__ == "__main__":
    unittest.main()
