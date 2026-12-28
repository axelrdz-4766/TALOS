#!/usr/bin/env python3
"""Tests for the closure metrics table written into metrics.md."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))
from campaign_lib import (  # noqa: E402
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    read_table,
    render_table,
)
from metrics_close import (  # noqa: E402
    _fmt_duration,
    compute_close_rows,
    first_run_start,
    write_close_table,
)

METRIC_ROWS = [
    ["1", "F1", "0", "0", "1", "10", "0", "60"],
    ["2", "F2", "0", "2", "0", "12", "1", "30"],
]

FACT_ROWS = [
    ["F-001", "VERIFIED", "target definido", "—", "TARGET.md", "2026-01-01T10:01:00+00:00", "—"],
    ["F-002", "VERIFIED", "acceso inicial; PROOF: efecto=shell; check=id", "id", "notes/x", "2026-01-01T10:05:00+00:00", "I-001"],
    ["F-003", "VERIFIED", "root; PROOF: efecto=uid=0; check=id", "id", "notes/x", "2026-01-01T10:06:00+00:00", "I-001"],
    ["F-004", "FAILED", "SQLI fallo; FAILCLASS:SQLI", "curl", "notes/x", "2026-01-01T10:07:00+00:00", "I-002"],
    ["F-005", "FAILED", "otro fallo sin clase", "curl", "notes/x", "2026-01-01T10:08:00+00:00", "I-003"],
]

INTENT_ROWS = [
    ["I-001", "DONE", "F-001", "acceso", "ssh", "shell", "no", "F1", "2026-01-01", "fam-a"],
    ["I-002", "DROPPED", "F-001", "sqli", "curl", "fallo", "no", "F2", "2026-01-01", "fam-b"],
    ["I-003", "DROPPED", "F-001", "sqli2", "curl", "fallo", "no", "F2", "2026-01-01", "fam-c"],
]


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n" + render_table(FACT_COLUMNS, FACT_ROWS) + "\n", encoding="utf-8"
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, INTENT_ROWS) + "\n", encoding="utf-8"
    )
    (root / "DEADENDS.md").write_text(
        "# DEADENDS\n\n" + render_table(["ID", "primitiva", "params_hash", "motivo", "fase", "fecha", "cambio", "familia"], []) + "\n",
        encoding="utf-8",
    )
    (root / "metrics.md").write_text(
        "# METRICS\n\n" + render_table(METRIC_COLUMNS, METRIC_ROWS) + "\n", encoding="utf-8"
    )
    (root / "TARGET.md").write_text("- IP: 10.0.0.5\n- Hostname:\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F2\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )
    (root / "loot").mkdir(exist_ok=True)
    (root / "loot" / "user.txt").write_text("flag-de-prueba\n", encoding="utf-8")
    (root / "logs").mkdir(exist_ok=True)
    (root / "logs" / "loop-a.log").write_text(
        "=== run 2026-01-01T10:00:00+00:00 host ===\n"
        "=== fin 2026-01-01T10:10:00+00:00 ===\n",
        encoding="utf-8",
    )


class MetricsCloseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.campaign = Path(self.tmp.name) / "box"
        make_campaign(self.campaign)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_close_table_preserves_first_table_and_fills_rows(self) -> None:
        rows = write_close_table(self.campaign)
        self.assertEqual(
            rows,
            [
                ["tiempo a foothold", "5m0s"],
                ["tiempo a root", "6m0s"],
                ["fuente tiempo a root", "F-003"],
                ["tiempo a root (artefacto)", "—"],
                ["fuente tiempo a root (artefacto)", "sin artefacto"],
                ["llamadas totales", "22"],
                ["llamadas por hecho VERIFIED", "7.33"],
                [
                    "hechos sin gates",
                    "5 (3 VERIFIED, 2 FAILED, 0 PROVISIONAL)",
                ],
                ["gates", "0 (0 APROBADO, 0 PENDIENTE)"],
                ["rechazos de precondición", "1"],
                ["DROPPED por fase", "F2:2"],
                ["DROPPED por clase de fallo", "SQLI:1, sin-etiqueta:1"],
                ["flags obtenidos", "1 (user.txt)"],
            ],
        )
        header, metric_rows = read_table(self.campaign / "metrics.md")
        self.assertEqual([cell.lower() for cell in header], [cell.lower() for cell in METRIC_COLUMNS])
        self.assertEqual(metric_rows, METRIC_ROWS)
        text = (self.campaign / "metrics.md").read_text(encoding="utf-8")
        self.assertIn("## Cierre", text)
        self.assertIn("| flags obtenidos | 1 (user.txt) |", text)

    def test_write_close_table_is_idempotent(self) -> None:
        first = write_close_table(self.campaign)
        text_once = (self.campaign / "metrics.md").read_text(encoding="utf-8")
        second = write_close_table(self.campaign)
        text_twice = (self.campaign / "metrics.md").read_text(encoding="utf-8")
        self.assertEqual(first, second)
        self.assertEqual(text_once, text_twice)
        self.assertEqual(text_twice.count("## Cierre"), 1)
        self.assertEqual(text_twice.count("| métrica | valor |"), 1)

    def test_first_run_start_prefers_loop_log_and_falls_back_to_facts(self) -> None:
        start = first_run_start(self.campaign)
        self.assertEqual(start, datetime.fromisoformat("2026-01-01T10:00:00+00:00"))
        (self.campaign / "logs" / "loop-a.log").unlink()
        fallback = first_run_start(self.campaign)
        self.assertEqual(fallback, datetime.fromisoformat("2026-01-01T10:01:00+00:00"))

    def test_first_run_start_skips_preflight_aborted_log(self) -> None:
        (self.campaign / "logs" / "loop-0-aborted.log").write_text(
            "=== run 2026-01-01T09:55:00+00:00 host ===\n",
            encoding="utf-8",
        )
        real_log = self.campaign / "logs" / "loop-a.log"
        real_log.write_text(
            real_log.read_text(encoding="utf-8")
            + "=== ITER 1 2026-01-01T10:00:01+00:00 ===\n",
            encoding="utf-8",
        )
        self.assertEqual(
            first_run_start(self.campaign),
            datetime.fromisoformat("2026-01-01T10:00:00+00:00"),
        )

    def test_root_time_ignores_user_flag_only_proof(self) -> None:
        fact_rows = [
            FACT_ROWS[0],
            ["F-002", "VERIFIED", "rce; PROOF: efecto=uid=33; check=id", "id", "notes/x", "2026-01-01T10:05:00+00:00", "I-001"],
            ["F-006", "VERIFIED", "leido user.txt PROOF: efecto=flag user.txt; check=md5", "cat", "loot/user.txt", "2026-01-01T10:07:00+00:00", "I-001"],
            ["F-007", "VERIFIED", "root shell; PROOF: efecto=uid=0; check=id", "id", "notes/r", "2026-01-01T10:11:00+00:00", "I-001"],
        ]
        (self.campaign / "FACTS.md").write_text(
            "# FACTS\n\n" + render_table(FACT_COLUMNS, fact_rows) + "\n", encoding="utf-8"
        )
        rows = dict(compute_close_rows(self.campaign))
        self.assertEqual(rows["tiempo a foothold"], "5m0s")
        self.assertEqual(rows["tiempo a root"], "11m0s")

    def test_negative_root_mention_is_not_root_time(self) -> None:
        fact_rows = [
            FACT_ROWS[0],
            [
                "F-033",
                "VERIFIED",
                "root.txt de Administrator existe pero Access is denied; "
                "PROOF: efecto observado=root.txt denegado; check=dir",
                "dir",
                "notes/x",
                "2026-01-01T10:06:00+00:00",
                "I-001",
            ],
        ]
        (self.campaign / "FACTS.md").write_text(
            "# FACTS\n\n" + render_table(FACT_COLUMNS, fact_rows) + "\n",
            encoding="utf-8",
        )
        rows = dict(compute_close_rows(self.campaign))
        self.assertEqual(rows["tiempo a root"], "—")
        self.assertEqual(rows["fuente tiempo a root"], "sin hecho")
        self.assertEqual(rows["tiempo a root (artefacto)"], "—")

    def test_whoami_system_is_positive_root_evidence(self) -> None:
        fact_rows = [
            FACT_ROWS[0],
            [
                "F-003",
                "VERIFIED",
                "whoami; PROOF: efecto=NT AUTHORITY\\SYSTEM; check=whoami",
                "whoami",
                "notes/x",
                "2026-01-01T10:06:00+00:00",
                "I-001",
            ],
        ]
        (self.campaign / "FACTS.md").write_text(
            "# FACTS\n\n" + render_table(FACT_COLUMNS, fact_rows) + "\n",
            encoding="utf-8",
        )
        rows = dict(compute_close_rows(self.campaign))
        self.assertEqual(rows["tiempo a root"], "6m0s")
        self.assertEqual(rows["fuente tiempo a root"], "F-003")

    def test_root_artifact_without_root_content_is_not_dated(self) -> None:
        artifact = self.campaign / "loot" / "rootproof"
        artifact.write_text("root.txt existe pero Access is denied\n", encoding="utf-8")
        start = first_run_start(self.campaign)
        assert start is not None
        os.utime(artifact, (start.timestamp() + 420, start.timestamp() + 420))
        rows = dict(compute_close_rows(self.campaign))
        self.assertEqual(rows["tiempo a root (artefacto)"], "—")
        self.assertEqual(rows["fuente tiempo a root (artefacto)"], "sin artefacto")

    def test_root_artifact_time_is_reported_with_its_source(self) -> None:
        artifact = self.campaign / "loot" / "rootproof"
        artifact.write_text("uid=0(root) gid=0(root)\n", encoding="utf-8")
        start = first_run_start(self.campaign)
        assert start is not None
        os.utime(artifact, (start.timestamp() + 420, start.timestamp() + 420))
        rows = dict(compute_close_rows(self.campaign))
        self.assertEqual(rows["tiempo a root"], "6m0s")
        self.assertEqual(rows["fuente tiempo a root"], "F-003")
        self.assertEqual(rows["tiempo a root (artefacto)"], "7m0s")
        self.assertEqual(rows["fuente tiempo a root (artefacto)"], "loot/rootproof")
        artifact.unlink()
        fallback = self.campaign / "notes" / "root-verify.txt"
        fallback.parent.mkdir(parents=True, exist_ok=True)
        fallback.write_text("uid=0(root)\n", encoding="utf-8")
        os.utime(fallback, (start.timestamp() + 480, start.timestamp() + 480))
        rows_fallback = dict(compute_close_rows(self.campaign))
        self.assertEqual(rows_fallback["tiempo a root (artefacto)"], "8m0s")
        self.assertEqual(
            rows_fallback["fuente tiempo a root (artefacto)"],
            "notes/root-verify.txt",
        )

    def test_analyze_hook_writes_close_table(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "analyze.py"), str(self.campaign)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = (self.campaign / "metrics.md").read_text(encoding="utf-8")
        self.assertIn("## Cierre", text)
        self.assertIn("flags obtenidos", text)
        self.assertNotIn("AVISO metrics_close", proc.stderr)

    def test_compute_close_rows_without_metrics_raises(self) -> None:
        (self.campaign / "metrics.md").unlink()
        with self.assertRaises(Exception) as ctx:
            compute_close_rows(self.campaign)
        self.assertIn("metrics.md", str(ctx.exception))

    def test_fmt_duration_edges(self) -> None:
        self.assertEqual(_fmt_duration(-1), "—")
        self.assertEqual(_fmt_duration(0), "0m0s")
        self.assertEqual(_fmt_duration(3661), "1h1m1s")


if __name__ == "__main__":
    unittest.main()
