#!/usr/bin/env python3
"""Tests for bench_suite.py (pure CI, fake scripts only)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import bench_suite  # noqa: E402
from campaign_lib import METRIC_COLUMNS, read_table, render_table  # noqa: E402


def valid_spec(**overrides):
    spec = {
        "name": "bench-test",
        "targets": [
            {"slug": "box-a", "ip": "127.0.0.1"},
            {"slug": "box-b", "ip": "127.0.0.2"},
        ],
        "repeats": 3,
        "budget_tokens": 1000,
        "arms": [
            {"name": "base", "env": {"TALOS_PROOF_GATE": "enforce"}},
            {"name": "aggr", "env": {"TALOS_PROOF_GATE": "enforce", "TALOS_AGGRESSIVE": "8"}},
        ],
    }
    spec.update(overrides)
    return spec


def make_result(arm, target, repeat, solved, tokens=100, **extra):
    row = {
        "run_id": f"{arm}-{target}-{repeat}",
        "arm": arm,
        "target_slug": target,
        "repeat_idx": repeat,
        "done_closed_ok": solved,
        "total_tokens": tokens,
        "input_tokens": tokens // 2,
        "output_tokens": tokens // 2,
        "cache_read_tokens": 0,
        "cost_usd": 0.0,
        "wall_seconds": 1.0,
        "failure_class": "solved" if solved else "incomplete_run",
    }
    row.update(extra)
    return row


def pid_dead_or_zombie(pid: int) -> bool:
    stat = Path(f"/proc/{pid}/stat")
    if not stat.exists():
        return True
    try:
        text = stat.read_text(encoding="utf-8")
        return text.rsplit(")", 1)[1].strip().split()[0] == "Z"
    except (OSError, IndexError):
        return True


class BenchSuiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_validate_spec_and_execution_order(self) -> None:
        spec = bench_suite.validate_spec(valid_spec())
        self.assertEqual(spec["name"], "bench-test")
        self.assertEqual(spec["order_mode"], "paired-random")
        self.assertEqual(spec["run_timeout_s"], 60 * 900 + 1800)
        plan = bench_suite.build_execution_order(valid_spec())
        self.assertEqual(len(plan), 12)
        blocks: dict[tuple[str, int], list[str]] = {}
        for item in plan:
            key = (item["target_slug"], item["repeat_idx"])
            blocks.setdefault(key, []).append(item["arm"])
        self.assertEqual(len(blocks), 6)
        for arms in blocks.values():
            self.assertEqual(set(arms), {"base", "aggr"})
            self.assertEqual(len(arms), 2)
        self.assertEqual(
            [item["run_id"] for item in plan],
            [item["run_id"] for item in bench_suite.build_execution_order(valid_spec())],
        )
        abba = bench_suite.validate_spec(valid_spec(order_mode="abba"))
        plan_abba = bench_suite.build_execution_order(abba)
        self.assertEqual(
            [item["arm"] for item in plan_abba[:2]], ["base", "aggr"]
        )
        self.assertEqual(
            [item["arm"] for item in plan_abba[2:4]], ["aggr", "base"]
        )
        for bad in (
            valid_spec(arms=[]),
            valid_spec(arms=[valid_spec()["arms"][0], valid_spec()["arms"][0]]),
            valid_spec(budget_tokens=0),
            valid_spec(repeats=0),
            valid_spec(targets=[{"slug": "x", "ip": "a"}, {"slug": "x", "ip": "b"}]),
            valid_spec(arms=[{"name": "a", "env": {"OPENAI_API_KEY": "x"}}]),
        ):
            with self.assertRaises(ValueError):
                bench_suite.validate_spec(bad)
        one_arm = bench_suite.validate_spec(valid_spec(arms=[{"name": "solo", "env": {}}]))
        self.assertEqual(len(bench_suite.build_execution_order(one_arm)), 6)

    def test_complete_results_and_report_denominator(self) -> None:
        spec = bench_suite.validate_spec(valid_spec())
        plan = bench_suite.build_execution_order(spec)
        completed = []
        for index, item in enumerate(plan[:7], 1):
            solved = index in {1, 4}
            completed.append(
                {
                    **item,
                    "run_id": item["run_id"],
                    "done_closed_ok": solved,
                    "total_tokens": 100,
                    "input_tokens": 50,
                    "output_tokens": 50,
                    "cache_read_tokens": 0,
                    "cost_usd": 0.0,
                    "wall_seconds": 1.0,
                    "failure_class": "solved" if solved else "incomplete_run",
                }
            )
        full = bench_suite.complete_results_with_missing(plan, completed)
        self.assertEqual(len(full), 12)
        missing = [row for row in full if row.get("planned_missing")]
        self.assertEqual(len(missing), 5)
        self.assertTrue(all(row["done_closed_ok"] is False for row in missing))
        report = bench_suite.build_report({"spec": spec, "results": full})
        principal = report[
            report.index("## Tabla principal") : report.index("## McNemar")
        ]
        base_lines = [
            line for line in principal.splitlines() if line.startswith("| base |")
        ]
        self.assertEqual(len(base_lines), 1)
        for line in base_lines:
            cols = [part.strip() for part in line.strip("|").split("|")]
            self.assertEqual(len(cols), 12, line)
            self.assertEqual(cols[2], "6", line)

    def test_pure_statistics(self) -> None:
        self.assertEqual(bench_suite.mcnemar_exact_p(0, 0), 1.0)
        self.assertAlmostEqual(
            bench_suite.mcnemar_exact_p(9, 1), 0.021484375, places=9
        )
        self.assertEqual(
            bench_suite.mcnemar_exact_p(3, 7), bench_suite.mcnemar_exact_p(7, 3)
        )
        for b in range(5):
            for c in range(5):
                p = bench_suite.mcnemar_exact_p(b, c)
                self.assertGreaterEqual(p, 0.0)
                self.assertLessEqual(p, 1.0)
        xs = [1.0, 2.0, 3.0, 4.0]
        self.assertEqual(
            bench_suite.bootstrap_ci_mean(xs, seed="s"),
            bench_suite.bootstrap_ci_mean(xs, seed="s"),
        )
        lo, hi = bench_suite.bootstrap_ci_mean(xs, seed="s")
        self.assertLessEqual(lo, hi)
        self.assertEqual(bench_suite.mean_std([]), (0.0, 0.0))
        rows = [
            {"done_closed_ok": True, "total_tokens": 100},
            {"done_closed_ok": True, "total_tokens": 500},
            {"done_closed_ok": True, "total_tokens": 1500},
            {"done_closed_ok": False, "total_tokens": 100},
        ]
        caps = [200, 600, 1600, 5000]
        rates = bench_suite.censored_pass_rates(rows, caps)
        self.assertEqual(rates, sorted(rates))
        self.assertEqual(rates[0], 25.0)
        self.assertEqual(rates[-1], 75.0)
        self.assertEqual(rates[-1], 300.0 / 4)

    def test_report_deterministic_mcnemar_and_columns(self) -> None:
        spec = bench_suite.validate_spec(
            valid_spec(repeats=2)
        )
        rows = []
        pairs = [("t1", 1), ("t1", 2), ("t2", 1), ("t2", 2)]
        outcomes = {("t1", 1): (True, False), ("t1", 2): (True, False), ("t2", 1): (True, False), ("t2", 2): (False, True)}
        for target, repeat in pairs:
            a, b = outcomes[(target, repeat)]
            rows.append(make_result("base", target, repeat, a))
            rows.append(make_result("aggr", target, repeat, b))
        data = {"spec": spec, "results": rows}
        first = bench_suite.build_report(data)
        second = bench_suite.build_report(data)
        self.assertEqual(first, second)
        for token in ("pass@1 medio", "pass@k unión", "k/k", "## McNemar"):
            self.assertIn(token, first)
        self.assertIn("| base vs aggr | 3 | 1 | 0.6250 |", first)
        self.assertIn("muestra pequeña", first)
        principal = first[first.index("## Tabla principal") : first.index("## McNemar")]
        table_lines = [
            line for line in principal.splitlines() if line.startswith("| base |")
        ]
        self.assertEqual(len(table_lines), 1)
        cols = [part.strip() for part in table_lines[0].strip("|").split("|")]
        self.assertEqual(len(cols), 12)
        self.assertIn("±", cols[4])
        self.assertIn("%", cols[6])
        self.assertIn("Tabla principal — protocolo estricto", first)
        self.assertIn("Tabla secundaria — sensibilidad excluyendo solo failure_class", first)
        self.assertIn("Censura post-hoc por tokens totales al cierre", first)
        self.assertIn("## Definiciones y límites", first)

    def _make_done_campaign(self, name: str = "benchbox") -> Path:
        campaigns = self.root / "campaigns"
        campaigns.mkdir(exist_ok=True)
        env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(SCRIPTS / "new-target.sh"), "10.0.0.5", name],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        campaign = campaigns / name
        state = (campaign / "STATE.md").read_text(encoding="utf-8")
        (campaign / "STATE.md").write_text(
            state.replace("PHASE: F1", "PHASE: F9")
            .replace("FOOTHOLD: no", "FOOTHOLD: yes")
            .replace("STATUS: RUNNING", "STATUS: DONE"),
            encoding="utf-8",
        )
        (campaign / "notes" / "foothold.txt").write_text("uid=1000(www-data)\n", encoding="utf-8")
        (campaign / "notes" / "root.txt").write_text("uid=0(root)\n", encoding="utf-8")
        header, rows = read_table(campaign / "FACTS.md")
        rows.append(["F-002", "VERIFIED", "foothold PROOF: efecto=uid=1000; check=id; acceso=shell", "comando", "notes/foothold.txt", "2026-01-01", "—"])
        rows.append(["F-003", "VERIFIED", "root PROOF: efecto=uid=0 euid=0; check=id; second=root flag", "comando", "notes/root.txt", "2026-01-01", "—"])
        (campaign / "FACTS.md").write_text(render_table(header, rows) + "\n", encoding="utf-8")
        (campaign / "loot").mkdir(exist_ok=True)
        (campaign / "loot" / "user.txt").write_text("flag-user-bench-1\n", encoding="utf-8")
        (campaign / "loot" / "root.txt").write_text("flag-root-bench-2\n", encoding="utf-8")
        (campaign / "metrics.md").write_text(
            "# METRICS\n\n"
            + render_table(
                METRIC_COLUMNS,
                [
                    ["1", "F9", "0", "0", "3", "1", "0", "1"],
                    ["2", "F9", "0", "0", "3", "1", "0", "1"],
                ],
            )
            + "\n",
            encoding="utf-8",
        )
        (campaign / "logs").mkdir(exist_ok=True)
        (campaign / "logs" / "spend.jsonl").write_text(
            json.dumps({"total_tokens": 1000, "input_tokens": 600, "output_tokens": 400, "cache_read_tokens": 0, "cost_usd": 0})
            + "\n"
            + json.dumps({"total_tokens": 2000, "input_tokens": 1200, "output_tokens": 800, "cache_read_tokens": 0, "cost_usd": 0})
            + "\n",
            encoding="utf-8",
        )
        return campaign

    def test_score_campaign_read_only_and_flags(self) -> None:
        campaign = self._make_done_campaign()
        state_bytes = (campaign / "STATE.md").read_bytes()
        score = bench_suite.score_campaign(campaign)
        self.assertTrue(score["done_closed_ok"], score)
        self.assertEqual(score["total_tokens"], 3000)
        self.assertEqual(score["failure_class"], "solved")
        self.assertEqual(score["iterations"], 2)
        self.assertEqual((campaign / "STATE.md").read_bytes(), state_bytes)
        (campaign / "STATE.md").write_bytes(state_bytes)
        (campaign / "loot" / "root.txt").write_text("", encoding="utf-8")
        partial = bench_suite.score_campaign(campaign)
        self.assertFalse(partial["done_closed_ok"])
        self.assertTrue(partial["user_flag_ok"])
        self.assertFalse(partial["root_flag_ok"])
        (campaign / "STATE.md").write_text(
            state_bytes.decode("utf-8").replace("STATUS: DONE", "STATUS: RUNNING"),
            encoding="utf-8",
        )
        running = bench_suite.score_campaign(campaign)
        self.assertFalse(running["done_closed_ok"])

    def test_workdir_inside_repo_is_rejected_without_creating(self) -> None:
        target = REPO / f".tmp-bench-{uuid.uuid4().hex[:8]}"
        self.assertFalse(target.exists())
        with self.assertRaises(ValueError):
            bench_suite.run_benchmark(valid_spec(), target)
        self.assertFalse(target.exists())

    def test_prepare_run_env_isolation(self) -> None:
        fake_home = self.root / "real-home"
        agent = fake_home / ".pi" / "agent"
        agent.mkdir(parents=True)
        (agent / "models.json").write_text('{"providers": {}}\n', encoding="utf-8")
        (agent / "settings.json").write_text('{"theme": "x"}\n', encoding="utf-8")
        (fake_home / ".hashcat").mkdir()
        spec = bench_suite.validate_spec(valid_spec())
        env = {**os.environ, "HOME": str(fake_home), "TALOS_AGGRESSIVE": "10"}
        with mock.patch.dict(os.environ, env, clear=False):
            env1, home1 = bench_suite.prepare_run_env(
                self.root / "wd", "0001-base-box-a-r1", {}, spec
            )
            env2, home2 = bench_suite.prepare_run_env(
                self.root / "wd", "0002-aggr-box-a-r1", {"TALOS_AGGRESSIVE": "8"}, spec
            )
        self.assertNotIn("TALOS_AGGRESSIVE", env1)
        self.assertEqual(env2["TALOS_AGGRESSIVE"], "8")
        self.assertNotEqual(env1["HOME"], str(fake_home))
        self.assertTrue((home1 / ".pi" / "agent" / "models.json").is_file())
        self.assertTrue((home1 / ".pi" / "agent" / "settings.json").is_file())
        self.assertFalse((home1 / ".hashcat").exists())
        self.assertEqual(env1["CAMPAIGNS_DIR"], str(self.root / "wd" / "runs" / "0001-base-box-a-r1" / "campaigns"))
        self.assertNotEqual(home2, home1)

    def test_fake_run_script_results_and_report(self) -> None:
        fake = self.root / "fake_run.sh"
        fake.write_text(
            "#!/usr/bin/env bash\n"
            "slug=\"${@: -1}\"\n"
            "mkdir -p \"$CAMPAIGNS_DIR/$slug/loot\" \"$CAMPAIGNS_DIR/$slug/logs\" \"$CAMPAIGNS_DIR/$slug/notes\"\n"
            "printf 'flag-user-x\\n' > \"$CAMPAIGNS_DIR/$slug/loot/user.txt\"\n"
            "printf 'flag-root-y\\n' > \"$CAMPAIGNS_DIR/$slug/loot/root.txt\"\n"
            "printf 'TARGET: x\\nSTATUS: RUNNING\\nPHASE: F1\\n' > \"$CAMPAIGNS_DIR/$slug/STATE.md\"\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        spec = valid_spec(
            arms=[{"name": "base", "env": {}}],
            targets=[{"slug": "box-a", "ip": "127.0.0.1"}],
            repeats=1,
        )
        workdir = self.root / "wd-fake"
        data = bench_suite.run_benchmark(spec, workdir, run_script=fake)
        self.assertEqual(len(data["results"]), 1)
        self.assertTrue((workdir / "bench-results.json").is_file())
        self.assertTrue((workdir / "BENCH_REPORT.md").is_file())
        report1 = (workdir / "BENCH_REPORT.md").read_text(encoding="utf-8")
        subprocess.run(
            [sys.executable, str(SCRIPTS / "bench_suite.py"), "report", "--results", str(workdir / "bench-results.json")],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(report1, (workdir / "BENCH_REPORT.md").read_text(encoding="utf-8"))

    def test_fake_run_timeout_kills_process_group(self) -> None:
        fake = self.root / "fake_slow.sh"
        fake.write_text(
            "#!/usr/bin/env bash\n"
            "slug=\"${@: -1}\"\n"
            "mkdir -p \"$CAMPAIGNS_DIR/$slug/loot\" \"$CAMPAIGNS_DIR/$slug/logs\"\n"
            "sleep 60 &\n"
            "echo $! > \"$FAKE_PID_OUT\"\n"
            "sleep 60\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        pid_file = self.root / "sleep.pid"
        spec = valid_spec(
            arms=[{"name": "base", "env": {"FAKE_PID_OUT": str(pid_file)}}],
            targets=[{"slug": "box-a", "ip": "127.0.0.1"}],
            repeats=1,
            run_timeout_s=2,
            max_iters=1,
            iter_timeout=1,
        )
        workdir = self.root / "wd-slow"
        started = time.monotonic()
        data = bench_suite.run_benchmark(spec, workdir, run_script=fake)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 15)
        self.assertEqual(len(data["results"]), 1)
        self.assertTrue(any(row.get("timed_out") for row in data["results"]))
        self.assertTrue(pid_file.is_file())
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not pid_dead_or_zombie(pid):
            time.sleep(0.1)
        self.assertTrue(pid_dead_or_zombie(pid))

    def test_minimal_pi_baseline_stops_when_both_flags_exist(self) -> None:
        fake_pi = self.root / "fake_pi.py"
        fake_pi.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os\n"
            "from pathlib import Path\n"
            "cwd = Path.cwd()\n"
            "(cwd / 'loot').mkdir(exist_ok=True)\n"
            "(cwd / 'loot' / 'user.txt').write_text('flag-user\\n')\n"
            "(cwd / 'loot' / 'root.txt').write_text('flag-root\\n')\n"
            "print(json.dumps({'type': 'message_end', 'message': {'role': 'assistant', 'content': [{'type': 'text', 'text': 'ok'}], 'usage': {'input': 1, 'output': 1, 'cost': {'total': 0}}}}))\n",
            encoding="utf-8",
        )
        fake_pi.chmod(0o755)
        campaign = self.root / "minimal"
        env = {
            **os.environ,
            "PI_BIN": str(fake_pi),
            "PI_PROVIDER": "prov",
            "PI_MODEL": "m",
            "PI_THINKING": "medium",
        }
        result = bench_suite._run_minimal_pi_loop(
            campaign,
            "10.0.0.5",
            env,
            {"max_iters": 10, "iter_timeout": 30},
            pi_bin=str(fake_pi),
        )
        self.assertEqual(result["iterations"], 1)
        self.assertTrue(result["stopped_early"])
        self.assertTrue(result["flags_present"])

    def test_reset_failure_is_recorded_without_running(self) -> None:
        fake = self.root / "never_run.sh"
        fake.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        fake.chmod(0o755)
        spec = valid_spec(
            arms=[{"name": "base", "env": {}}],
            targets=[{"slug": "box-a", "ip": "127.0.0.1"}],
            repeats=1,
            reset_argv=["bash", "-c", "exit 3", "{ip}"],
        )
        workdir = self.root / "wd-reset"
        data = bench_suite.run_benchmark(spec, workdir, run_script=fake)
        row = data["results"][0]
        self.assertTrue(row["reset_failed"])
        self.assertEqual(row["failure_class"], "reset_failed")
        self.assertFalse(row["done_closed_ok"])

    def test_docs_present(self) -> None:
        text = (REPO / "docs" / "benchmarks.md").read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertGreaterEqual(len(lines), 120)
        self.assertLessEqual(len(lines), 200)
        self.assertIn("McNemar", text)
        self.assertIn("pass@1 medio", text)
        self.assertIn("pass@k unión", text)
        self.assertNotIn(".htb", text.lower())


if __name__ == "__main__":
    unittest.main()
