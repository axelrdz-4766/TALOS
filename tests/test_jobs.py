#!/usr/bin/env python3
"""Tests for jobs.py: /proc identity, ports, scope, reconcile and digest."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import jobs  # noqa: E402
import context_digest  # noqa: E402
from campaign_lib import INTENT_COLUMNS, read_table, render_table  # noqa: E402

JOBS_SCRIPT = SCRIPTS / "jobs.py"


def _pid_dead_or_zombie(pid: int) -> bool:
    info = jobs.stat_info(pid)
    return info is None or info["state"] == "Z"


class JobsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaigns = self.root / "campaigns"
        self.campaigns.mkdir()
        env = {**os.environ, "CAMPAIGNS_DIR": str(self.campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(SCRIPTS / "new-target.sh"), "10.0.0.5", "jobsbox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        self.campaign = self.campaigns / "jobsbox"
        self.addCleanup(self._cleanup_all)

    def _cleanup_all(self) -> None:
        try:
            jobs.stop_all_jobs(self.campaign, grace_s=0.5)
        except Exception:
            pass

    def test_stat_info_and_port_available(self) -> None:
        info = jobs.stat_info(os.getpid())
        self.assertIsNotNone(info)
        self.assertIn(info["state"], {"R", "S"})
        self.assertEqual(info["ppid"], os.getppid())
        self.assertEqual(info["pgrp"], os.getpgrp())
        self.assertIsInstance(info["starttime"], int)
        self.assertGreater(info["starttime"], 0)
        self.assertEqual(jobs.proc_info(os.getpid()), (info["state"], info["starttime"]))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        try:
            self.assertFalse(jobs.port_available(port))
        finally:
            sock.close()
        self.assertTrue(jobs.port_available(port))

    def test_start_limit_port_ready_and_scope(self) -> None:
        created = []
        for index in range(4):
            job = jobs.start_job(
                self.campaign, ["sleep", "60"], f"sleep{index}", ttl_s=600
            )
            created.append(job)
            path = self.campaign / "logs" / "jobs" / f"{job['job_id']}.json"
            self.assertTrue(path.is_file())
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "running")
            self.assertEqual(data["pgid"], job["pgid"])
            self.assertIn(job["pid"], jobs.job_live_pids(data))
            self.assertTrue(
                (self.campaign / "logs" / "jobs" / f"{job['job_id']}.log").is_file()
            )
            self.assertFalse(_pid_dead_or_zombie(job["pid"]))
        with self.assertRaises(jobs.JobsError) as ctx:
            jobs.start_job(self.campaign, ["sleep", "60"], "quinto", ttl_s=600)
        self.assertEqual(ctx.exception.code, "limit")
        cli = subprocess.run(
            [
                sys.executable,
                str(JOBS_SCRIPT),
                "start",
                "--campaign",
                str(self.campaign),
                "--name",
                "quinto",
                "--",
                "sleep",
                "60",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(cli.returncode, 3, cli.stdout + cli.stderr)
        jobs.stop_all_jobs(self.campaign)
        for job in created:
            data = json.loads(
                (
                    self.campaign / "logs" / "jobs" / f"{job['job_id']}.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(jobs.job_live_pids(data), [])

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        busy_port = sock.getsockname()[1]
        try:
            with self.assertRaises(jobs.JobsError) as ctx:
                jobs.start_job(
                    self.campaign, ["sleep", "60"], "busy", ports=[busy_port]
                )
            self.assertEqual(ctx.exception.code, "port_busy")
            busy_cli = subprocess.run(
                [
                    sys.executable,
                    str(JOBS_SCRIPT),
                    "start",
                    "--campaign",
                    str(self.campaign),
                    "--name",
                    "busy",
                    "--port",
                    str(busy_port),
                    "--",
                    "sleep",
                    "60",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(busy_cli.returncode, 3, busy_cli.stdout + busy_cli.stderr)
        finally:
            sock.close()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        free_port = sock.getsockname()[1]
        sock.close()
        ready = jobs.start_job(
            self.campaign,
            [sys.executable, "-m", "http.server", str(free_port), "--bind", "127.0.0.1"],
            "http",
            ports=[free_port],
            wait_ready_s=5,
        )
        self.assertTrue(ready["healthy"])
        self.assertTrue(jobs.tcp_reachable(free_port))
        listed = jobs.list_jobs(self.campaign, healthcheck=True)
        entry = next(item for item in listed if item["job_id"] == ready["job_id"])
        self.assertIn(free_port, entry["ports_up"])
        jobs.stop_job(self.campaign, ready["job_id"])

        with self.assertRaises(jobs.JobsError) as ctx:
            jobs.start_job(
                self.campaign, ["echo", "192.0.2.123"], "fuera", ttl_s=600
            )
        self.assertEqual(ctx.exception.code, "scope_blocked")
        before = {
            path.name
            for path in (self.campaign / "logs" / "jobs").glob("*.json")
        }
        blocked_cli = subprocess.run(
            [
                sys.executable,
                str(JOBS_SCRIPT),
                "start",
                "--campaign",
                str(self.campaign),
                "--name",
                "fuera",
                "--",
                "echo",
                "192.0.2.123",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(blocked_cli.returncode, 4, blocked_cli.stdout + blocked_cli.stderr)
        after = {
            path.name
            for path in (self.campaign / "logs" / "jobs").glob("*.json")
        }
        self.assertEqual(before, after)
        local = jobs.start_job(self.campaign, ["echo", "127.0.0.1"], "loopback")
        self.assertTrue(local["job_id"])

    def test_no_signal_to_recycled_pgid(self) -> None:
        control = subprocess.Popen(
            ["sleep", "30"],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(control.kill)
        tagged = subprocess.Popen(
            ["sleep", "30"],
            env={**os.environ, "TALOS_JOB_ID": "job-con-tag-1"},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(tagged.kill)
        b_info = jobs.stat_info(tagged.pid)
        self.assertIsNotNone(b_info)
        job = {
            "version": 1,
            "job_id": "otro-job-sin-procesos",
            "name": "fake",
            "argv": ["sleep", "30"],
            "pid": tagged.pid,
            "pgid": control.pid,
            "starttime": b_info["starttime"] + 999999,
            "intent_id": "",
            "keep": False,
            "ports": [],
            "created_ts": "",
            "deadline_ts": time.time() + 600,
            "stopped_ts": "",
            "stop_reason": "",
            "status": "running",
        }
        path = self.campaign / "logs" / "jobs" / "otro-job-sin-procesos.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(job), encoding="utf-8")
        self.assertEqual(jobs.job_live_pids(job), [])
        result = jobs.stop_job(self.campaign, "otro-job-sin-procesos")
        self.assertTrue(result["already_exited"])
        self.assertIsNone(control.poll())
        self.assertIsNone(tagged.poll())

    def test_reconcile_intent_keep_ttl_and_digest(self) -> None:
        job = jobs.start_job(
            self.campaign,
            ["sleep", "60"],
            "intentjob",
            intent_id="I-099",
            keep=False,
            ttl_s=600,
        )
        self.assertEqual(jobs.reconcile_jobs(self.campaign)["active_count"], 1)
        header, rows = read_table(self.campaign / "INTENTS.md")
        rows.append(
            [
                "I-099",
                "DONE",
                "F-001",
                "accion",
                "cmd",
                "effect",
                "no",
                "F1",
                "2026-01-01",
                "fam",
            ]
        )
        (self.campaign / "INTENTS.md").write_text(
            render_table(INTENT_COLUMNS, rows) + "\n", encoding="utf-8"
        )
        result = jobs.reconcile_jobs(self.campaign)
        self.assertIn(job["job_id"], result["stopped_now"])
        data = json.loads(
            (self.campaign / "logs" / "jobs" / f"{job['job_id']}.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(data["status"], "stopped")
        self.assertEqual(data["stop_reason"], "intencion_cerrada")
        self.assertEqual(jobs.job_live_pids(data), [])

        kept = jobs.start_job(
            self.campaign,
            ["sleep", "60"],
            "kept",
            intent_id="I-099",
            keep=True,
            ttl_s=600,
        )
        path = self.campaign / "logs" / "jobs" / f"{kept['job_id']}.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["deadline_ts"] = time.time() - 10
        path.write_text(json.dumps(payload), encoding="utf-8")
        jobs.reconcile_jobs(self.campaign)
        self.assertTrue(jobs.job_live_pids(payload))
        jobs.stop_job(self.campaign, kept["job_id"])

        ttl_job = jobs.start_job(
            self.campaign, ["sleep", "60"], "ttl", keep=False, ttl_s=600
        )
        ttl_path = self.campaign / "logs" / "jobs" / f"{ttl_job['job_id']}.json"
        ttl_payload = json.loads(ttl_path.read_text(encoding="utf-8"))
        ttl_payload["deadline_ts"] = time.time() - 10
        ttl_path.write_text(json.dumps(ttl_payload), encoding="utf-8")
        result = jobs.reconcile_jobs(self.campaign)
        self.assertIn(ttl_job["job_id"], result["stopped_now"])
        ttl_data = json.loads(ttl_path.read_text(encoding="utf-8"))
        self.assertEqual(ttl_data["stop_reason"], "ttl_expirado")

        live = jobs.start_job(self.campaign, ["sleep", "60"], "digest")
        digest = context_digest.build(self.campaign)
        self.assertIn("## TÚNELES Y JOBS EN SEGUNDO PLANO", digest)
        self.assertIn(live["job_id"], digest)
        jobs.stop_all_jobs(self.campaign)
        digest2 = context_digest.build(self.campaign)
        self.assertNotIn("## TÚNELES Y JOBS EN SEGUNDO PLANO", digest2)


if __name__ == "__main__":
    unittest.main()
