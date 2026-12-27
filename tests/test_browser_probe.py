#!/usr/bin/env python3
"""Tests for browser_probe.py and the Playwright worker checks (no browser)."""
from __future__ import annotations

import importlib.util
import json
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
PROBE = SCRIPTS / "browser_probe.py"
WORKER = SCRIPTS / "_browser_pw_impl.py"
sys.path.insert(0, str(SCRIPTS))
from browser_probe import find_browser_python  # noqa: E402

FAKE_WORKER = r"""#!{python}
import json
import os
import subprocess
import sys
import time
from pathlib import Path

spec = json.loads(Path(sys.argv[-1]).read_text(encoding="utf-8"))
out = Path(spec["out_dir"])
out.mkdir(parents=True, exist_ok=True)
log = os.environ.get("FAKE_WORKER_LOG")
if log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(spec) + "\n")
sleep_s = float(os.environ.get("FAKE_WORKER_SLEEP", "0") or 0)
if sleep_s > 0:
    child = subprocess.Popen(["sleep", "60"], start_new_session=True)
    pid_file = os.environ.get("FAKE_CHILD_PID_FILE")
    if pid_file:
        Path(pid_file).write_text(str(child.pid), encoding="utf-8")
    time.sleep(60)
if spec["mode"] == "map":
    (out / "screenshot.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    (out / "dom.html").write_text("<html>fake map</html>", encoding="utf-8")
    links = [f"http://127.0.0.1:1/internal-{i}-" + "x" * 200 for i in range(60)]
    result = {
        "ok": True,
        "mode": "map",
        "title": "Fake",
        "final_url": spec["url"],
        "internal_links": links,
        "external_links_count": 2,
        "forms": [
            {
                "action": "http://127.0.0.1:1/form",
                "method": "POST",
                "fields": [{"name": "user", "type": "text"}],
            }
        ],
        "scripts": [],
        "xhr_endpoints": ["http://127.0.0.1:1/api"],
        "screenshot": str(out / "screenshot.png"),
        "dom_path": str(out / "dom.html"),
        "nav_error": None,
    }
else:
    (out / "screenshot.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    (out / "dom.html").write_text("<html>fake xss</html>", encoding="utf-8")
    result = {
        "ok": True,
        "mode": "xss",
        "executed": True,
        "channel": "dialog",
        "status": 200,
        "variant_index": 0,
        "url_tested": spec["url"],
        "param": spec["param"],
        "method": spec["method"],
        "nonce_sha256": "abc123",
        "screenshot": str(out / "screenshot.png"),
        "dom_path": str(out / "dom.html"),
        "proof_type": "browser_js_execution",
    }
    (out / "xss-evidence.json").write_text(
        json.dumps(result), encoding="utf-8"
    )
(out / "worker-result.json").write_text(json.dumps(result), encoding="utf-8")
""".replace("{python}", sys.executable)


def make_campaign(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "TARGET.md").write_text(
        "- IP: 127.0.0.1\n- ALLOWED_IPS: 127.0.0.1\n", encoding="utf-8"
    )
    return root


class BrowserProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = make_campaign(self.root / "box")
        self.fake_worker = self.root / "fake_worker.py"
        self.fake_worker.write_text(FAKE_WORKER, encoding="utf-8")
        self.fake_worker.chmod(0o755)
        self.log_file = self.root / "worker-log.jsonl"
        self.env = {
            **os.environ,
            "TALOS_BROWSER_PYTHON": str(self.fake_worker),
            "FAKE_WORKER_LOG": str(self.log_file),
        }

    def test_compile_and_no_playwright_import_in_parent(self) -> None:
        py_compile.compile(str(PROBE), doraise=True)
        py_compile.compile(str(WORKER), doraise=True)
        source = PROBE.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"^\s*(?:from|import)\s+playwright", source, re.M)
        )
        impl = WORKER.read_text(encoding="utf-8")
        self.assertNotIn("import playwright", impl.split("def main(")[0])

    def test_host_allowed_pure_logic(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "browser_impl_test", WORKER
        )
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        allowed = ["allowed.test"]
        cidrs = ["127.0.0.1/32"]
        self.assertTrue(module.host_allowed("http://127.0.0.1/a", allowed, cidrs))
        self.assertFalse(module.host_allowed("http://192.0.2.99/", allowed, cidrs))
        self.assertTrue(module.host_allowed("https://allowed.test/x", allowed, cidrs))
        self.assertFalse(module.host_allowed("https://evil.test/", allowed, cidrs))
        self.assertFalse(module.host_allowed("file:///etc/passwd", allowed, cidrs))
        self.assertTrue(module.host_allowed("about:blank", allowed, cidrs))
        self.assertTrue(module.host_allowed("data:text/html,x", allowed, cidrs))

    def test_find_browser_python_fallback_venv(self) -> None:
        home = self.root / "home"
        venv = home / ".local" / "share" / "talos" / "venvs" / "browser"
        python_path = venv / "bin" / "python"
        python_path.parent.mkdir(parents=True)
        python_path.write_text("#!/bin/sh\n", encoding="utf-8")
        (venv / "lib" / "python3.11" / "site-packages" / "playwright").mkdir(
            parents=True
        )
        found = find_browser_python(
            {
                "HOME": str(home),
                "TALOS_TOOLS_HOME": str(home / ".local" / "share" / "talos"),
            }
        )
        self.assertEqual(found, str(python_path))
        self.assertIsNone(find_browser_python({"HOME": str(self.root / "empty")}))

    def test_map_cli_concise_and_result_json(self) -> None:
        out_dir = self.root / "map-out"
        proc = subprocess.run(
            [
                sys.executable,
                str(PROBE),
                "map",
                "--campaign",
                str(self.campaign),
                "--url",
                "http://127.0.0.1:1/",
                "--out-dir",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        output = json.loads(proc.stdout)
        self.assertTrue(output["ok"])
        self.assertEqual(output["mode"], "map")
        self.assertLessEqual(len(output["internal_links"]), 40)
        for link in output["internal_links"]:
            self.assertLessEqual(len(link), 120)
        self.assertLess(len(proc.stdout.encode("utf-8")), 12000)
        result = json.loads((out_dir / "result.json").read_text(encoding="utf-8"))
        self.assertEqual(len(result["internal_links"]), 60)
        self.assertIn("screenshot_sha256", result)
        self.assertIn("dom_sha256", result)

    def test_xss_cli_concise_and_worker_spec(self) -> None:
        out_dir = self.root / "xss-out"
        proc = subprocess.run(
            [
                sys.executable,
                str(PROBE),
                "xss-probe",
                "--campaign",
                str(self.campaign),
                "--url",
                "http://127.0.0.1:1/",
                "--param",
                "q",
                "--method",
                "GET",
                "--out-dir",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        output = json.loads(proc.stdout)
        self.assertTrue(output["executed"])
        self.assertEqual(output["channel"], "dialog")
        self.assertEqual(output["status"], 200)
        self.assertIn("evidence_json", output)
        specs = [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
        ]
        self.assertTrue(specs)
        self.assertEqual(specs[-1]["mode"], "xss")
        self.assertEqual(specs[-1]["param"], "q")
        self.assertNotIn("nonce", specs[-1])
        self.assertTrue((out_dir / "xss-evidence.json").is_file())
        self.assertTrue((out_dir / "result.json").is_file())

    def test_scope_blocked_exit_3_without_worker(self) -> None:
        log = self.root / "scope-log.jsonl"
        env = {**self.env, "FAKE_WORKER_LOG": str(log)}
        proc = subprocess.run(
            [
                sys.executable,
                str(PROBE),
                "map",
                "--campaign",
                str(self.campaign),
                "--url",
                "http://192.0.2.50/",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 3, proc.stderr)
        output = json.loads(proc.stdout)
        self.assertFalse(output["ok"])
        self.assertTrue(output["error"].startswith("scope_blocked:"))
        self.assertFalse(log.exists())

    def test_missing_tool_exit_4(self) -> None:
        env = {**os.environ}
        env.pop("TALOS_BROWSER_PYTHON", None)
        env["TALOS_TOOLS_HOME"] = str(self.root / "empty-tools")
        env["HOME"] = str(self.root / "empty-home")
        proc = subprocess.run(
            [
                sys.executable,
                str(PROBE),
                "map",
                "--campaign",
                str(self.campaign),
                "--url",
                "http://127.0.0.1:1/",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 4, proc.stderr)
        output = json.loads(proc.stdout)
        self.assertEqual(output["error"], "missing_tool")
        self.assertIn("install-tools.sh", output["install_hint"])

    def test_timeout_kills_worker_and_tagged_child(self) -> None:
        pid_file = self.root / "child.pid"
        env = {
            **self.env,
            "FAKE_WORKER_SLEEP": "1",
            "FAKE_CHILD_PID_FILE": str(pid_file),
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(PROBE),
                "map",
                "--campaign",
                str(self.campaign),
                "--url",
                "http://127.0.0.1:1/",
                "--timeout-ms",
                "1000",
                "--hard-timeout-s",
                "1.5",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 5, proc.stderr)
        output = json.loads(proc.stdout)
        self.assertEqual(output["error"], "browser_timeout")
        self.assertTrue(pid_file.exists(), "el worker fake no llegó a lanzar el hijo")
        pid = int(pid_file.read_text(encoding="utf-8"))
        deadline = time.monotonic() + 4
        gone = False
        while time.monotonic() < deadline:
            stat_path = Path(f"/proc/{pid}/stat")
            if not stat_path.exists():
                gone = True
                break
            try:
                text = stat_path.read_text(encoding="utf-8")
                state = text.rsplit(")", 1)[1].strip().split()[0]
                if state == "Z":
                    gone = True
                    break
            except (OSError, IndexError):
                pass
            time.sleep(0.1)
        self.assertTrue(gone, f"el hijo sleep {pid} sigue vivo")

    def test_env_docs_mention_browser_python(self) -> None:
        example = (REPO / "config" / "harness.env.example").read_text(
            encoding="utf-8"
        )
        self.assertIn("TALOS_BROWSER_PYTHON", example)
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        self.assertIn("browser_probe.py", readme)


if __name__ == "__main__":
    unittest.main()
