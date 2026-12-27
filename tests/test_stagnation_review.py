#!/usr/bin/env python3
"""Tests for pi_invocation and stagnation_review (fake Pi, no LLM)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from campaign_lib import (  # noqa: E402
    DEADEND_COLUMNS,
    FACT_COLUMNS,
    INTENT_COLUMNS,
    METRIC_COLUMNS,
    render_table,
)
from pi_invocation import build_pi_argv  # noqa: E402
from stagnation_review import (  # noqa: E402
    STUCK_PLANNER,
    run_review,
    should_trigger,
    take_swap,
)


def make_campaign(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "FACTS.md").write_text(
        "# FACTS\n\n"
        + render_table(
            FACT_COLUMNS,
            [["F-001", "VERIFIED", "target", "—", "TARGET.md", "2026-01-01", "—"]],
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "INTENTS.md").write_text(
        "# INTENTS\n\n" + render_table(INTENT_COLUMNS, []) + "\n", encoding="utf-8"
    )
    (root / "DEADENDS.md").write_text(
        "# DEADENDS\n\n" + render_table(DEADEND_COLUMNS, []) + "\n",
        encoding="utf-8",
    )
    (root / "metrics.md").write_text(
        "# METRICS\n\n" + render_table(METRIC_COLUMNS, []) + "\n",
        encoding="utf-8",
    )
    (root / "TARGET.md").write_text("- IP: 10.0.0.5\n", encoding="utf-8")
    (root / "STATE.md").write_text(
        "TARGET: 10.0.0.5\nSCHEMA: 3\nPHASE: F2\nAUTONOMY: low\nSTATUS: RUNNING\n",
        encoding="utf-8",
    )
    (root / "logs").mkdir(exist_ok=True)


FAKE_PI = r"""#!/usr/bin/env python3
import json
import os
import sys

if os.environ.get("FAKE_REVIEW_FAIL") == "1":
    print(json.dumps({
        "type": "message_end",
        "message": {
            "role": "assistant",
            "stopReason": "error",
            "errorMessage": "boom",
            "content": [],
            "usage": {"input": 1, "output": 1, "cost": {"total": 0}},
        },
    }))
    sys.exit(1)
text = (
    "# REVISION DE ESTANCAMIENTO\n\n"
    "## Supuestos que pueden estar mal\n- supuesto falso\n\n"
    "## Alternativa A\n- Fuentes: F-001\n\n## Alternativa B\n- Fuentes: F-001\n"
)
print(json.dumps({
    "type": "message_end",
    "message": {
        "role": "assistant",
        "content": [{"type": "text", "text": text}],
        "usage": {"input": 8, "output": 12, "cost": {"total": 0}},
    },
}))
"""


class StagnationReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.campaign = self.root / "box"
        make_campaign(self.campaign)
        self.fake_pi = self.root / "fake-pi"
        self.fake_pi.write_text(FAKE_PI, encoding="utf-8")
        self.fake_pi.chmod(0o755)

    def test_build_pi_argv_exact_order(self) -> None:
        argv = build_pi_argv(
            "prov", "model-x", "medium", "SYSTEM TEXT", tools="read"
        )
        self.assertEqual(argv[:8], [
            "pi", "--mode", "json", "--no-session",
            "--no-context-files", "--no-extensions", "--no-mcp", "--no-skills",
        ])
        self.assertIn("--extension", argv)
        self.assertEqual(argv[argv.index("--tools") + 1], "read")
        self.assertEqual(argv[argv.index("--provider") + 1], "prov")
        self.assertEqual(argv[argv.index("--model") + 1], "model-x")
        self.assertEqual(argv[argv.index("--thinking") + 1], "medium")
        self.assertEqual(argv[argv.index("--system-prompt") + 1], "SYSTEM TEXT")
        self.assertTrue(argv[argv.index("--extension") + 1].endswith("bash-guard.ts"))

    def test_should_trigger_rules(self) -> None:
        progress = self.campaign / "logs" / "progress.json"
        state_file = self.campaign / "logs" / "stagnation-review-state.json"
        self.assertEqual(
            should_trigger(self.campaign, 2, after=2, cooldown=2),
            (False, "sin_progress"),
        )
        progress.write_text(
            json.dumps({"productive_streak": 2}), encoding="utf-8"
        )
        self.assertFalse(
            should_trigger(self.campaign, 1, after=2, cooldown=2)[0]
        )
        self.assertEqual(
            should_trigger(self.campaign, 2, after=2, cooldown=2), (True, "ok")
        )
        state_file.write_text(json.dumps({"last_iter": 2}), encoding="utf-8")
        self.assertEqual(
            should_trigger(self.campaign, 3, after=2, cooldown=2),
            (False, "cooldown_revision"),
        )
        self.assertEqual(
            should_trigger(self.campaign, 4, after=2, cooldown=2), (True, "ok")
        )
        state = (self.campaign / "STATE.md").read_text(encoding="utf-8")
        (self.campaign / "STATE.md").write_text(
            state.replace("STATUS: RUNNING", "STATUS: DONE"), encoding="utf-8"
        )
        self.assertFalse(
            should_trigger(self.campaign, 5, after=2, cooldown=2)[0]
        )

    def test_run_review_success_spend_and_swap(self) -> None:
        env = {
            **os.environ,
            "PI_BIN": str(self.fake_pi),
            "PI_PROVIDER": "prov",
            "PI_THINKING": "medium",
            "TALOS_STAGNATION_SWAP": "1",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            result = run_review(
                self.campaign, 2, model="strong-model", provider="prov"
            )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["provider"], "prov")
        review = self.campaign / "logs" / "STAGNATION_REVIEW.md"
        self.assertTrue(review.is_file())
        text = review.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("<!-- iter: 2 -->"))
        self.assertIn("# REVISION DE ESTANCAMIENTO", text)
        swap = self.campaign / "logs" / "stagnation-next-model.json"
        self.assertTrue(swap.is_file())
        self.assertEqual(take_swap(self.campaign), ("prov", "strong-model"))
        self.assertFalse(swap.exists())
        spend = [
            json.loads(line)
            for line in (self.campaign / "logs" / "spend.jsonl").read_text(
                encoding="utf-8"
            ).splitlines()
        ]
        self.assertTrue(
            any(item.get("role") == "stagnation_review" for item in spend), spend
        )
        state = json.loads(
            (
                self.campaign / "logs" / "stagnation-review-state.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(state["last_iter"], 2)
        self.assertEqual(state["total_reviews"], 1)
        self.assertEqual(len(state["history"]), 1)

    def test_run_review_failure_no_review_no_swap(self) -> None:
        env = {
            **os.environ,
            "PI_BIN": str(self.fake_pi),
            "PI_PROVIDER": "prov",
            "TALOS_STAGNATION_SWAP": "1",
            "FAKE_REVIEW_FAIL": "1",
        }
        review = self.campaign / "logs" / "STAGNATION_REVIEW.md"
        review.write_text("vieja review\n", encoding="utf-8")
        with mock.patch.dict(os.environ, env, clear=False):
            result = run_review(
                self.campaign, 3, model="strong-model", provider="prov"
            )
        self.assertFalse(result["ok"])
        self.assertFalse(review.exists())
        self.assertFalse(
            (self.campaign / "logs" / "stagnation-next-model.json").exists()
        )
        state = json.loads(
            (
                self.campaign / "logs" / "stagnation-review-state.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(state["last_iter"], 3)
        self.assertEqual(state["total_reviews"], 1)

    def test_stuck_planner_required_sections(self) -> None:
        text = STUCK_PLANNER.read_text(encoding="utf-8")
        for token in (
            "# REVISION DE ESTANCAMIENTO",
            "## Supuestos que pueden estar mal",
            "## Alternativa A",
            "## Alternativa B",
            "Fuentes:",
            "Invariante esperado:",
            "Accion de prueba:",
            "Control negativo:",
            "Criterio de cierre:",
        ):
            self.assertIn(token, text)
        self.assertLessEqual(len(text), 3500)


if __name__ == "__main__":
    unittest.main()
