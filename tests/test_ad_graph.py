#!/usr/bin/env python3
"""Tests for offline AD graph analysis and hypothesis generation."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import ad_graph  # noqa: E402
from campaign_lib import read_table  # noqa: E402


def _sid(rid: int) -> str:
    return f"S-1-5-21-1000-2000-3000-{rid}"


class AdGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.collect = self.root / "collect"
        self.collect.mkdir()
        self.sids = {
            name: _sid(rid)
            for name, rid in {
                "domain": 0, "da": 512, "alice": 1101, "bob": 1102,
                "helper": 1201, "g1": 1202, "g2": 1203, "loop": 1204,
                "direct": 1205, "comp1": 1301, "comp2": 1302,
            }.items()
        }

        def user(item_id, name):
            return {
                "ObjectIdentifier": self.sids[item_id],
                "Properties": {"name": name, "samaccountname": name.split("@")[0]},
                "meta": {"type": "users"},
            }

        def group(item_id, name, members):
            return {
                "ObjectIdentifier": self.sids[item_id],
                "Properties": {"name": name},
                "Members": [{"ObjectIdentifier": self.sids[m]} for m in members],
                "meta": {"type": "groups"},
            }

        def computer(item_id, name, local_admins):
            return {
                "ObjectIdentifier": self.sids[item_id],
                "Properties": {"name": name},
                "LocalAdmins": local_admins,
                "meta": {"type": "computers"},
            }

        groups = {
            "data": [
                group("g1", "GROUP1@CORP.TEST", ["alice"]),
                group("g2", "GROUP2@CORP.TEST", ["g1", "loop"]),
                group("helper", "HELPER@CORP.TEST", ["bob"]),
                {
                    "ObjectIdentifier": self.sids["da"],
                    "Properties": {"name": "DOMAIN ADMINS@CORP.TEST"},
                    "Members": [{"ObjectIdentifier": self.sids["direct"]}],
                    "Aces": [
                        {
                            "RightName": "WriteDacl",
                            "PrincipalSID": self.sids["g1"],
                            "IsInherited": False,
                        }
                    ],
                    "meta": {"type": "groups"},
                },
                {
                    "ObjectIdentifier": self.sids["da"],
                    "Properties": {"name": "DOMAIN ADMINS@CORP.TEST"},
                    "Members": [],
                    "Aces": [
                        {
                            "RightName": "WriteDacl",
                            "PrincipalSID": self.sids["helper"],
                            "IsInherited": False,
                        },
                        {
                            "RightName": "GenericAll",
                            "PrincipalSID": self.sids["alice"],
                            "IsInherited": True,
                        },
                    ],
                    "meta": {"type": "groups"},
                },
                {
                    "ObjectIdentifier": self.sids["loop"],
                    "Properties": {"name": "LOOPG@CORP.TEST"},
                    "Members": [{"ObjectIdentifier": self.sids["g2"]}],
                },
            ]
        }
        users = {
            "data": [
                user("alice", "ALICE@CORP.TEST"),
                user("bob", "BOB@CORP.TEST"),
                user("direct", "DIRECTADMIN@CORP.TEST"),
            ]
        }
        computers = {
            "data": [
                computer(
                    "comp1", "HOST1.CORP.TEST",
                    {"Collected": False, "Results": []},
                ),
                computer(
                    "comp2", "HOST2.CORP.TEST",
                    [{"ObjectIdentifier": self.sids["alice"]}],
                ),
            ]
        }
        (self.collect / "20261226_groups.json").write_text(json.dumps(groups), encoding="utf-8")
        (self.collect / "20261226_users.json").write_text(json.dumps(users), encoding="utf-8")
        (self.collect / "20261226_computers.json").write_text(json.dumps(computers), encoding="utf-8")
        (self.collect / "extra_groups.json").write_text(
            json.dumps(
                {
                    "ObjectIdentifier": self.sids["g2"],
                    "Properties": {"name": "GROUP2@CORP.TEST"},
                    "Members": [{"ObjectIdentifier": self.sids["alice"]}],
                }
            ),
            encoding="utf-8",
        )
        (self.collect / "corrupt.json").write_text("{no json", encoding="utf-8")

    def test_load_edges_paths_coverage_and_cycle(self) -> None:
        loaded = ad_graph.load_collect(self.collect)
        self.assertEqual(loaded["skipped_files"], 1)
        self.assertIn(
            self.sids["g1"], loaded["nodes"]
        )
        nodes = loaded["nodes"]
        edges, coverage = ad_graph.build_edges(nodes)
        self.assertEqual(coverage["computers_total"], 2)
        self.assertEqual(coverage["local_admins_collected"], 1)
        self.assertEqual(coverage["local_admins_missing"], 1)
        admin_edges = [edge for edge in edges if edge["kind"] == "AdminTo"]
        self.assertEqual(len(admin_edges), 1)
        self.assertEqual(admin_edges[0]["src"], self.sids["alice"])
        self.assertEqual(admin_edges[0]["dst"], self.sids["comp2"])
        acl_edges = [edge for edge in edges if edge["kind"] == "WriteDacl"]
        self.assertEqual(len(acl_edges), 2)
        result = ad_graph.find_paths(nodes, edges, target="domain admins")
        self.assertTrue(result["ok"], result)
        self.assertGreaterEqual(result["direct_membership_count"], 1)
        self.assertTrue(result["routes"])
        self.assertFalse(
            any(
                route["hops"] == 1 and route["steps"][0]["kind"] == "MemberOf"
                for route in result["routes"]
            )
        )
        bob_routes = [
            route for route in result["routes"]
            if route["steps"][0]["from_name"] == "BOB@CORP.TEST"
        ]
        self.assertTrue(bob_routes)
        route = bob_routes[0]
        self.assertEqual(route["hops"], 2)
        self.assertTrue(route["requires_approval"])
        kinds = [step["kind"] for step in route["steps"]]
        self.assertIn("WriteDacl", kinds)
        self.assertTrue(
            any(step["kind"] == "WriteDacl" and step["write"] for step in route["steps"])
        )
        self.assertEqual(ad_graph.norm_id({"ObjectIdentifier": self.sids["bob"]}), self.sids["bob"])
        self.assertEqual(
            ad_graph.norm_id(self.sids["bob"]), self.sids["bob"]
        )

    def test_to_hypotheses_cli_idempotent_and_valid(self) -> None:
        campaigns = self.root / "campaigns"
        campaigns.mkdir()
        env = {**os.environ, "CAMPAIGNS_DIR": str(campaigns), "NO_COLOR": "1"}
        created = subprocess.run(
            ["bash", str(SCRIPTS / "new-target.sh"), "10.0.0.5", "adbox"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        campaign = campaigns / "adbox"
        before_ints = read_table(campaign / "INTENTS.md")[1]
        open_before = sum(1 for row in before_ints if row[1] == "OPEN")
        first = subprocess.run(
            [
                sys.executable, str(SCRIPTS / "ad_graph.py"), "to-hypotheses",
                "--dir", str(self.collect), "--campaign", str(campaign),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
        outcome = json.loads(first.stdout)
        self.assertTrue(outcome["ok"])
        self.assertGreaterEqual(outcome["added_hypotheses"], 1)
        validate = subprocess.run(
            [sys.executable, str(SCRIPTS / "validate.py"), str(campaign)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(validate.returncode, 0, validate.stdout + validate.stderr)
        header, hyps = read_table(campaign / "HYPOTHESES.md")
        self.assertTrue(hyps)
        self.assertTrue(any(row[6] == "NUEVA" for row in hyps))
        self.assertTrue(any("Ruta AD" in row[3] for row in hyps))
        self.assertTrue(
            any("aprobación" in row[3].lower() or "aprobación" in row[4].lower() for row in hyps)
        )
        after_ints = read_table(campaign / "INTENTS.md")[1]
        open_after = sum(1 for row in after_ints if row[1] == "OPEN")
        self.assertEqual(open_before, open_after)
        second = subprocess.run(
            [
                sys.executable, str(SCRIPTS / "ad_graph.py"), "to-hypotheses",
                "--dir", str(self.collect), "--campaign", str(campaign),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        second_out = json.loads(second.stdout)
        self.assertEqual(second_out["added_hypotheses"], 0)
        self.assertGreaterEqual(second_out["skipped_existing"], 1)


if __name__ == "__main__":
    unittest.main()
