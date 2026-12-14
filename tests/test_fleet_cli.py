"""Verified native capture fixtures through the private fleet CLI."""
import json
import subprocess
import sys
import unittest

import test_capture_index as fixture
from make_demo import AS_OF, HOST_1, REGION, target


class FleetCliTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.CaptureIndexTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.output = self.root / "fleet.json"
        self.context = self.root / "context.json"

    def cli(self):
        return subprocess.run(
            [sys.executable, "-BS", "-m", "contrib.fleet_rollup", "--index", self.fixture.index,
             "--context", self.context, "--group-by", "team", "--output", self.output,
             "--as-of", AS_OF.isoformat()], cwd=fixture.ROOT, capture_output=True, text=True, timeout=10,
        )

    def test_verified_two_accounts_compare_only_exact_same_candidate(self):
        members, configs = [], []
        for prefix, account, env in (
            ("a", fixture.ACCOUNT, "nonprod"), ("b", fixture.SECOND, "prod"),
        ):
            row = fixture.row(1, account=account, manager="PYTHON",
                              path="/usr/local/lib/python3.12/site-packages/demo_lib-1.2.3.dist-info/METADATA")
            members.append(self.fixture.capture(prefix, [[row]], account=account))
            workload = dict(target(HOST_1, "sample-host", owner="sample-team", env=env), account=account)
            filename = prefix + "-workloads.json"
            digest = self.fixture.write(self.root / filename, {"workloads": [workload]})
            configs.append({"account": account, "region": REGION,
                            "workloads": {"file": filename, "sha256": digest},
                            "team_by_owner": {"sample-team": "example-ops"}})
        self.fixture.plan(*members)
        self.fixture.write(self.context, {"format": "patch-raccoon/fleet-context/v1", "scopes": configs})
        completed = self.cli()
        self.assertEqual((completed.returncode, completed.stdout, completed.stderr), (0, "", ""))
        report = json.loads(self.output.read_text())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(report["verified_ranked_counts"]["findings"], 2)
        self.assertIsNone(report["verified_ranked_counts"]["known_exploited"])
        self.assertEqual(report["verified_ranked_counts"]["kev_unknown"], 2)
        self.assertEqual([(r["team"], r["findings"]) for r in report["groups"]], [("example-ops", 2)])
        compared, = report["environment_comparisons"]
        self.assertEqual([e["environment"] for e in compared["environments"]], ["nonprod", "prod"])
        # An edited workload receipt must neither reassign ownership nor claim coverage.
        self.output.unlink()
        (self.root / "b-workloads.json").write_text("{}")
        partial = self.cli()
        self.assertEqual(partial.returncode, 3)
        result = json.loads(self.output.read_text())
        self.assertEqual(result["verified_ranked_counts"]["findings"], 1)
        self.assertEqual(result["environment_comparisons"], [])
        self.assertFalse(result["all_requested_scopes_complete"])

        # Matching bytes do not make wrong-account inventory authoritative.
        self.output.unlink()
        wrong = dict(target(HOST_1, "foreign-owner", env="prod"), account=fixture.ACCOUNT)
        configs[1]["workloads"]["sha256"] = self.fixture.write(self.root / "b-workloads.json",
                                                             {"workloads":[wrong]})
        self.fixture.write(self.context, {"format": "patch-raccoon/fleet-context/v1", "scopes":configs})
        self.assertEqual(self.cli().returncode, 3)
        foreign = json.loads(self.output.read_text())
        self.assertEqual(foreign["verified_ranked_counts"]["findings"], 1)
        self.assertEqual(foreign["environment_comparisons"], [])
