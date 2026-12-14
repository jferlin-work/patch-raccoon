"""Fictional image patches: brief presentation is not version resolution."""
import csv
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ARCHIVE, AS_OF, ECR, HOST_1, STALE, WEB, cve, finding, target
from patchqueue.gate import run_gate
from patchqueue.output import brief, brief_card_sets
from test_brief import cli


class BriefVersionsTests(unittest.TestCase):
    def test_one_card_before_cutoff_keeps_each_fix_and_action(self):
        fixes = ("1.9-1", "1.10-1", "1:1.8-1", "1.9-1")
        rows = [finding(i, WEB, kind=ECR, fixed=version, path="/var/lib/dpkg/status")
                for i, version in enumerate(fixes, 1)]
        rows[0]["firstObservedAt"] = STALE
        rows.append(finding(5, WEB, kind=ECR, package="other"))
        workloads = [target(WEB, name, kind=ECR, exposure="public", change_target="demo/build")
                     for name in ("service-a", "service-b")]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, inventory, kev, out = (root / name for name in ("scan", "inventory", "kev", "out"))
            scan.write_text(json.dumps({"findings": rows}))
            inventory.write_text(json.dumps({"workloads": workloads}))
            kev.write_text(json.dumps({"vulnerabilities": [{"cveID": cve(2)}]}))
            args = ("--findings", scan, "--workloads", inventory, "--kev", kev, "--as-of", AS_OF.isoformat(),
                    "--top", 2, "--sla", "high=5")
            report = json.loads(cli(*args).stdout)
            cli(*args, "--format", "brief", "--output", out)
            body = out.read_text()
            cli(*args, "--format", "csv", "--output", out)
            handoff = list(csv.DictReader(StringIO(out.read_text())))

        groups = report["queue"]
        self.assertEqual(len(groups), 4)
        self.assertEqual({g["id"]: g["fixed_version"] for g in groups},
                         {row["action_id"]: row["fixed_version"] for row in handoff})
        _, card, other = body.strip().split("\n\n")
        self.assertIn("Act now (P0) | demo-lib", card)
        self.assertIn("4 findings across 1 asset", card)
        self.assertIn("Deployed on 2 workloads", card)
        self.assertIn("Findings past your SLA in this card: 1", card)
        self.assertIn("Cannot check the SLA for 3 findings", card)
        self.assertIn("| other ", other)
        self.assertIn("A higher version alone is not proof", card)
        self.assertNotIn("Review the update to", card)
        for i, version in enumerate(fixes, 1):
            group, = [g for g in groups if cve(i) in g["advisories"]]
            line, = [line for line in card.splitlines() if cve(i) in line]
            self.assertIn(f": {version} (", line)
            self.assertIn(group["id"], line)
        snapshot = json.dumps(report)
        gate = StringIO()
        run_gate(report, 24, gate)
        brief(report, StringIO())
        self.assertEqual(json.dumps(report), snapshot)
        replay = StringIO()
        run_gate(report, 24, replay)
        self.assertEqual(replay.getvalue(), gate.getvalue())
        self.assertIn("evaluated=5;", gate.getvalue())

    def test_separate_copy_or_unverified_identity_is_not_a_shared_fix(self):
        rows = [finding(1, WEB, kind=ECR), finding(2, ARCHIVE, kind=ECR, fixed="2")]
        for i, changes in enumerate(({"path": "/other"}, {"arch": "arm64"}, {"version": "1.2.2"},
                                     {"arch": None}, {"arch": None}, {"manager": "PIP"}, {"manager": "PIP"},
                                     {"path": "unknown"}, {"path": "unknown"}), 3):
            rows.append(finding(i, WEB, kind=ECR, fixed=f"2.{i}", **changes))
        for i, extra in enumerate(({"epoch": 1}, {"release": "alt"}, {"sourceLayerHash": "sha256:" + "e" * 64}), 12):
            row = finding(i, WEB, kind=ECR, fixed=f"3.{i}")
            row["packageVulnerabilityDetails"]["vulnerablePackages"][0].update(extra)
            rows.append(row)
        for i in (15, 16):
            row = finding(i, WEB, kind=ECR, fixed=f"4.{i}")
            del row["resources"][0]["details"]
            rows.extend((row, finding(100 + i, HOST_1, fixed=f"5.{i}")))
        with TemporaryDirectory() as directory:
            scan = Path(directory) / "scan"
            scan.write_text(json.dumps({"findings": rows}))
            groups = json.loads(cli("--findings", scan, "--as-of", AS_OF.isoformat()).stdout)["queue"]
        self.assertEqual(len(groups), len(rows))
        self.assertEqual(len(brief_card_sets(groups, {})), len(rows))

    def test_no_path_does_not_imply_installed_and_history_is_preserved(self):
        rows = [finding(i, WEB, kind=ECR, path=None, fixed=f"2.{i}") for i in (1, 2)]
        with TemporaryDirectory() as directory:
            scan = Path(directory) / "scan"
            scan.write_text(json.dumps({"findings": rows}))
            report = json.loads(cli("--findings", scan, "--as-of", AS_OF.isoformat()).stdout)
        out = StringIO()
        brief(report, out)
        self.assertEqual(out.getvalue().count("| demo-lib"), 1)
        self.assertNotIn("identified this version as installed", out.getvalue())
        groups = report["queue"]
        self.assertEqual(len(brief_card_sets(groups, {groups[0]["id"]: {"state": "new"}})), 2)

    def test_long_lists_are_bounded_with_private_evidence_not_partial_pins(self):
        rows = [finding(i, WEB, kind=ECR, fixed=f"2.{i}") for i in range(1, 21)]
        rows.extend(finding(i, WEB, kind=ECR, fixed="3." + "7" * 150) for i in range(21, 31))
        with TemporaryDirectory() as directory:
            scan = Path(directory) / "scan"
            scan.write_text(json.dumps({"findings": rows}))
            report = json.loads(cli("--findings", scan, "--as-of", AS_OF.isoformat()).stdout)
        out = StringIO()
        brief(report, out)
        body = out.getvalue()
        self.assertEqual(body.count("| demo-lib"), 1)
        self.assertEqual(body.count("Action ID:"), 8)
        self.assertIn("13 more fixes in private JSON", body)
        self.assertIn("(+7 more in private JSON)", body)
        self.assertNotIn("77777777", body)
        self.assertIn(report["queue"][0]["id"], body)
        self.assertEqual(report["queue"][0]["fixed_version"], "3." + "7" * 150)
        self.assertEqual(len(report["queue"]), 21)

    def test_capped_advisory_sample_shows_the_reason_for_urgency_first(self):
        rows = [finding(i, WEB, kind=ECR, fixed="1.9") for i in (1, 2, 3, 4, 20)]
        rows.append(finding(5, WEB, kind=ECR, fixed="1.10"))
        workloads = [target(WEB, name, kind=ECR, exposure="public", change_target="demo/build")
                     for name in ("service-a", "service-b")]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, inventory, out = (root / name for name in ("scan", "inventory", "out"))
            scan.write_text(json.dumps({"findings": rows}))
            inventory.write_text(json.dumps({"workloads": workloads}))
            cli("--findings", scan, "--workloads", inventory, "--kev", "examples/kev.json",
                "--as-of", AS_OF.isoformat(), "--format", "brief", "--output", out)
            body = out.read_text()
        self.assertIn(f"{cve(20)} [P0], {cve(1)} [P2], {cve(2)} [P2] (+2 more in private JSON): 1.9 (action P0;", body)
        self.assertIn(f"{cve(5)} [P2]: 1.10 (action P2;", body)
        self.assertIn("at least one advisory on this card as exploited in the wild", body)
        self.assertEqual(body.count(cve(20)), 1)
