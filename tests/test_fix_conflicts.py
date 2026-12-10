"""Reconcile fictional fix reports only when they identify the same package copy."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, ARCHIVE, AS_OF, ECR, HOST_1, WEB, cve, finding, target
from test_layers import binding, observed


def package(row):
    return row["packageVulnerabilityDetails"]["vulnerablePackages"][0]


class FixConflictTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.available = observed(1, WEB, advisory=cve(1), fixed="2.0")
        self.unavailable = observed(2, WEB, advisory=cve(1), fixed="NotAvailable")
        self.unavailable["fixAvailable"] = "PARTIAL"
        self.write("kev", {"vulnerabilities": [{"cveID": cve(1)}]})
        self.write("workloads", {"workloads": [target(WEB, "demo-web", kind=ECR, exposure="public")]})
        self.write("lineage", {"format": "patch-raccoon/base-lineage/v1", "bindings": [binding(WEB)]})

    def write(self, name, data):
        path = self.root / (name + ".json")
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def report(self, rows, format_="json"):
        command = [sys.executable, "-S", "-m", "patchqueue",
                   "--findings", self.write("findings", {"findings": rows}),
                   "--kev", self.root / "kev.json", "--workloads", self.root / "workloads.json",
                   "--base-lineage", self.root / "lineage.json", "--as-of", AS_OF.isoformat(),
                   "--format", format_]
        return json.loads(subprocess.check_output(command, cwd=Path(__file__).resolve().parents[1],
                                                  timeout=10, text=True))

    def test_conflict_keeps_both_claims_and_withholds_patch_and_rebuild(self):
        rows = [self.available, self.unavailable]
        report = self.report(rows)
        self.assertEqual(report, self.report(rows[::-1]))
        self.assertEqual(len(report["queue"]), 1)
        group, = report["queue"]
        self.assertEqual((group["action"], group["fixed_version"], group["priority"], group["findings"]),
                         ("VERIFY_FIX", None, "P0_NOW", 2))
        steps = " ".join(group["verification_steps"]).lower()
        self.assertIn("disagree", steps)
        for patch_only in ("replacement", "rollout"):
            self.assertNotIn(patch_only, steps)
        evidence = {e["finding_ref"]: e for e in group["evidence"]}
        for row, version, unavailable in ((self.available, "2.0", False), (self.unavailable, None, True)):
            entry = evidence[row["findingArn"]]
            self.assertIn("conflicting_fix_reports", entry["reasons"])
            self.assertEqual(entry["fix_observation"], {"reported_fixed_version": version,
                                                       "reported_unavailable": unavailable})
            self.assertIsNone(entry["fixed_version"])
        self.assertFalse(report["base_layers"]["rebuild_recommendations"])
        metrics = self.report(rows, "metrics-jsonl")
        self.assertEqual((metrics["findings_ranked"], metrics["actions_total"]), (2, 1))
        self.assertEqual(metrics["actions_by_type"], {"PATCH": 0, "MITIGATE": 0, "VERIFY_FIX": 1})
        for private in (*evidence, cve(1), WEB, ACCOUNT, "demo-web", "demo-lib", group["id"]):
            self.assertNotIn(private, json.dumps(metrics))

    def test_optional_layer_provenance_cannot_hide_a_dispute(self):
        del package(self.unavailable)["sourceLayerHash"]
        for rows in ((self.available, self.unavailable), (self.unavailable, self.available)):
            report = self.report(rows)
            group, = report["queue"]
            self.assertEqual((group["action"], group["fixed_version"], group["findings"]),
                             ("VERIFY_FIX", None, 2))
            self.assertFalse(report["base_layers"]["rebuild_recommendations"])

    def test_finding_no_with_concrete_package_version_is_a_dispute(self):
        for row, priority in ((self.available, "P0_NOW"), (finding(1, HOST_1, fixed="2.0"), "P1_NEXT")):
            with self.subTest(priority=priority):
                row["fixAvailable"] = "NO"
                group, = self.report([row])["queue"]
                self.assertEqual((group["action"], group["priority"], group["fixed_version"]),
                                 ("VERIFY_FIX", priority, None))
                member, = group["evidence"]
                self.assertEqual(member["fix_observation"], {"reported_fixed_version": "2.0",
                                                             "reported_unavailable": True})

    def test_ec2_dispute_keeps_a_third_missing_observation_distinct(self):
        available = finding(1, HOST_1, fixed="2.0")
        unavailable = finding(2, HOST_1, advisory=cve(1), fixed=None)
        missing = finding(3, HOST_1, advisory=cve(1), fixed=None)
        del missing["fixAvailable"]
        rows = [available, unavailable, missing]
        group, = self.report(rows)["queue"]
        self.assertEqual((group["action"], group["fixed_version"], group["priority"], group["findings"]),
                         ("VERIFY_FIX", None, "P1_NEXT", 3))
        evidence = {e["finding_ref"]: e["fix_observation"] for e in group["evidence"]}
        self.assertEqual(set(evidence), {r["findingArn"] for r in rows})
        self.assertEqual(evidence[missing["findingArn"]], {"reported_fixed_version": None,
                                                        "reported_unavailable": False})
        self.assertTrue(evidence[unavailable["findingArn"]]["reported_unavailable"])

    def test_missing_or_unknown_fix_does_not_dispute_a_concrete_target(self):
        del self.unavailable["fixAvailable"]
        for version in (None, "unknown"):
            with self.subTest(version=version):
                if version is None:
                    package(self.unavailable).pop("fixedInVersion")
                else:
                    package(self.unavailable)["fixedInVersion"] = version
                self.assert_independent(self.available, self.unavailable)

    def assert_independent(self, *rows):
        def decisions(groups):
            return {(e["finding_ref"], g["action"], g["fixed_version"], g["priority"], g["id"])
                    for g in groups for e in g["evidence"]}
        expected = set().union(*(decisions(self.report([row])["queue"]) for row in rows))
        groups = self.report(rows)["queue"]
        self.assertEqual(decisions(groups), expected)
        self.assertFalse(any("fix_observation" in e for g in groups for e in g["evidence"]))

    def test_distinct_or_unverified_copies_keep_their_original_decisions(self):
        for name, change in (("filePath", "/opt/second/demo-lib"), ("arch", "ARM64"),
                             ("version", "1.1"), ("epoch", 1), ("release", "other")):
            with self.subTest(field=name):
                other = observed(2, WEB, advisory=cve(1), fixed="NotAvailable")
                package(other)[name] = change
                self.assert_independent(self.available, other)
        self.assert_independent(self.available, observed(2, WEB, advisory=cve(2), fixed="NotAvailable"))
        self.assert_independent(self.available, observed(2, ARCHIVE, advisory=cve(1), fixed="NotAvailable"))
        self.unavailable["resources"][0]["details"]["awsEcrContainerImage"]["registry"] = "0" * 12
        self.assert_independent(self.available, self.unavailable)

    def test_unbound_package_paths_cannot_join_self_disputes(self):
        first = self.available
        second = observed(2, WEB, advisory=cve(1), fixed="2.0")
        for row in (first, second):
            row["fixAvailable"] = "NO"
            del package(row)["filePath"]
        groups = self.report([first, second])["queue"]
        self.assertEqual(len(groups), 2)
        for group in groups:
            member, = group["evidence"]
            self.assertEqual(group["action"], "VERIFY_FIX")
            self.assertIn("fix_scope_unverified", member["reasons"])

    def test_opposing_entries_in_one_finding_are_order_independent(self):
        self.available["fixAvailable"] = "PARTIAL"
        packages = self.available["packageVulnerabilityDetails"]["vulnerablePackages"]
        packages.append(package(self.unavailable))
        forward = self.report([self.available])
        packages.reverse()
        self.assertEqual(forward, self.report([self.available]))
        group, = forward["queue"]
        self.assertEqual((group["action"], group["findings"], len(group["evidence"])), ("VERIFY_FIX", 1, 2))

    def test_partial_finding_keeps_separate_package_decisions(self):
        self.available["fixAvailable"] = "PARTIAL"
        packages = self.available["packageVulnerabilityDetails"]["vulnerablePackages"]
        packages.append({**packages[0], "name": "demo-sibling", "fixedInVersion": "NotAvailable"})
        groups = self.report([self.available])["queue"]
        self.assertEqual({g["package"]: (g["action"], g["fixed_version"]) for g in groups},
                         {"demo-lib": ("PATCH", "2.0"), "demo-sibling": ("MITIGATE", None)})
