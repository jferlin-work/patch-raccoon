"""Fictional Artifact Analysis claims remain private, scoped evidence."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from contrib.gcp_occurrences import convert
from make_demo import AS_OF
from patchqueue import InputError, Policy, diagnose
from test_gcp_occurrences import IMAGE, ROOT, sample

CPE = "cpe:/o:example:system:1"


def issue(row):
    return row["vulnerability"]["packageIssue"][0]


def occurrence(tag, *, unavailable=False):
    row = sample()
    row["name"] += "-" + tag
    row["vulnerability"]["packageIssue"] = [issue(row)]
    issue(row).update(affectedCpeUri=CPE, fixedCpeUri=CPE, fixedPackage="sample-lib")
    if unavailable:
        issue(row).update(fixedVersion={"kind": "MAXIMUM"}, fixAvailable=False)
    return row


class GCPFixClaims(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.yes = occurrence("candidate")
        self.no = occurrence("denial", unavailable=True)
        self.kev = self.root / "kev.json"
        self.kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-1000"}]}))
        self.policy = Policy(AS_OF)

    def report(self, *rows, arch=None):
        paths = []
        for i, row in enumerate(rows):
            path = self.root / f"portable-{i}.json"
            data, _ = convert([row], IMAGE)
            if arch:
                data["findings"][0]["package"]["arch"] = arch
            path.write_text(json.dumps(data))
            paths.append(path)
        return diagnose(paths, policy=self.policy, kev=self.kev)

    def test_opposing_claims_withhold_target_even_without_architecture(self):
        report = self.report(self.yes, self.no)
        self.assertEqual(report, self.report(self.no, self.yes))
        self.assertEqual(len(report["queue"]), 2)
        claims = set()
        for group in report["queue"]:
            self.assertEqual((group["action"], group["fixed_version"], group["priority"]),
                             ("VERIFY_FIX", None, "P1_NEXT"))
            row, = group["evidence"]
            self.assertIn("fix_scope_unverified", row["reasons"])
            self.assertEqual(row["affected_cpe"], CPE)
            self.assertEqual(row["package_context"]["fixed_cpe"], CPE)
            self.assertEqual(row["package_context"]["fixed_package"], "sample-lib")
            claim = row["fix_observation"]
            claims.add((claim["reported_fixed_version"], claim["reported_unavailable"]))
        self.assertEqual(claims, {("2:1.3-1", False), (None, True)})

        raw = self.root / "raw.json"
        raw.write_text(json.dumps([self.no, self.yes]))
        subprocess.run([sys.executable, "-S", "-m", "contrib.gcp_occurrences", str(raw), "--image", IMAGE],
                       cwd=self.root, env={"PYTHONPATH": str(ROOT)}, capture_output=True, check=True)
        args = [sys.executable, "-S", "-m", "patchqueue", "--findings", self.root / "private/gcp-portable.json",
                "--kev", self.kev, "--as-of", AS_OF.isoformat()]
        def render(fmt):
            return subprocess.check_output([*args, "--format", fmt], cwd=ROOT, text=True)
        self.assertEqual(json.loads(render("json"))["queue"], json.loads(json.dumps(report["queue"])))
        output = self.root / "brief.txt"
        subprocess.run([*args, "--format", "brief", "--output", output], cwd=ROOT, check=True)
        brief = output.read_text()
        self.assertNotIn("Review the update to", brief)
        self.assertIn("same package copy", brief)
        metrics = render("metrics-jsonl")
        self.assertEqual(json.loads(metrics)["actions_by_type"], {"PATCH": 0, "MITIGATE": 0, "VERIFY_FIX": 2})
        for private in (IMAGE, CPE, "sample-lib", "2:1.3-1"):
            self.assertNotIn(private, metrics)

    def test_gcp_manager_aliases_compare_claims_without_losing_labels(self):
        for left, right in (("PYTHON", "python"), ("GO", "Go"), ("GO", "go"),
                            ("Maven", "MAVEN"), ("pypi", "PYPI")):
            for arch in (None, "amd64"):
                with self.subTest(left=left, right=right, arch=arch):
                    issue(self.yes)["packageType"] = left
                    issue(self.no)["packageType"] = right
                    report = self.report(self.yes, self.no, arch=arch)
                    self.assertEqual(report, self.report(self.no, self.yes, arch=arch))
                    groups = report["queue"]
                    self.assertEqual(len(groups), 1 if arch else 2)
                    self.assertTrue(all(g["action"] == "VERIFY_FIX" and g["fixed_version"] is None
                                        for g in groups))
                    rows = [row for g in groups for row in g["evidence"]]
                    self.assertCountEqual([row["manager"] for row in rows], [left, right])
                    for row in rows:
                        self.assertEqual("fix_scope_unverified" in row["reasons"], arch is None)

    def test_unknown_reported_version_is_not_an_exact_copy_even_with_all_coordinates(self):
        for row in (self.yes, self.no):
            issue(row)["affectedVersion"] = {"name": "unknown"}
        report = self.report(self.yes, self.no, arch="amd64")
        self.assertEqual(report, self.report(self.no, self.yes, arch="amd64"))
        self.assertEqual(len(report["queue"]), 2)
        for group in report["queue"]:
            self.assertEqual((group["action"], group["fixed_version"]), ("VERIFY_FIX", None))
            self.assertIn("fix_scope_unverified", group["evidence"][0]["reasons"])

    def test_missing_version_spellings_overlap_only_other_missing_versions(self):
        issue(self.yes)["affectedVersion"] = {"name": "unknown"}
        for other in ("UNKNOWN", "N/A", "None", "NotAvailable"):
            with self.subTest(other=other):
                issue(self.no)["affectedVersion"] = {"name": other}
                report = self.report(self.yes, self.no, arch="amd64")
                self.assertEqual(report, self.report(self.no, self.yes, arch="amd64"))
                groups = report["queue"]
                self.assertEqual(len(groups), 2)
                self.assertTrue(all(g["action"] == "VERIFY_FIX" and g["fixed_version"] is None
                                    for g in groups))
                self.assertCountEqual([g["evidence"][0]["reported_version"] for g in groups],
                                      ["unknown", other])
        issue(self.no)["affectedVersion"] = {"name": "1.2"}
        groups = self.report(self.yes, self.no, arch="amd64")["queue"]
        self.assertEqual({g["action"] for g in groups}, {"PATCH", "MITIGATE"})

    def test_unrelated_manager_spellings_are_not_gcp_aliases(self):
        for left, right in (("Custom", "CUSTOM"), ("OS", "os"), ("PYTHON", "PYTHONPKG"),
                            ("GO", "GOMOD"), ("MAVEN", "POM"), ("PYPI", "PYTHON"), ("PYPI", "PIP")):
            for arch in (None, "amd64"):
                with self.subTest(left=left, right=right, arch=arch):
                    issue(self.yes)["packageType"] = left
                    issue(self.no)["packageType"] = right
                    groups = self.report(self.yes, self.no, arch=arch)["queue"]
                    self.assertEqual({g["action"] for g in groups}, {"PATCH", "MITIGATE"})

    def test_gcp_claim_aliases_do_not_apply_to_other_portable_sources(self):
        issue(self.yes)["packageType"] = "PYTHON"
        issue(self.no)["packageType"] = "python"
        data, _ = convert([self.yes, self.no], IMAGE)
        data["source"] = "another-scanner"
        for row in data["findings"]:
            row["package"]["arch"] = "amd64"
        path = self.root / "another-scanner.json"
        path.write_text(json.dumps(data))
        groups = diagnose([path], policy=self.policy, kev=self.kev)["queue"]
        self.assertEqual({g["action"] for g in groups}, {"PATCH", "MITIGATE"})

    def test_one_claim_denies_its_own_concrete_target(self):
        issue(self.yes)["fixAvailable"] = False
        group, = self.report(self.yes)["queue"]
        self.assertEqual((group["action"], group["fixed_version"]), ("VERIFY_FIX", None))
        row, = group["evidence"]
        self.assertEqual(row["fix_observation"], {"reported_fixed_version": "2:1.3-1",
                                                  "reported_unavailable": True})
        self.assertIn("conflicting_fix_reports", row["reasons"])

    def test_incomplete_coordinates_withhold_patch_without_merging_claims(self):
        for field in ("affectedCpeUri", "fileLocation", "packageType"):
            with self.subTest(field=field):
                partial = deepcopy(self.no)
                del issue(partial)[field]
                groups = self.report(self.yes, partial, arch="amd64")["queue"]
                self.assertEqual(len(groups), 2)
                self.assertTrue(all(g["action"] == "VERIFY_FIX" for g in groups))
                self.assertTrue(all("fix_scope_unverified" in g["evidence"][0]["reasons"] for g in groups))
        for row in (self.yes, self.no):
            issue(row)["packageType"] = "generic"
        groups = self.report(self.yes, self.no)["queue"]
        self.assertEqual([g["action"] for g in groups], ["VERIFY_FIX", "VERIFY_FIX"])

    def test_occurrence_denial_and_unknown_target_round_trip(self):
        self.yes["vulnerability"]["fixAvailable"] = False
        group, = self.report(self.yes)["queue"]
        self.assertEqual((group["action"], group["fixed_version"]), ("VERIFY_FIX", None))
        issue(self.yes)["fixedVersion"] = {"name": "unknown"}
        group, = self.report(self.yes)["queue"]
        self.assertEqual((group["action"], group["fixed_version"]), ("MITIGATE", None))
        self.no["vulnerability"]["fixAvailable"] = True
        group, = self.report(self.no)["queue"]
        self.assertEqual(group["action"], "MITIGATE")

    def test_reject_incompatible_targets_in_hand_edited_portable_files(self):
        path = self.root / "portable.json"
        for key in ("fixed_cpe", "fixed_package", "disputed_version"):
            with self.subTest(key=key), self.assertRaises(InputError):
                data, _ = convert([self.yes], IMAGE)
                data["findings"][0]["package"][key] = "other"
                path.write_text(json.dumps(data))
                diagnose(path, policy=self.policy)

    def test_proven_matching_scopes_can_share_verification_but_different_cpes_cannot(self):
        group, = self.report(self.yes, self.no, arch="amd64")["queue"]
        self.assertEqual((group["action"], group["findings"], group["fixed_version"]), ("VERIFY_FIX", 2, None))
        for arch in (None, "amd64"):
            for update in ({"affectedCpeUri": CPE + "0"}, {"fileLocation": [{"filePath": "/other/lib"}]},
                           {"fileLocation": [{"filePath": "/example/lib "}]}, {"packageType": "MAVEN"},
                           {"affectedVersion": {"name": "3"}}):
                with self.subTest(arch=arch, update=update):
                    other = deepcopy(self.no)
                    issue(other).update(update)
                    groups = self.report(self.yes, other, arch=arch)["queue"]
                    self.assertEqual({g["action"] for g in groups}, {"PATCH", "MITIGATE"})

    def test_equal_fixes_on_distinct_cpes_stay_separate(self):
        second = occurrence("other")
        issue(second).update(affectedCpeUri=CPE + "0", fixedCpeUri=CPE + "0")
        groups = self.report(self.yes, second)["queue"]
        self.assertEqual(len(groups), 2)
        self.assertTrue(all(g["action"] == "PATCH" for g in groups))

    def test_unknown_is_not_a_denial_and_replacement_is_not_an_upgrade(self):
        other = occurrence("unknown")
        del issue(other)["fixedVersion"]
        for update in ({}, {"fixedCpeUri": CPE + "0"}, {"fixedPackage": "another-lib"}):
            if update:
                other = occurrence("replacement")
                issue(other).update(update)
            groups = self.report(self.yes, other)["queue"]
            self.assertEqual(sum(g["action"] == "PATCH" for g in groups), 1)
            self.assertFalse(any("fix_observation" in row for g in groups for row in g["evidence"]))
        issue(self.yes)["affectedCpeUri"] = ["malformed"]
        with self.assertRaises(InputError):
            convert([self.yes], IMAGE)

    def test_opposing_claims_join_when_paired_package_occurrence_supplies_arch(self):
        pkg_occ = {
            "kind": "PACKAGE",
            "name": "projects/sample-project/occurrences/pkg-arch-1",
            "resourceUri": "https://" + IMAGE,
            "package": {
                "name": "sample-lib",
                "packageType": "OS",
                "cpeUri": CPE,
                "version": {"name": "1.2", "revision": "3", "epoch": 2},
                "architecture": "X64",
                "location": [{"path": "/example/lib"}],
            },
        }
        data, counts = convert([pkg_occ, self.yes, self.no], IMAGE)
        self.assertEqual(counts["package_occurrences"], 1)
        self.assertEqual([row["package"]["arch"] for row in data["findings"]], ["X64", "X64"])
        path = self.root / "paired.json"
        path.write_text(json.dumps(data))
        group, = diagnose([path], policy=self.policy, kev=self.kev)["queue"]
        self.assertEqual((group["action"], group["findings"], group["fixed_version"]), ("VERIFY_FIX", 2, None))
        for row in group["evidence"]:
            self.assertNotIn("fix_scope_unverified", row["reasons"])
            self.assertIn("conflicting_fix_reports", row["reasons"])
