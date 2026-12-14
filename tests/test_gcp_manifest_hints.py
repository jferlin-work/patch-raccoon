"""Exercise Artifact Analysis package labels with local, fictional occurrence records."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from contrib.gcp_occurrences import convert
from make_demo import AS_OF, T
from patchqueue import Policy, diagnose
from patchqueue.__main__ import main
from test_gcp_occurrences import IMAGE, sample


class GCPManifestTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.inventory = self.write("inventory.json", {"workloads": [{
            "resource_type": "CONTAINER_IMAGE", "resource_id": IMAGE, "workload": "sample-app",
            "owner": "sample", "observed_at": T, "deployed": True, "exposure": "public",
        }]})
        self.kev = self.write("kev.json", {"vulnerabilities": [{"cveID": "CVE-2099-1000"}]})

    def write(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def convert_package(self, manager, path):
        occurrence = sample()
        issue = {"packageType": manager, "affectedPackage": "sample", "affectedVersion": {"name": "1"},
                 "fixedVersion": {"name": "2"}}
        if path is not None:
            issue["fileLocation"] = [{"filePath": path}]
        occurrence["vulnerability"]["packageIssue"] = [issue]
        return convert([occurrence], IMAGE)[0]

    def report(self, doc, *, kev=True):
        return diagnose(self.write("scan.json", doc), policy=Policy(AS_OF), workloads=self.inventory,
                        kev=self.kev if kev else None)

    def test_manifest_hint_requires_the_literal_exported_path(self):
        for manager, filename in (("PYTHON", "requirements.txt"), ("GO", "go.mod"), ("MAVEN", "pom.xml")):
            for suffix, expected in (("", True), (" ", False)):
                path = "app/" + filename + suffix
                with self.subTest(manager=manager, path=path):
                    doc = self.convert_package(manager, path)
                    group, = self.report(doc)["queue"]
                    row, = group["evidence"]
                    self.assertEqual((row["manager"], row["path"]), (manager, path))
                    self.assertEqual("manifest_provenance_unknown" in row["reasons"], expected)

    def test_live_workload_does_not_promote_manifest_hints(self):
        for manager, path in (("PYTHON", "app/requirements.txt"), ("python", "ci/constraints-3.12.txt"),
                              ("GO", "src/go.mod"), ("Go", "go.sum"), ("MAVEN", "app/pom.xml"),
                              ("PyPI", "requirements.txt")):
            with self.subTest(manager=manager, path=path):
                doc = self.convert_package(manager, path)
                report = self.report(doc)
                group, = report["queue"]
                row, = group["evidence"]
                self.assertEqual((group["priority"], group["action"], group["fixed_version"]),
                                 ("P1_NEXT", "PATCH", "2"))
                self.assertIn("manifest_provenance_unknown", row["reasons"])
                self.assertEqual((row["manager"], row["path"], row["evidence_kind"]), (manager, path, "unknown"))
                self.assertTrue(row["workload_live_confirmed"])
                self.assertFalse(row["package_runtime_observed"])
                self.assertIsNone(row["installed_version"])
                self.assertIsNone(row["declared_version"])
                output = self.root / "queue.json"
                self.assertEqual(main(["--findings", str(self.root / "scan.json"), "--workloads", str(self.inventory),
                                       "--kev", str(self.kev), "--as-of", AS_OF.isoformat(), "--output", str(output)]), 0)
                self.assertEqual(json.loads(output.read_text(encoding="utf-8")), json.loads(json.dumps(report)))
                # Critical severity alone should also follow the existing manifest policy.
                self.assertEqual(self.report(doc, kev=False)["queue"][0]["priority"], "P2_VERIFY")

    def test_hint_requires_matching_ecosystem_and_manifest_path(self):
        for manager, path in (("PYTHON", None), ("PYTHON", "app/../requirements.txt"),
                              ("PYTHON", "lib/site-packages/sample-1.dist-info/METADATA"),
                              ("GO", "bin/app"), ("MAVEN", "sample.jar"), ("OTHER", "app/requirements.txt"),
                              ("GO", "app/requirements.txt"), ("PYTHON", "src/go.mod")):
            with self.subTest(manager=manager, path=path):
                group, = self.report(self.convert_package(manager, path))["queue"]
                row, = group["evidence"]
                self.assertEqual((group["priority"], row["evidence_kind"]), ("P0_NOW", "unknown"))
                self.assertNotIn("manifest_provenance_unknown", row["reasons"])

    def test_aliases_are_source_scoped_and_respect_explicit_portable_evidence(self):
        doc = self.convert_package("PYTHON", "app/requirements.txt")
        for kind, priority in (("installed", "P0_NOW"), ("declared_manifest", "P1_NEXT")):
            doc["findings"][0]["package"]["evidence_kind"] = kind
            group, = self.report(doc)["queue"]
            self.assertEqual((group["priority"], group["evidence_kind"]), (priority, kind))
            self.assertNotIn("manifest_provenance_unknown", group["evidence"][0]["reasons"])
        del doc["findings"][0]["package"]["evidence_kind"]
        self.assertEqual(self.report(doc)["queue"][0]["priority"], "P1_NEXT")
        doc["source"] = "unrelated-scanner"
        self.assertEqual(self.report(doc)["queue"][0]["priority"], "P0_NOW")
