"""Exercise private package provenance through the offline CLI and library."""

from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from contrib.tickets import make_plan
from patchqueue import Policy, diagnose
from patchqueue.output import metrics
from patchqueue.trivy_context import Dependencies

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/trivy-dependencies.json"
AS_OF = (ROOT / "examples/as-of.txt").read_text().strip()


class PackageGuidanceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.doc = json.loads(EXAMPLE.read_text())
        self.lang, self.os = self.doc["Results"]
        self.direct, self.middle, self.leaf = self.lang["Packages"]
        self.vuln, = self.lang["Vulnerabilities"]

    def report(self, *documents):
        paths = []
        for i, document in enumerate(documents or (self.doc,)):
            path = self.root / f"report-{i}.json"
            path.write_text(json.dumps(document))
            paths.append(path)
        return diagnose(paths, policy=Policy(datetime.fromisoformat(AS_OF)))

    def package(self, name="lantern-parser", *documents):
        group, = (g for g in self.report(*documents)["queue"] if g["package"] == name)
        return group["evidence"][0].get("package_context", {})

    def test_starter_shows_dependency_to_check_and_separate_os_support_decision(self):
        subprocess.run([sys.executable, "-B", "-S", str(ROOT / "start.py"), "local", str(EXAMPLE)],
                       cwd=self.root, capture_output=True, check=True, timeout=10)
        brief, = self.root.glob("private/run-*/brief.txt")
        cards = {block.split(" | ")[1].split(" (")[0]: block
                 for block in brief.read_text().strip().split("\n\n")[1:]}
        library, system = cards["lantern-parser"], cards["lantern-oslib"]
        for token in ("Review the update to 1.2.4", "lantern-codec@1.4.0", "lantern-shell@2.1.0",
                      "app/package-lock.json", "allowed ranges", "installed version is unconfirmed"):
            self.assertIn(token, library)
        self.assertNotIn("support window", library)
        self.assertIn("alpine 3.0-example as past its support window", system)
        self.assertIn("extended-support coverage", system)
        self.assertIn("Verify whether a fixed version applies", system)
        self.assertNotIn("lantern-shell", system)

    def test_decisions_aggregates_and_delivery_ignore_relationships_and_os_flag(self):
        with_context = self.report()
        del self.lang["Packages"]
        del self.doc["Metadata"]["OS"]["EOSL"]
        without = self.report()
        for report in (with_context, without):
            for group in report["queue"]:
                for row in group["evidence"]:
                    row.pop("package_context", None)
        self.assertEqual(with_context, without)
        report = self.report(json.loads(EXAMPLE.read_text()))
        self.assertEqual(metrics(report), metrics(without))
        self.assertEqual(make_plan([], report), make_plan([], without))
        for token in ("lantern", "3.0-example", "app/package-lock.json", "DEMO-2099"):
            self.assertNotIn(token, json.dumps([metrics(report), make_plan([], report)]))

    def test_optional_graph_requires_unique_copy_in_same_native_result(self):
        for mutation in ("no-id", "bad-id", "version", "name", "path", "duplicate", "other-result", "sbom",
                         "bad-target", "trailing-control", "leading-space"):
            with self.subTest(mutation=mutation):
                doc = deepcopy(self.doc)
                lang = doc["Results"][0]
                leaf = lang["Packages"][-1]
                vuln = lang["Vulnerabilities"][0]
                if mutation == "no-id":
                    del vuln["PkgID"]
                elif mutation == "bad-id":
                    vuln["PkgID"] = ["unusable"]
                elif mutation == "version":
                    leaf["Version"] = "1.2.2"
                elif mutation == "name":
                    leaf["Name"] = "different"
                elif mutation == "path":
                    leaf["FilePath"], vuln["PkgPath"] = "copy/one", "copy/two"
                elif mutation == "duplicate":
                    lang["Packages"].append(deepcopy(leaf))
                elif mutation == "other-result":
                    doc["Results"].append({"Target": "another/project", "Class": "lang-pkgs", "Type": "npm",
                                           "Packages": lang.pop("Packages")})
                elif mutation == "sbom":
                    doc["ArtifactType"] = "cyclonedx"
                else:
                    lang["Target"] = {"bad-target": "a\nb/package-lock.json", "trailing-control": "lock.json\n",
                                      "leading-space": " lock.json"}[mutation]
                self.assertEqual(self.package("lantern-parser", doc), {})

    def test_separate_copies_malformed_labels_and_replayed_reports(self):
        other = dict(self.leaf, ID="second-copy", Version="1.1")
        self.lang["Packages"].extend([other, dict(self.direct, ID="other-parent", Name="other-parent",
                                                  DependsOn=["second-copy"])])
        self.lang["Packages"].append(dict(self.direct, ID="control", Name="bad\x1b[1mparent",
                                          DependsOn=[self.leaf["ID"]]))
        dep = self.package()["dependency"]
        self.assertEqual([p["name"] for p in dep["parents"]], ["lantern-codec"])
        self.assertEqual([p["name"] for p in dep["direct_introducers"]], ["lantern-shell"])
        second = deepcopy(self.doc)
        second["Results"][0]["Packages"][0]["Name"] = "different-parent"
        for docs in ((self.doc, second), (second, self.doc), (self.doc, second, self.doc)):
            self.assertEqual(self.package("lantern-parser", *docs), {})

    def test_ancestry_uses_only_reported_edges_and_stops_at_workspace(self):
        self.middle["DependsOn"].append(self.direct["ID"])
        self.direct["DependsOn"].append(self.leaf["ID"])
        second = dict(self.direct, ID="alternate", Name="alternate", DependsOn=[self.leaf["ID"]])
        workspace = dict(second, ID="workspace", Name="work", Relationship="workspace")
        del workspace["Version"]
        outside = dict(second, ID="outside", Name="outside", DependsOn=["workspace"])
        self.lang["Packages"].extend((workspace, second, outside))
        original = self.package()
        self.lang["Packages"].reverse()
        self.assertEqual(self.package(), original)
        dep = original["dependency"]
        self.assertEqual({r["name"] for r in dep["direct_introducers"]}, {"lantern-shell", "alternate"})
        self.assertIn({"name": "work", "relationship": "workspace"}, dep["parents"])
        self.assertNotIn("search_limited", dep)
        self.leaf["Relationship"] = "direct"
        self.assertEqual(self.package()["dependency"]["package"]["relationship"], "direct")

    def test_wide_graph_never_emits_a_guessed_or_partial_direct_list(self):
        for i in range(257):
            self.lang["Packages"].append(dict(self.direct, ID=f"parent-{i}", DependsOn=[self.leaf["ID"]]))
        graph = Dependencies(self.lang["Packages"])
        dep = graph.evidence(self.vuln, self.lang["Target"])
        self.assertTrue(dep["search_limited"])
        self.assertNotIn("direct_introducers", dep)
        self.assertNotIn("parents", dep)

    def test_os_support_requires_unambiguous_native_os_and_exact_flag(self):
        for os, manager, art, another in (
            ({"Name": "3.0", "Family": "alpine", "EOSL": "true"}, "alpine", "vm", False),
            ({"Name": "3.0", "Family": "alpine", "EOSL": False}, "alpine", "vm", False),
            ({"Name": "3.0", "Family": "alpine", "EOSL": True}, "debian", "vm", False),
            ({"Name": "3.0", "Family": "alpine", "EOSL": True}, " alpine", "vm", False),
            ({"Name": "3.0", "Family": "alpine", "EOSL": True}, "alpine", "cyclonedx", False),
            ({"Name": "3.0", "Family": "alpine", "EOSL": True}, "alpine", "vm", True),
            ({"Name": "bad\nrelease", "Family": "alpine", "EOSL": True}, "alpine", "vm", False),
        ):
            with self.subTest(os=os, manager=manager, art=art, another=another):
                doc = deepcopy(self.doc)
                doc["Metadata"]["OS"], doc["ArtifactType"] = os, art
                doc["Results"][1]["Type"] = manager
                if another:
                    doc["Results"].append({"Class": "os-pkgs", "Type": manager, "Target": "other OS"})
                self.assertEqual(self.package("lantern-oslib", doc), {})
