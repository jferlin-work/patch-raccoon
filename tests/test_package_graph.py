"""Exercise graph-only build output against two copies of an Inspector package."""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from contrib.tickets import make_plan
from patchqueue import InputError, Policy, diagnose
from patchqueue.output import metrics
from make_demo import AS_OF, EC2, HOST_1, finding
from make_package_graph import LEAF, OCI, generate, store_blob

ROOT = Path(__file__).resolve().parents[1]


class GraphTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.demo = self.root / "evidence"
        self.receipt, self.graph, self.findings = generate(self.demo)
        self.path = self.demo / "receipts.json"
        self.scan = self.demo / "findings.json"

    def with_receipts(self, *receipts):
        self.path.write_text(json.dumps({"format": "patch-raccoon/package-graph-receipts/v1", "receipts": receipts}))

    def report(self, enabled=True):
        self.scan.write_text(json.dumps({"findings": self.findings}))
        return diagnose(self.scan, policy=Policy(AS_OF), package_graph=self.path if enabled else None)

    def rows(self):
        return [r for group in self.report()["queue"] for r in group["evidence"]]

    def cli(self, *args, rc=0):
        p = subprocess.run([sys.executable, "-B", "-S", *map(str, args)], cwd=self.root, capture_output=True,
                           text=True, timeout=10, env={**os.environ, "PYTHONPATH": str(ROOT), "PATH": ""})
        self.assertEqual(p.returncode, rc, p.stderr)
        return p

    def test_private_starter_saved_setup_and_count_contract(self):
        base = self.report(False)
        self.with_receipts(self.receipt, self.receipt)
        report = self.report()
        self.assertEqual(metrics(report), metrics(base))
        self.assertEqual(make_plan([], report), make_plan([], base))
        for group in report["queue"]:
            for row in group["evidence"]:
                ctx = row.pop("package_context")
                if row["path"] == LEAF:
                    self.assertEqual(ctx["graph_digest"], self.receipt["graph_digest"])
                    self.assertEqual(ctx["dependency"]["parents"][0]["name"], "lantern-shell")
                else:
                    self.assertEqual(ctx, {"build_graph_match": "unconfirmed"})
        self.assertEqual(base, report)
        args = ["-m", "patchqueue", "--findings", self.scan, "--package-graph", self.path, "--expect-total", "2"]
        self.cli(*args, "--format", "metrics-jsonl")
        self.cli(ROOT / "start.py", "local", self.scan, "--package-graph", self.path)
        self.cli(ROOT / "start.py", "connect", "--source", "file", "--file", self.scan, "--destination", "none",
                 "--package-graph", self.path, "--save", "graph")
        self.cli(ROOT / "start.py", "run", "graph")
        briefs = list(self.root.rglob("brief.txt"))
        self.assertEqual(len(briefs), 2)
        for path in briefs:
            cards = path.read_text().strip().split("\n\n")[1:]
            self.assertEqual(len(cards), 2)
            for card in cards:
                self.assertEqual("lantern-shell@2.1.0" in card, LEAF in card)
                self.assertEqual("could not identify a parent" in card, LEAF not in card)

    def test_no_cross_image_account_manager_architecture_or_copy_guess(self):
        original = self.findings[0]
        for field, value in (("version", "2.0"), ("version", "1.2.3\n"), ("arch", "ARM64"), ("filePath", "/app/requirements.txt"),
                             ("filePath", "/app/../app/node_modules/lantern-parser/package.json"), ("packageManager", "GENERIC")):
            self.findings = [deepcopy(original)]
            self.findings[0]["packageVulnerabilityDetails"]["vulnerablePackages"][0][field] = value
            self.assertNotIn("dependency", self.rows()[0].get("package_context", {}))
        for kind in ("another-child", "repository", "account-region", "unverified", "image-arch", "EC2"):
            self.findings = [deepcopy(original)]
            row = self.findings[0]
            r = row["resources"][0]
            image = r["details"]["awsEcrContainerImage"]
            if kind == "another-child":
                r["id"] = image["imageHash"] = "sha256:" + "b" * 64
            elif kind == "repository":
                image["repositoryName"] = "elsewhere"
            elif kind == "account-region":
                row["awsAccountId"] = "222222222222"
            elif kind == "image-arch":
                image["architecture"] = "arm64"
                row["packageVulnerabilityDetails"]["vulnerablePackages"][0].pop("arch")
            elif kind == "unverified":
                image["registry"] = "222222222222"
            else:
                self.findings = [finding(4, HOST_1, kind=EC2, package="lantern-parser", manager="NPM", path=LEAF)]
            self.assertNotIn("dependency", self.rows()[0].get("package_context", {}))

    def test_index_tag_missing_provenance_and_conflicting_graphs(self):
        index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []}
        index_id = store_blob(self.demo, index)
        index_uri = self.receipt["image"].split("@")[0] + "@" + index_id
        different = {**self.graph, "projects": []}
        conflict = {**self.receipt, "graph_digest": store_blob(self.demo, different)}
        for receipts in ([], [{}], [{"image": self.receipt["image"]}], [dict(self.receipt, image="example:latest")],
                         [self.receipt, conflict], [conflict, self.receipt]):
            self.with_receipts(*receipts)
            self.assertFalse(any("dependency" in r["package_context"] for r in self.rows()))
        # An index pin in every record still does not identify an installed platform.
        for row in self.findings:
            r = row["resources"][0]
            r["id"] = r["details"]["awsEcrContainerImage"]["imageHash"] = index_id
        graph = dict(self.graph, image=index_uri)
        self.with_receipts({"image": index_uri, "graph_digest": store_blob(self.demo, graph)})
        self.assertFalse(any("dependency" in r["package_context"] for r in self.rows()))

    def test_duplicate_locator_duplicate_id_and_absent_paths(self):
        for case in ("second-project", "duplicate-id", "missing", "relative", "dot", "conflicting-subject"):
            graph = deepcopy(self.graph)
            project = graph["projects"][0]
            child = project["packages"][1]
            if case == "second-project":
                graph["projects"].append(dict(project, target="/other/package.json"))
            elif case == "duplicate-id":
                project["packages"].append(dict(child, FilePath=LEAF + ".other"))
            elif case == "conflicting-subject":
                graph["image"] = "unbound"
            else:
                child["FilePath"] = {"missing": None, "relative": LEAF[1:], "dot": "/." + LEAF}[case]
            self.with_receipts(dict(self.receipt, graph_digest=store_blob(self.demo, graph)))
            self.assertFalse(any("dependency" in r["package_context"] for r in self.rows()))

    def test_integrity_and_atomic_output(self):
        blob = self.demo / "sha256" / self.receipt["graph_digest"][7:]
        args = ["-m", "patchqueue", "--findings", self.scan, "--package-graph", self.path, "--output"]
        self.cli(*args, blob, rc=2)
        self.assertTrue(any("dependency" in r["package_context"] for r in self.rows()))
        blob.write_text("{}")
        dest = self.root / "existing"
        dest.write_text("last good")
        self.cli(*args, dest, rc=2)
        self.assertEqual(dest.read_text(), "last good")
        with self.assertRaises(InputError):
            self.report()

    def test_python_metadata_and_reported_fix_alternatives_coexist(self):
        package = self.findings[0]["packageVulnerabilityDetails"]["vulnerablePackages"][0]
        path = "/app/site-packages/lantern_parser-1.2.3.dist-info/METADATA"
        package.update(packageManager="PYTHON", filePath=path, fixedInVersion="1.2.4, 2.3.1")
        project = self.graph["projects"][0]
        project.update(ecosystem="pypi", target="/app/pyproject.toml")
        project["packages"][1]["FilePath"] = path
        self.with_receipts(dict(self.receipt, graph_digest=store_blob(self.demo, self.graph)))
        row, = [r for r in self.rows() if r["manager"] == "PYTHON"]
        self.assertEqual(row["package_context"]["dependency"]["target"], "/app/pyproject.toml")
        self.assertEqual(row["package_context"]["reported_fix_versions"], ["1.2.4", "2.3.1"])
