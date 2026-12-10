"""Multiple advertised releases remain private observations, with no selected target."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from contrib.tickets import make_plan
from make_demo import AS_OF, HOST_1, cve, finding
from patchqueue import Policy, diagnose
from patchqueue.adapters import fix_options
from patchqueue.output import metrics

ROOT = Path(__file__).resolve().parents[1]
OPTIONS = "2.3.1, 1.2.4"


class FixOptionsTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def files(self, *docs):
        paths = []
        for i, doc in enumerate(docs):
            path = self.root / f"scan-{i}.json"
            path.write_text(json.dumps(doc))
            paths.append(path)
        return paths

    def test_all_scanners_preserve_scoped_options_with_no_selected_patch(self):
        trivy = json.loads((ROOT / "examples/trivy.json").read_text())
        trivy["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = OPTIONS
        portable = json.loads((ROOT / "examples/portable.json").read_text())
        portable["findings"][0]["package"]["fixed_version"] = OPTIONS
        aws = finding(90, HOST_1, fixed=OPTIONS)
        aws["fixAvailable"] = "NO"
        for doc in ({"findings": [aws]}, portable, trivy):
            with self.subTest(keys=list(doc)):
                path, = self.files(doc)
                args = [sys.executable, "-B", "-S", "-m", "patchqueue", "--findings", str(path),
                        "--as-of", AS_OF.isoformat()]
                report = json.loads(subprocess.check_output(args, cwd=ROOT))
                group, = report["queue"]
                row, = group["evidence"]
                ctx = row["package_context"]
                self.assertEqual(ctx["reported_fix_versions"], ["1.2.4", "2.3.1"])
                self.assertIsNone(group["fixed_version"])
                self.assertNotEqual(group["action"], "PATCH")
                brief = self.root / "brief.txt"
                subprocess.run([*args, "--format", "brief", "--output", str(brief)], cwd=ROOT, check=True)
                out = brief.read_text()
                self.assertIn(f"1.2.4, 2.3.1 for {row['advisory']} at {row['path']}", out)
                self.assertEqual("also reports no fix" in out, row["scanner"] == "inspector")
                self.assertNotIn("Review the update to", out)
                self.assertNotIn("2.3.1", json.dumps([metrics(report), make_plan([], report)]))

    def test_inspector_denial_with_alternatives_disputes_only_the_same_copy(self):
        listed = finding(81, HOST_1, fixed=OPTIONS)
        listed["fixAvailable"] = "NO"
        single = finding(82, HOST_1, advisory=cve(81), fixed="1.2.4")
        other = finding(83, HOST_1, advisory=cve(81), fixed="2.3.1", path="/other/install")
        def run(findings):
            path, = self.files({"findings": findings})
            args = [sys.executable, "-B", "-S", "-m", "patchqueue", "--findings", str(path),
                    "--as-of", AS_OF.isoformat()]
            return json.loads(subprocess.check_output(args, cwd=ROOT))["queue"]

        groups = run([listed, single, other])
        self.assertEqual(groups, run([other, single, listed]))
        disputed, = [g for g in groups if g["action"] == "VERIFY_FIX"]
        self.assertIsNone(disputed["fixed_version"])
        self.assertEqual(disputed["findings"], 2)
        by_ref = {r["finding_ref"]: r for r in disputed["evidence"]}
        self.assertTrue(by_ref[listed["findingArn"]]["fix_observation"]["reported_unavailable"])
        self.assertEqual(by_ref[single["findingArn"]]["fix_observation"]["reported_fixed_version"], "1.2.4")
        separate, = [g for g in groups if g["action"] == "PATCH"]
        self.assertEqual((separate["fixed_version"], separate["evidence"][0]["path"]), ("2.3.1", "/other/install"))
        listed["fixAvailable"] = "PARTIAL"
        self.assertTrue(any(g["action"] == "PATCH" and g["fixed_version"] == "1.2.4" for g in run([listed, single])))

    def test_two_advisories_at_one_path_keep_their_separate_alternatives(self):
        first = finding(91, HOST_1, fixed="2.3.1, 1.2.4")
        other = finding(92, HOST_1, fixed="3.1.1, 4.2.1")
        brief = self.root / "brief"
        path, = self.files({"findings": [first, other]})
        subprocess.run([sys.executable, "-B", "-S", "-m", "patchqueue", "--findings", str(path),
                        "--as-of", AS_OF.isoformat(), "--format", "brief", "--output", str(brief)], cwd=ROOT, check=True)
        lines = [line for line in brief.read_text().splitlines() if "The scanner lists" in line]
        self.assertEqual(len(lines), 2)
        for advisory, expected, excluded in ((cve(91), "1.2.4, 2.3.1", "3.1.1"), (cve(92), "3.1.1, 4.2.1", "2.3.1")):
            line, = (s for s in lines if advisory in s)
            self.assertIn(expected, line)
            self.assertNotIn(excluded, line)

    def test_replay_withholds_only_disagreeing_context_independent_of_order(self):
        doc = json.loads((ROOT / "examples/trivy-dependencies.json").read_text())
        doc["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = OPTIONS
        other = deepcopy(doc)
        row = other["Results"][0]["Vulnerabilities"][0]
        for fix, known in (("1.2.4, 2.3.1", True), ("2.3.1, 1.2.5", False), (None, False)):
            row["FixedVersion"] = fix
            for docs in ((doc, other), (other, doc), (doc, other, doc)):
                report = diagnose(self.files(*docs), policy=Policy(AS_OF))
                group, = (g for g in report["queue"] if g["package"] == "lantern-parser")
                ctx = group["evidence"][0]["package_context"]
                self.assertIn("dependency", ctx)
                self.assertEqual("reported_fix_versions" in ctx, known)
                self.assertIsNone(group["fixed_version"])

    def test_starter_omits_the_entire_list_if_a_version_is_a_wildcard(self):
        doc = json.loads((ROOT / "examples/trivy-dependencies.json").read_text())
        doc["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = "v1.2.X, 2.3.1"
        path, = self.files(doc)
        subprocess.run([sys.executable, "-B", "-S", str(ROOT / "start.py"), "local", str(path)],
                       cwd=self.root, capture_output=True, check=True)
        brief, = self.root.glob("private/run-*/brief.txt")
        self.assertNotIn("The scanner lists", brief.read_text())
        self.assertIn("lantern-codec@1.4.0", brief.read_text())

    def test_only_bounded_distinct_version_lists_are_displayed(self):
        for value in ("1.2.3", "1.2,1.2", "1.2,,1.3", "1.2,NotAvailable", "1.2,>=2.0",
                      "1.2,2.0\n", "1.2,2.0&&run", "1.x, 2.3.X", "v1.X.0,2.0.4", ",".join(str(n) for n in range(17)), ["1.0", "2.0"]):
            with self.subTest(value=value):
                self.assertEqual(fix_options(value), {})
        self.assertEqual(fix_options("1:1.2.4-3~ex1, v2.3.1+demo"), {
            "reported_fix_versions": ["1:1.2.4-3~ex1", "v2.3.1+demo"]})
