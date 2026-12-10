import copy
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from contrib.gcp_occurrences import convert, main
from patchqueue.inputs import InputError

IMAGE = "us-docker.pkg.dev/sample-project/example/web@sha256:" + "a" * 64
ROOT = Path(__file__).resolve().parents[1]


def sample():
    return {
        "kind": "VULNERABILITY", "name": "projects/sample-project/occurrences/synthetic-1",
        "resourceUri": "https://" + IMAGE, "noteName": "projects/example/notes/CVE-2099-1000",
        "createTime": "2026-01-01T00:00:00Z",
        "vulnerability": {"severity": "CRITICAL", "packageIssue": [
            {"affectedPackage": "sample-lib", "affectedVersion": {"name": "1.2", "revision": "3", "epoch": 2},
             "fixedVersion": {"name": "1.3", "revision": "1", "epoch": 2}, "packageType": "OS",
             "effectiveSeverity": "HIGH", "fileLocation": [{"filePath": "/example/lib"}]},
            {"affectedPackage": "other-lib", "affectedVersion": {"name": "4.2"},
             "fixedVersion": {"kind": "MAXIMUM"}, "fixAvailable": False, "effectiveSeverity": "LOW"},
        ]},
    }


class GCPOccurrencesTest(unittest.TestCase):
    def test_raw_shapes_and_source_provenance(self):
        item = sample()
        base, counts = convert({"occurrences": [item]}, IMAGE)
        for variant in ([item], {"occurrences": [item], "unreachable": []}, {"vulnerabilities": {"CRITICAL": [item]}},
                        [{"vulnerabilities": {"CRITICAL": [item]}}]):
            self.assertEqual(convert(variant, IMAGE), (base, counts))
        report, counts = convert([{"kind": "DISCOVERY"}, item], IMAGE)
        self.assertEqual(counts, {"vulnerability_occurrences": 1, "other_occurrences_skipped": 1,
                                  "package_records": 2})
        records = {x["package"]["name"]: x for x in report["findings"]}
        fixed = records["sample-lib"]
        self.assertEqual((fixed["severity"], fixed["package"]["reported_version"],
                          fixed["package"]["fixed_version"]), ("HIGH", "2:1.2-3", "2:1.3-1"))
        self.assertEqual(fixed["asset"]["resource_id"], IMAGE)
        self.assertEqual(fixed["package"]["evidence_kind"], "unknown")
        self.assertEqual(fixed["package"]["path"], "/example/lib")
        self.assertNotIn("first_observed_at", fixed)
        self.assertTrue(fixed["id"].startswith(item["name"] + ":"))
        self.assertEqual(records["other-lib"]["package"]["fixed_version"], "no fix")
        item["vulnerability"]["packageIssue"].reverse()
        self.assertEqual(convert([item], IMAGE)[0]["findings"], base["findings"])

    def test_fails_closed_for_incomplete_wrong_or_unrecognized_input(self):
        item = sample()
        wrong = copy.deepcopy(item)
        wrong["resourceUri"] = "https://" + IMAGE[:-1] + "b"
        missing = copy.deepcopy(item)
        missing["vulnerability"]["packageIssue"] = []
        vex = copy.deepcopy(item)
        vex["vulnerability"]["vexAssessment"] = {"state": "NOT_AFFECTED"}
        for variant in ({}, {"Results": []}, [vex], {"occurrences": [item], "nextPageToken": "more"},
                        {"occurrences": [item], "unreachable": ["test-location"]}, [item, item],
                        [wrong], [missing], [{"kind": "DISCOVERY"}]):
            with self.subTest(variant=variant):
                with self.assertRaises(InputError):
                    convert(variant, IMAGE)
        with self.assertRaises(InputError):
            convert([], IMAGE.split("@")[0] + ":latest")
        self.assertEqual(convert({"occurrences": []}, IMAGE)[1]["package_records"], 0)

    def test_withholds_different_package_targets_and_conflicting_records(self):
        item = sample()
        issue = item["vulnerability"]["packageIssue"][0]
        issue["fixedPackage"] = "different-package"
        record = next(x for x in convert([item], IMAGE)[0]["findings"] if x["severity"] == "HIGH")
        self.assertNotIn("fixed_version", record["package"])
        conflict = copy.deepcopy(issue)
        conflict["effectiveSeverity"] = "CRITICAL"
        item["vulnerability"]["packageIssue"].append(conflict)
        with self.assertRaisesRegex(InputError, "Conflicting package"):
            convert([item], IMAGE)

    def test_minimal_is_informational_and_oversize_output_is_not_published(self):
        item = sample()
        item["vulnerability"]["packageIssue"][0]["effectiveSeverity"] = "MINIMAL"
        report, _ = convert([item], IMAGE)
        self.assertIn("INFORMATIONAL", {x["severity"] for x in report["findings"]})
        with TemporaryDirectory() as temp:
            work = Path(temp)
            raw = work / "raw.json"
            raw.write_text(json.dumps([item]))
            previous = Path.cwd()
            try:
                os.chdir(work)
                with patch("contrib.gcp_occurrences.MAX_JSON_BYTES", 30):
                    self.assertEqual(main([str(raw), "--image", IMAGE]), 2)
                self.assertEqual(list((work / "private").iterdir()), [])
                self.assertTrue(raw.is_file())
            finally:
                os.chdir(previous)

    def test_cli_runs_offline_and_ranks_result_without_overwriting(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            export = work / "capture.json"
            export.write_text(json.dumps({"occurrences": [sample()]}))
            # An empty PATH eliminates any external cloud CLI, proving this is a local workflow.
            env = {**os.environ, "PATH": "", "PYTHONPATH": str(ROOT)}
            command = [sys.executable, "-S", "-m", "contrib.gcp_occurrences", str(export), "--image", IMAGE]
            run = lambda args: subprocess.run(args, cwd=work, env=env, text=True, capture_output=True)
            converted = run(command)
            self.assertEqual(converted.returncode, 0, converted.stderr)
            self.assertIn("Coverage has not been verified", converted.stdout)
            dest = work / "private/gcp-portable.json"
            original = dest.read_bytes()
            self.assertEqual(run(command).returncode, 2)
            self.assertEqual(dest.read_bytes(), original)
            result = run([sys.executable, "-S", str(ROOT / "start.py"), "local", str(dest)])
            self.assertEqual(result.returncode, 0, result.stderr)
            brief, = (work / "private").glob("run-*/brief.txt")
            self.assertIn("sample-lib", brief.read_text())
            self.assertIn("other-lib", brief.read_text())
            self.assertNotIn(IMAGE, brief.read_text())
