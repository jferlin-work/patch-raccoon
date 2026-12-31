"""Synthetic end-to-end Inspector, ECR evidence and KEV cases."""

from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from patchqueue.api import diagnose
from patchqueue.ecr_evidence import SCHEMA
from patchqueue.inputs import InputError
from patchqueue.triage import Policy

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
SCOPE = {"account": "111111111111", "region": "us-east-1", "repository": "web"}
IMAGE = {**SCOPE, "digest": "sha256:" + "a" * 64, "tags": ["keep-prod", "ordinary"],
         "pushed_at": "2026-12-05T20:00:00Z", "last_recorded_pull_at": "2026-12-07T19:59:00Z"}
CONFIG = {"schema": SCHEMA, "observed_at": "2026-12-09T19:00:00Z", "images": [IMAGE],
          "reviewed_protected_tag_patterns": ["keep*"],
          "lifecycle_receipts": [{**SCOPE, "operation": "GetLifecyclePolicy",
                                  "result": "LifecyclePolicyNotFoundException"}]}
POLICY = Policy(datetime.fromisoformat("2026-12-09T20:00:00+00:00"))


class EcrEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(TemporaryDirectory())
        self.path = Path(self.tmp) / "evidence.json"
        self.config = deepcopy(CONFIG)

    def write(self):
        self.path.write_text(json.dumps(self.config), encoding="utf-8")

    def report(self, kev=True):
        self.write()
        return diagnose(findings=EXAMPLES / "inspector.json", ecr_image_evidence=self.path, policy=POLICY,
                        kev=EXAMPLES / "kev.json" if kev else None)

    def test_protected_tag_limits_apply_before_matching(self):
        with patch("patchqueue.ecr_evidence.MAX_TAGS_PER_IMAGE", 1):
            with self.assertRaisesRegex(InputError, "image tags"):
                self.report()
        with patch("patchqueue.ecr_evidence.MAX_PROTECTED_PATTERNS", 0):
            with self.assertRaisesRegex(InputError, "reviewed tag patterns"):
                self.report()
        self.config["images"].append({**IMAGE, "repository": "second"})
        with patch("patchqueue.ecr_evidence.MAX_TAG_COMPARISONS", 4):
            self.assertEqual(len(self.report()["ecr_image_evidence"]["images"]), 2)
        with patch("patchqueue.ecr_evidence.MAX_TAG_COMPARISONS", 3):
            with self.assertRaisesRegex(InputError, "comparison budget"):
                self.report()

    def test_duplicate_tags_share_comparison_budget(self):
        self.config["images"][0]["tags"] = ["keep-prod", "keep-prod"]
        self.config["reviewed_protected_tag_patterns"] = ["keep*", "keep*"]
        with patch("patchqueue.ecr_evidence.MAX_TAGS_PER_IMAGE", 1):
            with self.assertRaisesRegex(InputError, "image tags"):
                self.report()
        with patch("patchqueue.ecr_evidence.MAX_PROTECTED_PATTERNS", 1):
            with self.assertRaisesRegex(InputError, "reviewed tag patterns"):
                self.report()
        with patch("patchqueue.ecr_evidence.MAX_TAG_COMPARISONS", 1):
            self.assertEqual(self.report()["ecr_image_evidence"]["images"][0]["matched_protected_tags"], ["keep-prod"])
                      
    def test_evidence_is_separate_and_exact(self):
        self.config["images"] += [{**IMAGE, "account": "222222222222"}, {**IMAGE, "region": "us-west-2"},
                                  {**IMAGE, "repository": "other"}, {**IMAGE, "digest": "sha256:" + "c" * 64}]
        result = self.report()
        report = result.pop("ecr_image_evidence")
        baseline = diagnose(findings=EXAMPLES / "inspector.json", policy=POLICY, kev=EXAMPLES / "kev.json")
        self.assertEqual(result, baseline)
        matching = next(i for i in report["images"] if all(i[k] == v for k, v in SCOPE.items())
                        and i["digest"] == IMAGE["digest"])
        self.assertEqual(matching["last_pushed"]["age_days"], 4)
        self.assertEqual(matching["last_recorded_pull"]["age_days"], 2)
        self.assertEqual(matching["matched_protected_tags"], ["keep-prod"])
        self.assertEqual(matching["lifecycle_policy"]["state"], "absent")
        self.assertEqual(sum(i["lifecycle_policy"]["state"] == "unknown" for i in report["images"]), 3)
        self.assertEqual(len(report["diagnostics"]), 1)
        self.assertEqual(len(report["diagnostics"][0]["findings"]), 2)

    def test_missing_future_and_inconclusive_policy_never_infer_facts(self):
        row = self.config["images"][0]
        row.pop("tags")
        row.pop("pushed_at")
        row["last_recorded_pull_at"] = "2026-12-09T19:59:00Z"  # after capture, before report
        for result in ("AccessDeniedException", "RepositoryNotFoundException", "Success"):
            with self.subTest(result=result):
                self.config["lifecycle_receipts"][0]["result"] = result
                report = self.report()["ecr_image_evidence"]
                image = report["images"][0]
                self.assertEqual(image["lifecycle_policy"]["state"], "present" if result == "Success" else "unknown")
                self.assertEqual(image["last_pushed"]["state"], "missing")
                self.assertIsNone(image["last_recorded_pull"]["age_days"])
                self.assertEqual(image["last_recorded_pull"]["state"], "future")
                self.assertEqual(image["protection_state"], "unknown")
                self.assertFalse(report["diagnostics"])

    def test_stale_and_future_capture_suppress_diagnostic(self):
        for date, state in (("2026-12-06T00:00:00Z", "stale"), ("2026-12-10T00:00:00Z", "future")):
            with self.subTest(state=state):
                self.config["observed_at"] = date
                report = self.report()["ecr_image_evidence"]
                self.assertEqual(report["capture_state"], state)
                self.assertFalse(report["diagnostics"])

    def test_tag_is_not_assumed_protected_and_catalog_is_optional(self):
        self.assertFalse(self.report(kev=False)["ecr_image_evidence"]["diagnostics"])
        self.config.pop("reviewed_protected_tag_patterns")
        report = self.report()["ecr_image_evidence"]
        self.assertEqual(report["images"][0]["protection_state"], "unknown")
        self.assertFalse(report["diagnostics"])

    def test_reject_duplicate_instead_of_cherry_picking(self):
        self.config["images"].append({**IMAGE, "tags": []})
        with self.assertRaisesRegex(InputError, "duplicate exact images"):
            self.report()

    def test_cli_requires_private_output_and_refuses_overwriting_input(self):
        self.write()
        command = [sys.executable, "-S", "-m", "patchqueue", "--findings", str(EXAMPLES / "inspector.json"),
                   "--ecr-image-evidence", str(self.path), "--as-of", POLICY.as_of.isoformat()]
        for suffix, expected in (([], "private --output"), (["--output", str(self.path)], "also an input file")):
            result = subprocess.run(command + suffix, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn(expected, result.stderr)
            self.assertFalse(result.stdout)
        out = self.path.with_name("report.json")
        result = subprocess.run(command + ["--output", str(out)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ecr_image_evidence", json.loads(out.read_text(encoding="utf-8")))

    def test_cli_brief_and_text_show_only_the_protected_finding_summary(self):
        self.write()
        command = [sys.executable, "-S", "-m", "patchqueue", "--findings", str(EXAMPLES / "inspector.json"),
                   "--ecr-image-evidence", str(self.path), "--as-of", POLICY.as_of.isoformat(),
                   "--kev", str(EXAMPLES / "kev.json")]
        baseline = self.report()
        warning = baseline["ecr_image_evidence"]["diagnostics"][0]
        for fmt in ("brief", "text"):
            with self.subTest(format=fmt):
                out = self.path.with_name(fmt)
                result = subprocess.run(command + ["--format", fmt, "--output", str(out)], cwd=ROOT,
                                        capture_output=True, text=True, check=True)
                line, = [line for line in out.read_text().splitlines() if "on protected images" in line]
                self.assertIn("2 known-exploited findings", line)
                self.assertIn("Action IDs:", line)
                self.assertIn("private JSON", line)
                self.assertTrue(any(action["id"] in line for action in baseline["queue"]))
                self.assertNotIn(warning["account"], line)
                self.assertNotIn(warning["digest"], line)
                for row in warning["findings"]:
                    self.assertNotIn(row["finding_ref"], line)
                self.assertNotIn("keep-prod", out.read_text())
                self.assertEqual(result.stdout, "")
                self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        for fmt in ("brief", "text", "markdown", "csv", "metrics-jsonl", "csv-detail", "summary-csv"):
            with self.subTest(rejected_format=fmt):
                suffix = ["--output", str(self.path.with_name("rejected"))] if fmt in (
                    "metrics-jsonl", "csv-detail", "summary-csv") else []
                result = subprocess.run(command + ["--format", fmt, *suffix], cwd=ROOT,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_human_summary_does_not_show_a_stale_or_catalogless_warning(self):
        from io import StringIO
        from patchqueue.output import render

        reports = [self.report(kev=False)]
        self.config["observed_at"] = "2026-12-01T20:00:00Z"
        reports.append(self.report())
        for report in reports:
            for fmt in ("brief", "text"):
                out = StringIO()
                render(report, fmt, out)
                self.assertNotIn("on protected images", out.getvalue())

    def test_protected_summary_does_not_link_an_unbound_or_unrelated_kev_action(self):
        from io import StringIO
        from patchqueue.output import print_protected_image_findings

        report = self.report()
        diag = report["ecr_image_evidence"]["diagnostics"][0]
        refs = {entry["finding_ref"] for entry in diag["findings"]}
        exact = next(group for group in report["queue"] if any(row["finding_ref"] in refs for row in group["evidence"]))
        unbound = deepcopy(exact)
        unbound["id"] = "unbound-test-action"
        unrelated = deepcopy(exact)
        unrelated["id"] = "unrelated-test-action"
        for row in unbound["evidence"]:
            row["remediation_evidence"]["basis"] = "inspector_image_without_digest_binding"
        for row in unrelated["evidence"]:
            row["kev_cves"] = ["CVE-2099-9555555"]
        report["queue"] = [unbound, unrelated, exact]
        out = StringIO()
        print_protected_image_findings(report, out)
        self.assertIn(exact["id"], out.getvalue())
        self.assertNotIn(unbound["id"], out.getvalue())
        self.assertNotIn(unrelated["id"], out.getvalue())
