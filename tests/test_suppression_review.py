"""Local notes apply only to supplied suppressed finding identities."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import AS_OF, HOST_1, arn, finding
from patchqueue import Policy, diagnose
from patchqueue.inputs import InputError
from patchqueue.output import metrics
from patchqueue.suppressions import FORMAT
from test_brief import cli


class SuppressionReviewTests(unittest.TestCase):
    def test_exact_matches_unknowns_and_distinct_flags_without_leaking_notes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            findings, review, output = (root / name for name in ("findings", "review", "output"))
            findings.write_text(json.dumps({"findings": [
                finding(i, HOST_1, status="SUPPRESSED" if i < 5 else "ACTIVE") for i in range(1, 6)
            ]}))
            entries = [
                {"finding_arn": arn(1), "reason": " ", "review_by": "2026-12-01T00:00:00Z"},
                {"finding_arn": arn(2), "reason": "=PRIVATE\nreview", "review_by": AS_OF.isoformat()},
                {"finding_arn": arn(3)},
                {"finding_arn": arn(5), "reason": "ignored active"},
                {"finding_arn": arn(6), "reason": "ignored absent"},
            ]
            review.write_text(json.dumps({"format": FORMAT, "reviews": entries}))
            policy = Policy(AS_OF)
            report = diagnose(findings, suppression_review=review, policy=policy)
            plain = diagnose(findings, policy=policy)
            self.assertEqual(report["queue"], plain["queue"])
            self.assertEqual(metrics(report), metrics(plain))
            self.assertNotIn("suppression_review", plain)
            evidence = report["suppression_review"]
            self.assertEqual(evidence["counts"], {"matched": 3, "missing_metadata": 1, "reason_unknown": 2,
                "explicit_no_reason": 1, "review_by_unknown": 2, "past_review": 1, "not_matched": 2})
            self.assertEqual(evidence["findings"][arn(1)]["flags"], ["explicit_no_reason", "past_review"])
            self.assertEqual(evidence["findings"][arn(2)]["flags"], [])
            self.assertNotIn(arn(5), evidence["findings"])
            args = ("--findings", findings, "--suppression-review", review, "--as-of", AS_OF.isoformat())
            cli(*args, "--format", "brief", "--output", output)
            body = output.read_text()
            self.assertIn("1 explicitly blank reason; 1 past review-by", body)
            self.assertNotIn("PRIVATE", body)
            self.assertNotIn(arn(1), body)
            self.assertEqual(cli(*args, "--format", "json", check=False).returncode, 2)
            self.assertEqual(cli(*args, "--output", review, check=False).returncode, 2)

            for invalid in ("2026-12-01", "2026-12-01T00:00:00-05:00", "2026-02-30T00:00:00Z"):
                with self.subTest(invalid=invalid):
                    review.write_text(json.dumps({"format": FORMAT, "reviews": [
                        {"finding_arn": arn(1), "review_by": invalid}
                    ]}))
                    with self.assertRaisesRegex(InputError, "review_by"):
                        diagnose(findings, suppression_review=review, policy=policy)
