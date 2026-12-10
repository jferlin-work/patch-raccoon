"""ListCoverage scopes are not findings, and no export establishes a fleet denominator."""

from datetime import timedelta
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, AS_OF, EC2, ECR, HOST_1, HOST_2, REGION, STALE, T
from patchqueue import Policy, diagnose
from patchqueue.inputs import InputError, coverage_snapshot
from patchqueue.output import metrics, print_coverage_gaps, render


def entry(resource=HOST_1, *, kind=EC2, scan="PACKAGE", code="ACTIVE", reason="SUCCESSFUL", stamp=T, **extra):
    return {"accountId": ACCOUNT, "resourceType": kind, "scanType": scan, "resourceId": resource,
            "scanStatus": {"statusCode": code, "reason": reason}, "lastScannedAt": stamp, **extra}


class CoverageGapsTests(unittest.TestCase):
    def analyze(self, *payloads):
        with TemporaryDirectory() as directory:
            paths = [Path(directory) / str(index) for index, _ in enumerate(payloads)]
            for path, payload in zip(paths, payloads, strict=True):
                path.write_text(json.dumps(payload))
            return coverage_snapshot(paths, AS_OF, timedelta(hours=48))

    def test_dedupes_complete_scopes_but_never_collapses_different_scan_types_or_regions(self):
        scoped = entry(providerRegion=REGION)
        arn = entry(f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{HOST_1}", provider="AWS",
                    providerAccountId=ACCOUNT)
        network = entry(scan="NETWORK", providerRegion=REGION)
        elsewhere = entry(providerRegion="us-west-2")
        unresolved = entry()
        first = {"coveredResources": [scoped, network, unresolved]}
        second = {"coveredResources": [elsewhere, arn, unresolved, scoped]}
        snapshot = self.analyze(first, second)
        self.assertEqual(snapshot, self.analyze(second, first))
        self.assertEqual(snapshot["reported_scan_rows"], 7)
        self.assertEqual(snapshot["fresh_active_scan_rows"], 7)  # Legacy raw-row metric.
        self.assertEqual(snapshot["by_status"], {"ACTIVE": 7})
        self.assertIsNone(snapshot["percent_covered"])
        self.assertEqual(snapshot["scan_scope_counts"]["fresh_active"], 3)
        self.assertEqual(snapshot["identified_scan_scopes"], 3)
        self.assertEqual(snapshot["unidentified_scan_rows"], 2)
        self.assertEqual(snapshot["unidentified_scan_row_counts"]["fresh_active"], 2)
        self.assertEqual(snapshot["duplicate_scan_rows"], 2)
        self.assertEqual({row["identity_state"] for row in snapshot["unidentified_scan_evidence"]},
                         {"incomplete_identity"})

    def test_distinguishes_missing_stale_future_inactive_reported_excluded_and_conflicts(self):
        def row(i, **kwargs):
            return entry(f"i-{i:017x}", providerRegion=REGION, **kwargs)
        snapshot = self.analyze({"coveredResources": [
            row(1), row(2, stamp=STALE), row(3, stamp=(AS_OF + timedelta(hours=1)).isoformat()),
            row(4, stamp=None), row(5, code="INACTIVE", reason="EC2_INSTANCE_STOPPED"),
            row(6, code="INACTIVE", reason="EXCLUDED_BY_TAG"),
            row(7, code="INACTIVE", reason="UNSUPPORTED_OS", stamp=None),
            row(8, code=None, stamp=None), row(9), row(9, code="INACTIVE", reason="UNSUPPORTED_RUNTIME"),
            row(10, reason="PENDING_INITIAL_SCAN", stamp=None),
        ]})
        counts = snapshot["scan_scope_counts"]
        self.assertEqual(counts, {
            "fresh_active": 1, "stale_active": 1, "future_active": 1, "unknown_active": 1,
            "active_unverified": 1, "inactive": 1, "not_scanned_reported": 2, "unknown_status": 1, "conflicting_observations": 1,
        })
        self.assertEqual(sum(counts.values()), snapshot["identified_scan_scopes"])
        conflict, = [e for e in snapshot["scan_scope_evidence"] if e["state"] == "conflicting_observations"]
        self.assertEqual({row["state"] for row in conflict["observations"]},
                         {"fresh_active", "not_scanned_reported"})
        self.assertEqual(snapshot["fresh_active_scan_rows"], 2)

    def test_ecr_scope_cannot_use_a_tag_only_or_contradict_the_arn(self):
        prefix = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/demo-image"
        full = entry(f"{prefix}/sha256:" + "a" * 64, kind=ECR, code="INACTIVE", reason="SCAN_ELIGIBILITY_EXPIRED")
        incomplete = entry(prefix, kind=ECR)
        wrong_region = dict(full, providerRegion="us-west-2")
        wrong_account = entry(HOST_2, providerRegion=REGION, providerAccountId="222222222222")
        snapshot = self.analyze({"coveredResources": [full, incomplete, wrong_region, wrong_account]})
        self.assertEqual(snapshot["scan_scope_counts"]["not_scanned_reported"], 1)
        self.assertEqual(snapshot["unidentified_scan_rows"], 3)
        self.assertEqual({e["identity_state"] for e in snapshot["unidentified_scan_evidence"]},
                         {"conflicting_identity", "unverified_resource_id"})

    def test_summary_counts_raw_inactive_and_each_reason_once_per_exact_scope(self):
        def row(i, code, reason, **extra):
            return entry(f"i-{i:017x}", providerRegion=REGION, code=code, reason=reason, **extra)

        media = row(1, "INACTIVE", "UNSUPPORTED_MEDIA_TYPE")
        covered = self.analyze({"coveredResources": [
            media, media, row(1, "ACTIVE", "STALE_INVENTORY"),
            row(2, "INACTIVE", "SCAN_ELIGIBILITY_EXPIRED"),
            row(3, "INACTIVE", "UNSUPPORTED_RUNTIME"),
            row(4, "ACTIVE", "STALE_INVENTORY"),
            row(5, "ACTIVE", "SYNTHETIC_UNRECOGNIZED_PRIVATE_REASON"),
        ]})
        self.assertEqual(covered["by_status"], {"ACTIVE": 3, "INACTIVE": 4})
        # The raw status survives even when the exact scope has another review category.
        self.assertEqual(covered["scan_scope_counts"]["inactive"], 0)
        output = StringIO()
        print_coverage_gaps({"sources": {"coverage": covered}}, output)
        body = output.getvalue()
        self.assertIn("5 of 5 identified scan scopes need review", body)
        self.assertIn("3 report INACTIVE", body)
        for label in ("Unsupported media type 1", "Scan eligibility expired 1", "Unsupported runtime 1",
                      "Stale inventory 2", "Unclassified reason 1", "conflicting observations 1"):
            self.assertIn(label, body)
        self.assertIn("can overlap", body)
        self.assertNotIn("SYNTHETIC_UNRECOGNIZED_PRIVATE_REASON", body)

    def test_coverage_does_not_change_vulnerability_queue_or_operational_metrics(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, gap = root / "findings", root / "coverage"
            scan.write_text('{"findings":[]}')
            gap.write_text(json.dumps({"coveredResources": [entry(providerRegion=REGION,
                                                   code="INACTIVE", reason="UNSUPPORTED_OS")]}))
            ordinary = diagnose(scan, policy=Policy(AS_OF))
            covered = diagnose(scan, coverage=gap, policy=Policy(AS_OF))
            self.assertEqual(covered["queue"], ordinary["queue"])
            self.assertEqual(covered["diagnostics"], ordinary["diagnostics"])
            self.assertEqual(metrics(covered), metrics(ordinary))
            self.assertNotIn(ACCOUNT, json.dumps(metrics(covered)))
            for format_ in ("brief", "text"):
                output = StringIO()
                render(covered, format_, output)
                self.assertIn("1 of 1 identified scan scopes need review", output.getvalue())
                self.assertIn("1 explicitly reported not scanned", output.getvalue())
                self.assertNotIn(ACCOUNT, output.getvalue())

    def test_same_state_new_timestamps_do_not_conflict_and_impossible_pair_does(self):
        both = self.analyze({"coveredResources": [
            entry(providerRegion=REGION), entry(providerRegion=REGION, stamp=AS_OF.isoformat()),
            entry(HOST_2, providerRegion=REGION, reason="SCAN_ELIGIBILITY_EXPIRED"),
            entry(reason="SCAN_ELIGIBILITY_EXPIRED"),
        ]})
        self.assertEqual(both["scan_scope_counts"]["fresh_active"], 1)
        self.assertEqual(both["scan_scope_counts"]["conflicting_observations"], 1)
        self.assertEqual(both["scan_scope_counts"]["not_scanned_reported"], 0)
        self.assertEqual(both["unidentified_scan_row_counts"]["conflicting_observations"], 1)


    def test_recent_check_does_not_count_as_a_successful_scan(self):
        snapshot = self.analyze({"coveredResources": [
            entry(HOST_1, providerRegion=REGION, reason="STALE_INVENTORY"),
            entry(HOST_2, providerRegion=REGION, reason=None),
        ]})
        self.assertEqual(snapshot["fresh_active_scan_rows"], 2)  # Legacy row count only.
        self.assertEqual(snapshot["scan_scope_counts"]["fresh_active"], 0)
        self.assertEqual(snapshot["scan_scope_counts"]["active_unverified"], 2)

    def test_paginated_single_input_is_still_rejected(self):
        with self.assertRaisesRegex(InputError, "pagination token present"):
            self.analyze({"coveredResources": [], "nextToken": "synthetic-token"})
