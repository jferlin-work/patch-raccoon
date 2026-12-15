"""Ordering must surface live shared changes without erasing uncertainty."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from patchqueue import Policy, diagnose
from patchqueue.triage import P0, P1, P2
from make_demo import AS_OF, ECR, STALE, cve, finding, target


def image(i):
    return f"sample-{i}@sha256:{i:064x}"


class ActionRankTests(unittest.TestCase):
    def diagnose(self, findings, workloads, kev=()):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan, inventory, exploits = (root / name for name in ("scan", "inventory", "kev"))
            for path, payload in ((scan, {"findings": findings}),
                                  (inventory, {"workloads": workloads}),
                                  (exploits, {"vulnerabilities": [{"cveID": cve(i)} for i in kev]})):
                path.write_text(json.dumps(payload))
            return diagnose(scan, workloads=inventory, kev=exploits if kev else None, policy=Policy(AS_OF))["queue"]

    def test_live_patch_surfaces_above_twenty_unmatched_critical_singles(self):
        unmatched = [
            finding(i, image(i), kind=ECR, severity="CRITICAL", package=f"unmatched-{i}",
                    image_count=10, inspector_score=9.9)
            for i in range(1, 22)
        ]
        grouped = [finding(i, image(resource), kind=ECR, package="shared-pin")
                   for i, resource in ((22, 22), (23, 23), (24, 23))]
        workloads = [target(image(i), f"worker-{i}", kind=ECR, env="nonprod",
                            change_target="workers/build") for i in (22, 23)]
        queue = self.diagnose(unmatched + grouped, workloads)
        self.assertGreater(len(queue), 20)
        self.assertEqual({item["priority"] for item in queue}, {P2})
        self.assertEqual((queue[0]["package"], queue[0]["action"], queue[0]["findings"], queue[0]["assets"]),
                         ("shared-pin", "PATCH", 3, 2))
        self.assertTrue(all(row["workload_live_confirmed"] for row in queue[0]["evidence"]))
        self.assertTrue(all(not row["workload_live_confirmed"] for item in queue[1:] for row in item["evidence"]))

    def test_rank_within_tier_uses_coverage_then_stable_old_tiebreakers(self):
        plans = [
            ("larger-finding-count", [40, 40, 40], True, None),
            ("larger-asset-count", [41, 42], True, None),
            ("one-asset", [43, 43], True, None),
            ("inactive", [44, 45, 45, 45], False, None),
            ("stale", [46], True, STALE),
        ]
        findings, workloads = [], []
        sequence = 52
        for name, resources, deployed, observed_at in plans:
            for resource in resources:
                findings.append(finding(sequence, image(resource), kind=ECR, package=name,
                                        inspector_score=9.9 if name == "one-asset" else 4.5))
                sequence += 1
            for resource in set(resources):
                timing = {"observed_at": observed_at} if observed_at is not None else {}
                workloads.append(target(image(resource), name, kind=ECR, env="nonprod",
                                        deployed=deployed, change_target=f"example/{name}", **timing))
        findings.append(finding(99, image(99), kind=ECR, package="known-exploited"))
        result = self.diagnose(findings, workloads, kev=(99,))
        self.assertEqual([(item["priority"], item["package"]) for item in result],
                         [(P1, "known-exploited"), *((P2, name) for name, *_ in plans)])
        shuffled = self.diagnose(list(reversed(findings)), list(reversed(workloads)), kev=(99,))
        self.assertEqual([item["id"] for item in result], [item["id"] for item in shuffled])


    def test_confirmed_patch_and_disputed_deployment_keep_distinct_evidence(self):
        public, inactive = image(101), image(102)
        findings = [
            finding(101, public, kind=ECR, severity="HIGH", package="confirmed-patch"),
            finding(102, inactive, kind=ECR, severity="CRITICAL", package="inactive-no-fix",
                    fixed="NotAvailable", image_count=2),
        ]
        workloads = [
            target(public, "live", kind=ECR, exposure="public", change_target="app/build"),
            target(inactive, "inactive", kind=ECR, owner=None, exposure="unknown",
                   criticality="unknown", deployed=False, change_target="other/build"),
        ]

        queue = self.diagnose(findings, workloads, kev=(101,))
        self.assertEqual([(row["priority"], row["action"], row["change_target"]) for row in queue],
                         [(P0, "PATCH", "app/build"), (P2, "MITIGATE", None)])
        live, conflict = (row["evidence"][0] for row in queue)
        self.assertEqual(live["reasons"], [
            "known_exploitation_on_live_high_impact_workload", "epss_unknown",
        ])
        self.assertEqual(conflict["reasons"], [
            "material_context_gap_or_severity_needs_review",
            "deployment_reported_inactive", "exposure_unknown", "criticality_unknown", "owner_unknown",
            "asset_usage_seen_while_workload_reported_inactive",
            "epss_unknown", "package_fix_reported_unavailable",
        ])
        self.assertTrue(live["workload_live_confirmed"])
        self.assertFalse(conflict["workload_live_confirmed"])
        self.assertTrue(conflict["asset_live_positive"])
        self.assertFalse(conflict["package_runtime_observed"])
