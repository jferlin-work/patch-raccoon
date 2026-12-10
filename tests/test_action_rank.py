"""Ordering must surface live shared changes without erasing uncertainty."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from patchqueue import Policy, diagnose
from patchqueue.triage import P1, P2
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
