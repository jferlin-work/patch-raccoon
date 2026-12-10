"""Contradictory scanner identities and lifecycle evidence through the public entry points."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, AS_OF, EC2, ECR, HOST_1, REGION, WEB, finding, target
from patchqueue import Policy, diagnose


class InspectorIdentityTests(unittest.TestCase):
    def decision(self, row, workload):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            findings = root / "findings.json"
            inventory = root / "workloads.json"
            findings.write_text(json.dumps({"findings": [row]}))
            inventory.write_text(json.dumps({"workloads": [workload]}))
            report = diagnose(findings, workloads=inventory, policy=Policy(AS_OF))
        return report["queue"][0]["evidence"][0]

    def test_conflicting_scope_or_image_identity_withholds_workload_evidence(self):
        hashed = WEB.split("@")[1]
        for issue in ("region", "account", "plain_digest", "arn_digest", "arn_repository",
                      "arn_account", "arn_region", "ec2_region"):
            with self.subTest(issue=issue):
                kind, resource_id = (EC2, HOST_1) if issue == "ec2_region" else (ECR, WEB)
                row = finding(1, resource_id, kind=kind, severity="CRITICAL",
                              reachable="REACHABLE", reason="PROCESS_OBSERVED_IN_EC2_RUNTIME", image_count=1)
                resource = row["resources"][0]
                workload = target(resource_id, "example", kind=kind)
                if issue in {"region", "ec2_region"}:
                    resource["region"] = workload["region"] = "eu-central-1"
                elif issue == "account":
                    row["awsAccountId"] = workload["account"] = "222222222222"
                elif issue == "plain_digest":
                    resource["id"] = "sha256:" + "c" * 64
                else:
                    region = "eu-central-1" if issue == "arn_region" else REGION
                    account = "222222222222" if issue == "arn_account" else ACCOUNT
                    repo = "other" if issue == "arn_repository" else "web"
                    image_hash = "sha256:" + "c" * 64 if issue == "arn_digest" else hashed
                    resource["id"] = f"arn:aws:ecr:{region}:{account}:repository/{repo}/{image_hash}"
                decision = self.decision(row, workload)
                self.assertIsNone(decision["workload"])
                self.assertFalse(decision["workload_live_confirmed"])
                self.assertFalse(decision["package_runtime_observed"])
                self.assertFalse(decision["runtime"]["fresh_positive"])
                self.assertFalse(decision["asset_live_positive"])
                self.assertEqual(decision["priority"], "P2_VERIFY")
                self.assertEqual(decision["unverified_resource"]["id"], resource["id"])
                if kind == EC2:
                    self.assertEqual(decision["remediation_surface"], "verify_artifact_source")

    def test_conflicting_digest_cannot_share_a_local_action_with_a_verified_image(self):
        known = finding(1, WEB, kind=ECR)
        conflict = finding(2, WEB, kind=ECR)
        conflict["resources"][0]["id"] = "sha256:" + "e" * 64
        with TemporaryDirectory() as directory:
            path = Path(directory) / "findings.json"
            path.write_text(json.dumps({"findings": [known, conflict]}))
            result = diagnose(path, policy=Policy(AS_OF))
        self.assertEqual([row["findings"] for row in result["queue"]], [1, 1])

    def test_consistent_native_image_arn_and_legacy_opaque_ids_still_bind(self):
        row = finding(1, WEB, kind=ECR, severity="CRITICAL")
        prefix = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/web"
        for value in (prefix, prefix + "/" + WEB.split("@")[1], "opaque-id"):
            with self.subTest(value=value):
                row["resources"][0]["id"] = value
                if value == "opaque-id":
                    row["findingArn"] = "legacy-finding"
                decision = self.decision(row, target(WEB, "example", kind=ECR))
                self.assertEqual((decision["workload"], decision["priority"]), ("example", "P1_NEXT"))


if __name__ == "__main__":
    unittest.main()
