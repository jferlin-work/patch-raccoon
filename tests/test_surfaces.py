"""Synthetic remediation and rollout evidence through the normal local entry points."""

import csv
import io
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from make_demo import AS_OF, ECR, HOST_1, STALE, T, WEB, cve, finding, target
from patchqueue.inputs import InputError
from patchqueue.output import render
from patchqueue.triage import Policy, run


class SurfaceTests(unittest.TestCase):
    def report(self, *documents, workloads=None, digest_map=None):
        with TemporaryDirectory() as directory:
            root = Path(directory)

            def write(name, payload):
                path = root / name
                path.write_text(json.dumps(payload), encoding="utf-8")
                return path

            sources = [write(f"report-{i}.json", doc) for i, doc in enumerate(documents)]
            inventory = write("workloads.json", {"workloads": workloads}) if workloads is not None else None
            return run(findings=sources, workloads=inventory, kev_path=None, epss_path=None, coverage=[],
                       digest_map=write("digest-map.json", digest_map) if digest_map is not None else None,
                       policy=Policy(AS_OF))

    def output(self, report, fmt):
        stream = io.StringIO()
        render(report, fmt, stream)
        return stream.getvalue()

    def test_ec2_ami_is_optional_private_provenance(self):
        hosts = [finding(i, HOST_1) for i in (1, 2, 3)]
        ami = "ami-00000000000000001"
        for item, value in zip(hosts, (ami, "ami-fake/do-not-copy", None)):
            item["resources"][0]["details"] = {"awsEc2Instance": {"imageId": value, "keyName": "private-sentinel"}}
        report = self.report({"findings": hosts})
        by_cve = {r["advisory"]: r for group in report["queue"] for r in group["evidence"]}
        for i in (1, 2, 3):
            row = by_cve[cve(i)]
            self.assertEqual(row["remediation_surface"], "ec2_instance_package")
            expected = {"basis": "inspector_resource"}
            if i == 1:
                expected["ec2_launch_ami"] = ami
            self.assertEqual(row["remediation_evidence"], expected)
        self.assertNotIn("private-sentinel", json.dumps(report))
        self.assertNotIn("do-not-copy", json.dumps(report))
        for fmt in ("csv", "text", "markdown"):
            output = self.output(report, fmt)
            self.assertIn("launch_ami_reported", output)
            self.assertNotIn(ami, output)
        self.assertNotIn("remediation", self.output(report, "metrics-jsonl"))

    def test_only_fresh_observed_ecs_digest_adds_a_rollout(self):
        inventories = [target(WEB, "ecs-current", kind=ECR), target(WEB, "ecs-stale", kind=ECR, observed_at=STALE),
                       target(WEB, "generic", kind=ECR), target(WEB, "inactive", kind=ECR, deployed=False)]
        for entry in inventories[:2]:
            entry["deployment_source"] = "ecs_describe_tasks"
        image = finding(1, WEB, kind=ECR, image_count=4)
        report = self.report({"findings": [image]}, workloads=inventories)
        rows = [r for group in report["queue"] for r in group["evidence"]]
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertEqual(row["remediation_surface"], "ecr_image_build")
            self.assertEqual(row["remediation_evidence"]["basis"], "inspector_repository_digest")
            self.assertFalse(row["package_runtime_observed"])
            self.assertEqual(row["remediation_evidence"].get("rollout_observation"),
                             "ecs_running_image_digest" if row["workload"] == "ecs-current" else None)
        exported = list(csv.DictReader(io.StringIO(self.output(report, "csv"))))
        self.assertEqual({r["remediation_surfaces"] for r in exported}, {"ecr_image_build"})
        self.assertEqual(sum("ecs_running_image_digest" in r["remediation_evidence"] for r in exported), 1)
        del image["resources"][0]["details"]["awsEcrContainerImage"]["imageHash"]
        unbound = self.report({"findings": [image]}, workloads=inventories)["queue"][0]["evidence"][0]
        self.assertEqual(unbound["remediation_evidence"], {"basis": "inspector_image_without_digest_binding"})
        self.assertIsNone(unbound["workload"])

    def test_platform_match_alone_cannot_report_observed_ecs_child_digest(self):
        parent_digest = "sha256:" + "9" * 64
        repository, digest = WEB.split("@")
        platform = {"os": "linux", "architecture": "amd64"}
        inventory = target(f"{repository}@{parent_digest}", "synthetic-workload", kind=ECR)
        inventory.update(platform=platform, deployment_source="ecs_describe_tasks")
        mapping = {"format": "patch-raccoon/digest-map/v1", "images": [{
            "account": inventory["account"], "region": inventory["region"], "repository": repository,
            "index_digest": parent_digest, "observed_at": T,
            "manifests": [{"platform": platform, "digest": digest,
                           "mediaType": "application/vnd.oci.image.manifest.v1+json"}],
        }]}
        document = {"findings": [finding(1, WEB, kind=ECR)]}
        with self.assertRaisesRegex(InputError, "observed ECR image digest"):
            self.report(document, workloads=[inventory], digest_map=mapping)
        for fields, basis, rollout in (({"deployment_source": "workload_inventory"}, "platform_child", None),
                                       ({"running_digest": digest}, "observed_child", "ecs_running_image_digest")):
            with self.subTest(basis=basis):
                report = self.report(document, workloads=[{**inventory, **fields}], digest_map=mapping)
                row = report["queue"][0]["evidence"][0]
                self.assertEqual(row["image_identity_basis"], basis)
                self.assertEqual(row["remediation_evidence"].get("rollout_observation"), rollout)

    def test_portable_and_unbound_scanner_context(self):
        assets = [("APPLICATION", "app", "application_dependency"), ("FILESYSTEM", "fs", "filesystem_artifact"),
                  ("CONTAINER_IMAGE", WEB, "container_image_build"), ("HOST", "host", "host_package")]
        findings = [{"id": str(i), "advisory": cve(i), "severity": "HIGH",
                     "asset": {"resource_type": kind, "resource_id": resource},
                     "package": {"name": "pkg", "reported_version": "1"}}
                    for i, (kind, resource, _) in enumerate(assets)]
        result = {"Type": "deb", "Vulnerabilities": [{"VulnerabilityID": cve(9), "PkgName": "pkg",
                                                      "InstalledVersion": "1", "Severity": "HIGH"}]}
        trivy = {"SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": WEB, "Results": [result]}
        report = self.report({"format": "patch-raccoon/v1", "source": "synthetic", "findings": findings},
                             trivy, {**trivy, "Metadata": {"RepoDigests": [WEB]}})
        rows = [r for group in report["queue"] for r in group["evidence"]]
        self.assertCountEqual([(r["remediation_surface"], r["remediation_evidence"]["basis"]) for r in rows],
                              [(surface, "portable_asset") for _, _, surface in assets] + [
                                  ("verify_artifact_source", "unbound_scanner_report"),
                                  ("container_image_build", "trivy_repository_digest"),
                              ])

    def test_active_exclusion_units_partition_legacy_totals(self):
        inputs = [finding(i, HOST_1) for i in range(1, 6)]
        # Repeated unsupported resources consume two resource occurrences, not two findings.
        inputs[0]["resources"] = [{"type": "AWS_LAMBDA_FUNCTION"}, {"type": "untrusted-label"}]
        for row, variant in zip(inputs[1:], ("CODE_VULNERABILITY", "NETWORK_REACHABILITY",
                                            "untrusted-label", "CODE_VULNERABILITY")):
            row.update(type=variant, resources=[{"type": "AWS_LAMBDA_FUNCTION"}])
        inputs[-1]["status"] = "CLOSED"
        report = self.report({"findings": inputs})
        expected = {"excluded_resource_type": 2, "excluded_lambda_package_resource": 1,
                    "excluded_other_package_resource": 1, "excluded_finding_type": 3,
                    "excluded_network_reachability": 1, "excluded_code_vulnerability": 1,
                    "excluded_other_finding_type": 1, "excluded_closed": 1}
        self.assertEqual({k: v for k, v in report["diagnostics"].items() if k.startswith("excluded")}, expected)
        text = self.output(report, "text")
        for key, count in expected.items():
            self.assertIn(f"{key}={count}", text)
        self.assertNotIn("untrusted-label", text)
        self.assertNotIn("excluded_", self.output(report, "metrics-jsonl"))
