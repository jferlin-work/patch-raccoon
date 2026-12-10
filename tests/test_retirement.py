"""Private, opt-in retirement review through the ordinary CLI using synthetic inventory."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, ECR, REGION, STALE, T, WEB, finding, target
from patchqueue import Policy, diagnose
from patchqueue.__main__ import main


class RetirementReviewTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.item = finding(1, WEB, kind=ECR, image_count=0)
        self.image = {"account": ACCOUNT, "region": REGION, "repository": "web",
                      "platform_digest": WEB.split("@", 1)[1]}

    def write(self, name, doc):
        path = self.root / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def run_cli(self, *, workloads=(), use_scope=True, scope_fields=None, findings=None,
                map_images=None, fmt="json", output=None):
        source = self.write("findings.json", {"findings": [self.item] if findings is None else findings})
        inventory = self.write("workloads.json", {"workloads": list(workloads or ())})
        args = ["--findings", str(source), "--as-of", T, "--format", fmt]
        if workloads is not None:
            args.extend(["--workloads", str(inventory)])
        if map_images is not None:
            mapping = self.write("map.json", {"format": "patch-raccoon/digest-map/v1", "images": map_images})
            args.extend(["--digest-map", str(mapping)])
        if use_scope:
            scope = {"format": "patch-raccoon/retirement-scope/v1", "observed_at": T,
                     "workloads_sha256": sha256(inventory.read_bytes()).hexdigest(),
                     "all_consumers_checked": True, "retention_checked": True,
                     "images": [self.image]}
            if map_images is not None:
                scope["digest_map_sha256"] = sha256(mapping.read_bytes()).hexdigest()
            scope.update(scope_fields or {})
            args.extend(["--retirement-scope", str(self.write("scope.json", scope))])
        if output is not None:
            args.extend(["--output", str(output)])
        stream = StringIO()
        with redirect_stdout(stream):
            self.assertEqual(main(args), 0)
        return json.loads(stream.getvalue() if output is None else output.read_text(encoding="utf-8"))

    def assert_withheld(self, result):
        review = result["retirement_review"]
        self.assertEqual(review["candidates"], [])
        row, = review["withheld"]
        self.assertEqual(row["asset"]["id"], WEB)
        self.assertTrue(row["reasons"])

    def test_scope_is_opt_in_and_review_leaves_patch_queue_intact(self):
        for rows in ((), None):
            with self.subTest(rows=rows):
                original = self.run_cli(workloads=rows, use_scope=False)
                self.assertNotIn("retirement_review", original)
        review = self.run_cli()
        row, = review["retirement_review"]["candidates"]
        self.assertEqual((row["action"], row["asset"]["id"]), ("RETIRE_CANDIDATE", WEB))
        self.assertEqual(review["retirement_review"]["withheld"], [])
        self.assertEqual(review["queue"], self.run_cli(use_scope=False)["queue"])

    def test_scope_requires_inventory_and_matching_file_digest(self):
        dst = self.root / "previous-good.json"
        self.run_cli(use_scope=False, output=dst)
        original = dst.read_bytes()
        for arguments in ({"workloads": None},
                          {"scope_fields": {"workloads_sha256": "0" * 64}},
                          {"map_images": [], "scope_fields": {"digest_map_sha256": "0" * 64}}):
            with self.subTest(arguments=arguments):
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as err:
                    self.run_cli(**arguments, output=dst)
                self.assertEqual(err.exception.code, 2)
                self.assertEqual(dst.read_bytes(), original)

    def test_workload_reference_blocks_candidate_even_if_marked_inactive(self):
        for deployed in (True, False, None):
            with self.subTest(deployed=deployed):
                row = target(WEB, "example-service", kind=ECR, deployed=deployed)
                self.assert_withheld(self.run_cli(workloads=[row]))

    def test_suppression_or_closure_cannot_hide_positive_image_usage(self):
        for status in ("CLOSED", "SUPPRESSED"):
            for use_count in (0, 3):
                with self.subTest(status=status, use_count=use_count):
                    other = finding(2, WEB, kind=ECR, status=status, image_count=use_count)
                    other["resources"][0]["details"]["awsEcrContainerImage"]["lastInUseAt"] = T
                    report = self.run_cli(findings=[self.item, other])
                    self.assert_withheld(report)
                    row, = report["retirement_review"]["withheld"]
                    self.assertIn("inspector_usage_evidence", row["reasons"])
                    self.assertEqual(len(report["queue"]), 1)

    def test_conflicting_regions_in_supplied_finding_block_both_scopes(self):
        other = finding(2, WEB, kind=ECR, status="SUPPRESSED", image_count=1)
        other["resources"][0]["region"] = "us-west-2"
        report = self.run_cli(findings=[self.item, other])
        self.assert_withheld(report)
        self.assertIn("unverified_finding_identity", report["retirement_review"]["withheld"][0]["reasons"])

    def test_portable_workload_with_scoped_ecr_digest_blocks_review_only(self):
        row = {"resource_type": "CONTAINER_IMAGE", "workload": "example-consumer", "observed_at": T,
               "deployed": True}
        for endpoint in (f"dkr.ecr.{REGION}.amazonaws.com", f"dkr.ecr-fips.{REGION}.amazonaws.com",
                         f"dkr-ecr.{REGION}.on.aws", f"dkr-ecr-fips.{REGION}.on.aws:443"):
            with self.subTest(endpoint=endpoint):
                ref = f"{ACCOUNT}.{endpoint}/web:stable@{self.image['platform_digest']}"
                report = self.run_cli(workloads=[dict(row, resource_id=ref)])
                self.assert_withheld(report)
                self.assertFalse(report["queue"][0]["evidence"][0]["workload_live_confirmed"])
        api_report = diagnose(self.root / "findings.json", policy=Policy(datetime.fromisoformat(T)),
                              workloads=self.root / "workloads.json", retirement_scope=self.root / "scope.json")
        self.assertEqual(api_report["retirement_review"], report["retirement_review"])

    def test_portable_china_registry_hostnames_match_the_china_region(self):
        region = "cn-north-1"
        self.item["findingArn"] = self.item["findingArn"].replace("arn:aws:", "arn:aws-cn:").replace(REGION, region)
        self.item["resources"][0]["region"] = region
        scope = {"images": [dict(self.image, region=region)]}
        row = {"resource_type": "CONTAINER_IMAGE", "workload": "example-consumer", "observed_at": T}
        for endpoint in (f"dkr.ecr.{region}.amazonaws.com.cn", f"dkr-ecr.{region}.on.amazonwebservices.com.cn"):
            with self.subTest(endpoint=endpoint):
                result = self.run_cli(workloads=[dict(row, resource_id=f"{ACCOUNT}.{endpoint}/{WEB}")],
                                      scope_fields=scope)
                self.assert_withheld(result)

    def test_portable_index_reference_blocks_its_repository_and_respects_registry(self):
        index = "sha256:" + "c" * 64
        mapping = [{"account": ACCOUNT, "region": REGION, "repository": "web", "index_digest": index,
                    "observed_at": T, "manifests": [{"digest": self.image["platform_digest"],
                    "platform": {"architecture": "amd64", "os": "linux"},
                    "mediaType": "application/vnd.oci.image.manifest.v1+json"}]}]
        row = {"resource_type": "CONTAINER_IMAGE", "workload": "example-consumer", "observed_at": T,
               "deployed": False}
        host = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com"
        for registry in (host, host.replace(ACCOUNT, "222222222222"), host.replace(REGION, "us-east-2"),
                         host + ".example.org"):
            with self.subTest(registry=registry):
                report = self.run_cli(workloads=[dict(row, resource_id=f"{registry}/web@{index}")],
                                      map_images=mapping)
                if registry == host:
                    self.assert_withheld(report)
                else:
                    self.assertEqual(len(report["retirement_review"]["candidates"]), 1)

    def test_consumer_and_retention_checks_must_be_explicitly_true(self):
        for flag in ("all_consumers_checked", "retention_checked"):
            with self.subTest(flag=flag):
                self.assert_withheld(self.run_cli(scope_fields={flag: False}))
                for invalid in (None, "true", 1):
                    with self.subTest(invalid=invalid):
                        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as err:
                            self.run_cli(scope_fields={flag: invalid})
                        self.assertEqual(err.exception.code, 2)

    def test_stale_and_future_reviews_do_not_support_retirement(self):
        for timestamp in (STALE, "2026-12-10T00:00:00Z"):
            with self.subTest(timestamp=timestamp):
                self.assert_withheld(self.run_cli(scope_fields={"observed_at": timestamp}))

    def test_any_positive_scanner_usage_blocks_even_with_other_idle_finding(self):
        for count, last_used in ((1, STALE), (0, T)):
            with self.subTest(count=count, last_used=last_used):
                seen = finding(2, WEB, kind=ECR, image_count=count)
                seen["resources"][0]["details"]["awsEcrContainerImage"]["lastInUseAt"] = last_used
                self.assert_withheld(self.run_cli(findings=[self.item, seen]))

    def test_stale_or_unresolved_workload_blocks_only_its_repository_scope(self):
        for repository in ("web", "web-archive"):
            stale = target(repository + "@sha256:" + "c" * 64, "example-old", kind=ECR, observed_at=STALE)
            tagged = target(WEB, "example-tag", kind=ECR)
            del tagged["resource_id"]
            tagged.update(repository=repository, tag="release")
            sibling = finding(2, stale["resource_id"], kind=ECR, image_count=0)
            for row in (stale, tagged):
                with self.subTest(row=row):
                    result = self.run_cli(workloads=[row], findings=[self.item, sibling], map_images=[])
                    if repository == "web":
                        self.assert_withheld(result)
                    else:
                        self.assertEqual(len(result["retirement_review"]["candidates"]), 1)

    def test_fresh_workload_on_another_verified_child_in_same_repo_is_compatible(self):
        other_id = "web@sha256:" + "c" * 64
        other = finding(2, other_id, kind=ECR, image_count=1)
        row = target(other_id, "example-other-child", kind=ECR)
        result = self.run_cli(findings=[self.item, other], workloads=[row])
        candidate, = result["retirement_review"]["candidates"]
        self.assertEqual(candidate["asset"]["id"], WEB)

    def test_map_contradicting_the_reviewed_platform_role_blocks_candidate(self):
        other = "sha256:" + "f" * 64
        reviewed = self.image["platform_digest"]
        for index, child, platform in ((reviewed, other, {"os": "linux", "architecture": "amd64"}),
                                       (other, reviewed, {"os": "unknown", "architecture": "unknown"})):
            with self.subTest(index=index):
                entry = {"account": ACCOUNT, "region": REGION, "repository": "web", "observed_at": T,
                         "index_digest": index, "manifests": [{"digest": child, "platform": platform,
                         "mediaType": "application/vnd.oci.image.manifest.v1+json"}]}
                self.assert_withheld(self.run_cli(map_images=[entry]))

    def test_action_requires_exact_allowlisted_image_with_findings(self):
        other = finding(2, "web@sha256:" + "e" * 64, kind=ECR, image_count=0)
        report = self.run_cli(findings=[self.item, other])
        self.assertEqual([row["asset"]["id"] for row in report["retirement_review"]["candidates"]], [WEB])

    def test_conflicting_registry_identity_withholds_the_affected_region(self):
        for region in (REGION, "us-west-2"):
            with self.subTest(region=region):
                ambiguous = finding(2, "unknown-repo@sha256:" + "b" * 64, kind=ECR, image_count=1)
                ambiguous["awsAccountId"] = "222222222222"
                arn = ambiguous["findingArn"].replace(ACCOUNT, ambiguous["awsAccountId"])
                ambiguous["findingArn"] = arn.replace(REGION, region)
                resource = ambiguous["resources"][0]
                resource["region"] = region
                resource["details"]["awsEcrContainerImage"]["registry"] = ACCOUNT
                result = self.run_cli(findings=[self.item, ambiguous])
                if region == REGION:
                    self.assert_withheld(result)
                else:
                    candidate, = result["retirement_review"]["candidates"]
                    self.assertEqual(candidate["asset"]["id"], WEB)

    def test_account_and_region_are_part_of_the_reviewed_identity(self):
        for scope_change in ({"account": "222222222222"}, {"region": "us-west-2"}):
            with self.subTest(scope_change=scope_change):
                result = self.run_cli(scope_fields={"images": [{**self.image, **scope_change}]})
                self.assert_withheld(result)

    def test_aggregate_metrics_contract_does_not_publish_the_private_scope(self):
        self.assertEqual(self.run_cli(fmt="metrics-jsonl"), self.run_cli(fmt="metrics-jsonl", use_scope=False))


if __name__ == "__main__":
    unittest.main()
