"""Only fictional AWS CLI responses; no subprocess fixture can contact AWS."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from contrib import collect_resource_tags as capture

ACCOUNT, REGION, PROFILE = "111111111111", "us-east-1", "test-read-only"
REPO = "example/workload"
INSTANCE, OTHER = "i-0123456789abcdef0", "i-0123456789abcdef1"
ARN = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{REPO}"
IMAGE = f"{REPO}@sha256:" + 64 * "a"
IDENTITY = {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/read-only/fixture"}
KEYS = ["Owner", "Team"]


def tags(**pairs):
    return [{"Key": key, "Value": value} for key, value in pairs.items()]


def page(identifier=None, *, account=ACCOUNT, token=None, tagged=None):
    result = {"Reservations": []}
    if identifier:
        instance = {"InstanceId": identifier}
        if tagged is not None:
            instance["Tags"] = tagged
        result["Reservations"].append({"OwnerId": account, "Instances": [instance]})
    if token is not None:
        result["NextToken"] = token
    return result


def scope(resources):
    return {"schema": capture.SCOPE_SCHEMA, "account": ACCOUNT, "region": REGION,
            "tag_keys": KEYS, "resources": [{"kind": kind, "id": identity} for kind, identity in resources]}


class TagCaptureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.destination = self.root / "capture"
        blocked = self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("no real subprocess")))
        self.assertFalse(blocked.called)

    def runner(self, specs):
        commands = iter(specs)

        def mock(command, *, stdout, stderr, stdin, check, timeout, env):
            request = Path(command[command.index("--cli-input-json") + 1].removeprefix("file://"))
            service, operation, query, result = next(commands)
            self.assertEqual(command[:3], ["aws", service, operation])
            self.assertEqual(command[command.index("--profile") + 1], PROFILE)
            self.assertEqual(command[command.index("--region") + 1], REGION)
            self.assertEqual(json.loads(request.read_text()), query)
            self.assertNotIn("fixture-sensitive-value", str(command))
            self.assertIn("--no-paginate", command)
            self.assertNotIn("--endpoint-url", command)
            self.assertEqual(env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true")
            self.assertEqual((stderr, stdin, check), (subprocess.DEVNULL, subprocess.DEVNULL, True))
            self.assertGreater(timeout, 0)
            if isinstance(result, Exception):
                raise result
            stdout.write(json.dumps(result).encode("utf-8"))
        return mock, commands

    def run_mock(self, resources, specs, *, complete=True):
        mock, remaining = self.runner(specs)
        self.assertIs(capture.collect(self.destination, PROFILE, scope(resources), runner=mock), complete)
        self.assertIsNone(next(remaining, None))
        manifest = json.loads((self.destination / "manifest.json").read_text())
        payload = (self.destination / "resources.json").read_bytes()
        report = json.loads(payload)
        self.assertEqual(manifest["resources_sha256"], sha256(payload).hexdigest())
        self.assertEqual(manifest["resource_count"], len(report["resources"]))
        self.assertEqual(manifest["schema"], capture.MANIFEST_SCHEMA)
        self.assertEqual(manifest["tag_keys"], KEYS)
        self.assertEqual(report["schema"], capture.RESOURCES_SCHEMA)
        self.assertIs(manifest["complete"], complete)
        self.assertEqual(set(item.name for item in self.destination.iterdir()), {"manifest.json", "resources.json"})
        if os.name == "posix":
            self.assertEqual(self.destination.stat().st_mode & 0o777, 0o700)
            self.assertTrue(all(item.stat().st_mode & 0o777 == 0o600 for item in self.destination.iterdir()))
        return manifest, report["resources"]

    def test_exact_identity_reads_and_pagination_distinguish_empty_tags(self):
        query = {"Filters": [{"Name": "instance-id", "Values": [INSTANCE, OTHER]}], "MaxResults": 50}
        manifest, records = self.run_mock([(capture.REPOSITORY, REPO), (capture.EC2, INSTANCE), (capture.EC2, OTHER)], [
            ("sts", "get-caller-identity", {}, IDENTITY),
            ("ecr", "list-tags-for-resource", {"resourceArn": ARN},
             {"tags": tags(Owner="app", NotRequested="fixture-sensitive-value")}),
            ("ec2", "describe-instances", query, page(INSTANCE, token="page-two", tagged=tags(Team="host"))),
            ("ec2", "describe-instances", dict(query, NextToken="page-two"), page(OTHER)),
        ])
        self.assertEqual(manifest["coverage"],
                         {capture.REPOSITORY: "complete", capture.ECR: "not_requested", capture.EC2: "complete"})
        self.assertEqual(manifest["sources"],
                         {capture.REPOSITORY: "ecr:ListTagsForResource", capture.EC2: "ec2:DescribeInstances"})
        self.assertEqual(manifest["requested"], {capture.REPOSITORY: 1, capture.ECR: 0, capture.EC2: 2})
        self.assertEqual({row["id"]: row["tags"] for row in records},
                         {INSTANCE: {"Team": "host"}, OTHER: {}, REPO: {"Owner": "app"}})
        self.assertNotIn("fixture-sensitive-value", (self.destination / "resources.json").read_text())

    def test_image_only_is_not_supported_and_makes_no_requests(self):
        manifest, records = self.run_mock([(capture.ECR, IMAGE)], [], complete=False)
        self.assertEqual(manifest["coverage"][capture.ECR], "unsupported")
        self.assertEqual(manifest["coverage"][capture.REPOSITORY], "not_requested")
        self.assertEqual(records, [])
        self.assertEqual(manifest["sources"], {})

    def test_unsupported_image_and_request_budget_leave_other_complete_kind_usable(self):
        with patch.object(capture, "MAX_REQUESTS", 2):
            manifest, records = self.run_mock([
                (capture.ECR, IMAGE), (capture.REPOSITORY, REPO), (capture.EC2, INSTANCE),
            ], [
                ("sts", "get-caller-identity", {}, IDENTITY),
                ("ecr", "list-tags-for-resource", {"resourceArn": ARN}, {"tags": []}),
            ], complete=False)
        self.assertEqual(manifest["coverage"], {
            capture.ECR: "unsupported", capture.REPOSITORY: "complete", capture.EC2: "partial",
        })
        self.assertEqual(records, [{"kind": capture.REPOSITORY, "id": REPO, "tags": {}}])

    def test_malformed_repository_response_never_promotes_image_labels_or_duplicate_tags(self):
        for result in ({"imageTags": ["owner-like-label"]},
                       {"tags": tags(Owner="one") + tags(Owner="two")}):
            with self.subTest(result=result):
                mock, remaining = self.runner([
                    ("sts", "get-caller-identity", {}, IDENTITY),
                    ("ecr", "list-tags-for-resource", {"resourceArn": ARN}, result),
                ])
                with self.assertRaises(capture.CaptureError):
                    capture.collect(self.destination, PROFILE, scope([(capture.REPOSITORY, REPO)]), runner=mock)
                self.assertIsNone(next(remaining, None))
                self.assertFalse(self.destination.exists())

    def test_scope_digest_binds_exact_reviewed_roster_not_just_counts(self):
        first = scope([(capture.ECR, IMAGE)])
        other_image = f"{REPO}@sha256:" + 64 * "b"
        second = scope([(capture.ECR, other_image)])
        manifests = []
        for index, document in enumerate((first, second)):
            destination = self.root / f"scope-{index}"
            mock, _ = self.runner([])
            self.assertFalse(capture.collect(destination, PROFILE, document, runner=mock))
            manifest = json.loads((destination / "manifest.json").read_text())
            self.assertEqual(manifest["scope_sha256"], capture.reviewed_scope_sha256(document))
            manifests.append(manifest)
        first_manifest, second_manifest = manifests
        self.assertEqual(first_manifest["requested"], second_manifest["requested"])
        self.assertEqual(first_manifest["resources_sha256"], second_manifest["resources_sha256"])
        self.assertNotEqual(first_manifest["scope_sha256"], second_manifest["scope_sha256"])

    def test_canonical_scope_ignores_order_and_binds_keys_account_and_region(self):
        document = scope([(capture.ECR, IMAGE), (capture.REPOSITORY, REPO), (capture.EC2, INSTANCE)])
        expected = capture.reviewed_scope_sha256(document)
        self.assertRegex(expected, r"^[0-9a-f]{64}$")
        permuted = dict(document, tag_keys=KEYS[::-1], resources=document["resources"][::-1])
        self.assertEqual(capture.reviewed_scope_sha256(permuted), expected)
        for change in ({"tag_keys": ["Owner", "Application"]}, {"account": "222222222222"},
                       {"region": "us-west-2"}):
            with self.subTest(change=change):
                self.assertNotEqual(capture.reviewed_scope_sha256(dict(document, **change)), expected)

    def test_failed_resource_read_is_partial_not_empty_tags(self):
        query = {"Filters": [{"Name": "instance-id", "Values": [INSTANCE, OTHER]}], "MaxResults": 50}
        manifest, records = self.run_mock([(capture.EC2, INSTANCE), (capture.EC2, OTHER), (capture.REPOSITORY, REPO)], [
            ("sts", "get-caller-identity", {}, IDENTITY),
            ("ecr", "list-tags-for-resource", {"resourceArn": ARN},
             subprocess.CalledProcessError(254, ["aws"], stderr=b"fixture-sensitive-value")),
            ("ec2", "describe-instances", query, page(INSTANCE, tagged=tags(Owner=""))),
        ], complete=False)
        self.assertEqual(manifest["coverage"][capture.REPOSITORY], "partial")
        self.assertEqual(manifest["coverage"][capture.EC2], "partial")
        self.assertEqual(records, [{"kind": capture.EC2, "id": INSTANCE, "tags": {"Owner": ""}}])

    def test_bad_identity_duplicate_token_and_out_of_scope_discard_everything(self):
        doc = scope([(capture.EC2, INSTANCE)])
        query = {"Filters": [{"Name": "instance-id", "Values": [INSTANCE]}], "MaxResults": 50}
        identity = ("sts", "get-caller-identity", {}, IDENTITY)
        cases = (
            [("sts", "get-caller-identity", {}, dict(IDENTITY, Account="222222222222"))],
            [identity, ("ec2", "describe-instances", query, page(INSTANCE, account="222222222222"))],
            [identity, ("ec2", "describe-instances", query, page(OTHER))],
            [identity, ("ec2", "describe-instances", query, page(token="same")),
             ("ec2", "describe-instances", dict(query, NextToken="same"), page(token="same"))],
        )
        for specs in cases:
            with self.subTest(count=len(specs)):
                mock, remaining = self.runner(specs)
                with self.assertRaises(capture.CaptureError):
                    capture.collect(self.destination, PROFILE, doc, runner=mock)
                self.assertIsNone(next(remaining, None))
                self.assertFalse(self.destination.exists())
                self.assertEqual(list(self.root.iterdir()), [])

    def test_pagination_budget_never_publishes_unfinished_batch(self):
        query = {"Filters": [{"Name": "instance-id", "Values": [INSTANCE]}], "MaxResults": 50}
        with patch.object(capture, "MAX_EC2_PAGES", 1):
            manifest, records = self.run_mock([(capture.EC2, INSTANCE)], [
                ("sts", "get-caller-identity", {}, IDENTITY),
                ("ec2", "describe-instances", query, page(INSTANCE, token="not-finished", tagged=tags(Owner="web"))),
            ], complete=False)
        self.assertEqual(manifest["coverage"][capture.EC2], "partial")
        self.assertEqual(records, [])

    def test_scope_and_destination_fail_before_any_call(self):
        for rows in ([(capture.REPOSITORY, "*")], [(capture.EC2, INSTANCE)] * 2,
                     [(capture.ECR, "example/workload:owner")]):
            with self.subTest(rows=rows), self.assertRaises(capture.CaptureError):
                capture.collect(self.destination, PROFILE, scope(rows), runner=lambda *a, **kw: self.fail("AWS called"))
        self.destination.mkdir()
        previous = self.destination / "manifest.json"
        previous.write_bytes(b"previous")
        with self.assertRaises(capture.CaptureError):
            capture.collect(self.destination, PROFILE, scope([(capture.EC2, INSTANCE)]),
                            runner=lambda *a, **kw: self.fail("AWS called"))
        self.assertEqual(previous.read_bytes(), b"previous")

    def test_cli_empty_image_capture_and_input_failures_never_echo_data(self):
        config = self.root / "fixture-sensitive-value"
        config.write_text(json.dumps(scope([(capture.ECR, IMAGE)])), encoding="utf-8")
        args = ["--scope", str(config), "--destination", str(self.destination), "--profile", PROFILE]
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            self.assertEqual(capture.main(args), 3)
        self.assertIn("incomplete coverage", out.getvalue())
        self.assertEqual(err.getvalue(), "")
        for malformed in (args + ["--unexpected=fixture-sensitive-value"],
                          ["--scope", str(config.with_suffix(".absent")), *args[2:]]):
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                try:
                    self.assertEqual(capture.main(malformed), 2)
                except SystemExit as exc:
                    self.assertEqual(exc.code, 2)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("fixture-sensitive-value", err.getvalue())
