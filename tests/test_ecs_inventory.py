"""Offline ECS inventory contract tests. All identifiers are synthetic."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from contrib.ecs_inventory import main
from contrib.tickets import make_plan
from make_demo import ACCOUNT, REGION, WEB, finding
from patchqueue.__main__ import main as queue_main
from patchqueue.inputs import Asset, ECR, InputError
from patchqueue.inventory import Inventory


STAMP = "2026-01-02T03:04:05Z"
REG = "111111111111.dkr.ecr.us-west-2.amazonaws.com"
TASK_SCOPE = "arn:aws:ecs:us-east-1:222222222222"
DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64


def container(**changes):
    return {"name": "api", "lastStatus": "RUNNING", "image": f"{REG}/example/api:tag",
            "imageDigest": DIGEST, **changes}


def task(n=1, **changes):
    return {"taskArn": f"{TASK_SCOPE}:task/cluster/{n:032x}", "clusterArn": f"{TASK_SCOPE}:cluster/cluster",
            "lastStatus": "RUNNING", "group": "service:example", "containers": [container()], **changes}


def cli(module, *args):
    return subprocess.check_output([sys.executable, "-B", "-S", "-m", module, *args],
                                   cwd=Path(__file__).resolve().parents[1], text=True, timeout=10)


class EcsInventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "workloads.json"

    def run_converter(self, responses, listing=None, timestamp=STAMP, output=None, digest_map=None):
        args = ["--observed-at", timestamp, "--output", str(output or self.out)]
        for index, response in enumerate(responses):
            path = self.root / f"tasks-{index}.json"
            path.write_text(json.dumps(response))
            args.append(str(path))
        if listing is not None:
            path = self.root / "listed.json"
            path.write_text(json.dumps(listing))
            args.extend(["--listed-tasks", str(path)])
        if digest_map is not None:
            path = self.root / "map.json"
            path.write_text(json.dumps(digest_map))
            args.extend(["--digest-map", str(path)])
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(args)
        self.message = stderr.getvalue()
        self.assertNotIn(TASK_SCOPE, stdout.getvalue() + self.message)
        self.counts = json.loads(stdout.getvalue()) if status == 0 else {}
        return status

    def test_live_tasks_join_registry_owner_and_region_during_rolling_deployment(self):
        first = task(containers=[container(image=f"{REG}/example/api@{DIGEST}")])
        replica = task(2)
        second = task(3, containers=[container(imageDigest=OTHER)])
        listing = {"taskArns": [t["taskArn"] for t in (first, replica, second)]}
        self.assertEqual(self.run_converter([{"tasks": [first, replica], "failures": []},
                                             {"tasks": [second, first], "failures": []}], listing), 0, self.message)
        self.assertEqual(self.counts, {"additional_replicas": 1, "duplicate_tasks": 1,
                                       "tasks_observed": 3, "workload_rows": 2})
        rows = json.loads(self.out.read_text())["workloads"]
        self.assertEqual(rows[0], {"account": "111111111111", "region": "us-west-2", "resource_type": ECR,
                                   "resource_id": f"example/api@{DIGEST}", "deployed": True,
                                   "observed_running_tasks": 2,
                                   "deployment_source": "ecs_describe_tasks", "observed_at": "2026-01-02T03:04:05+00:00",
                                   "workload": f"{TASK_SCOPE}:cluster/cluster/service/example#api"})
        inv = Inventory.load(self.out, None, datetime(2026, 1, 2, 4, tzinfo=UTC))
        for digest in (DIGEST, OTHER):
            self.assertEqual(len(inv.by_asset[Asset("111111111111", "us-west-2", ECR, f"example/api@{digest}")]), 1)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)

    def test_cli_rollout_counts_stay_scoped_and_do_not_change_actions(self):
        image = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/web:release"
        findings = self.root / "findings.json"
        findings.write_text(json.dumps({"findings": [finding(i, f"web@{digest}", kind=ECR)
                                                     for i, digest in enumerate((DIGEST, OTHER), 1)]}))
        queue = ("--workloads", self.out, "--findings", findings, "--as-of", STAMP)
        first_ids = first_metrics = None
        for digests, split in (((DIGEST, DIGEST, OTHER), (2, 1)), ((DIGEST, OTHER, OTHER), (1, 2))):
            with self.subTest(split=split):
                tasks = [task(i, containers=[container(image=image, imageDigest=d)])
                         for i, d in enumerate(digests, 1)]
                tasks[0]["containers"].append(container(image=image, name="sidecar"))
                tasks.append(task(4, group="service:second", containers=[container(image=image)]))
                page, listed = self.root / "tasks.json", self.root / "listed.json"
                page.write_text(json.dumps({"tasks": [*tasks, tasks[0]], "failures": []}))
                listed.write_text(json.dumps({"taskArns": [t["taskArn"] for t in tasks]}))
                counts = json.loads(cli("contrib.ecs_inventory", page, "--listed-tasks", listed,
                                        "--observed-at", STAMP, "--output", self.out))
                self.assertEqual(counts["duplicate_tasks"], 1)
                inventory = json.loads(self.out.read_text())
                self.assertEqual(inventory["ecs_capture"]["scope"], "listed_tasks_reconciled")
                prefix = f"{TASK_SCOPE}:cluster/cluster/service/"
                expected = {(prefix + "example#api", f"web@{DIGEST}"): split[0],
                            (prefix + "example#api", f"web@{OTHER}"): split[1],
                            (prefix + "example#sidecar", f"web@{DIGEST}"): 1,
                            (prefix + "second#api", f"web@{DIGEST}"): 1}
                self.assertEqual({(r["workload"], r["resource_id"]): r["observed_running_tasks"]
                                  for r in inventory["workloads"]}, expected)
                groups = json.loads(cli("patchqueue", *queue))["queue"]
                self.assertEqual({(e["workload"], e["asset"]["id"]): e["observed_running_tasks"]
                                  for g in groups for e in g["evidence"]}, expected)
                ids = [g["id"] for g in groups]
                metrics = cli("patchqueue", *queue, "--format", "metrics-jsonl")
                self.assertEqual(json.loads(metrics)["actions_total"], len(expected))
                if first_ids is None:
                    first_ids, first_metrics = ids, metrics
                self.assertEqual((ids, metrics), (first_ids, first_metrics))

        for row in inventory["workloads"]:
            del row["observed_running_tasks"]
        self.out.write_text(json.dumps({"workloads": inventory["workloads"]}))
        legacy = json.loads(cli("patchqueue", *queue))["queue"]
        self.assertEqual([g["id"] for g in legacy], first_ids)
        self.assertTrue(all("observed_running_tasks" not in e for g in legacy for e in g["evidence"]))
        self.assertEqual(cli("patchqueue", *queue, "--format", "metrics-jsonl"), first_metrics)

    def test_task_count_requires_positive_integer_and_ecs_provenance(self):
        self.assertEqual(self.run_converter([{"tasks": [task()], "failures": []}]), 0)
        inventory = json.loads(self.out.read_text())
        row, = inventory["workloads"]
        for source, count in (("ecs_describe_tasks", 0), ("ecs_describe_tasks", -1),
                              ("ecs_describe_tasks", True), ("ecs_describe_tasks", "2"),
                              ("ecs_describe_tasks", 1.5), ("workload_inventory", 1)):
            with self.subTest(source=source, count=count):
                row.update(deployment_source=source, observed_running_tasks=count)
                self.out.write_text(json.dumps(inventory))
                with self.assertRaisesRegex(InputError, "observed_running_tasks"):
                    Inventory.load(self.out, None, datetime(2026, 1, 2, 4, tzinfo=UTC))

    def test_missing_digest_tag_public_image_and_stopped_status_never_map(self):
        cases = [container(imageDigest=None), container(imageDigest="sha256:wrong"),
                 container(image=f"public.ecr.aws/example/api@{DIGEST}"),
                 container(image=f"{REG}.example.invalid/repo:tag"),
                 container(image=f"{REG}/../../example:tag"), container(lastStatus="STOPPED")]
        tasks = [task(i, containers=[c]) for i, c in enumerate(cases)]
        tasks.append(task(7, lastStatus="STOPPED", desiredStatus="RUNNING"))
        self.assertEqual(self.run_converter([{"tasks": tasks, "failures": []}]), 0, self.message)
        inventory = json.loads(self.out.read_text())
        self.assertEqual(inventory["workloads"], [])
        self.assertEqual(inventory["ecs_capture"]["scope"], "described_tasks_only")
        self.assertEqual(inventory["ecs_capture"]["counts"], self.counts)
        self.assertEqual(self.counts, {"missing_or_invalid_image_digest": 2,
                                      "unrecognized_registry_or_image": 2, "invalid_ecr_reference": 1,
                                      "container_not_running": 1, "task_not_running": 1,
                                      "tasks_observed": 7, "workload_rows": 0})

    def test_queue_only_confirms_deployment_in_the_observation_window(self):
        image = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/web:release"
        response = {"tasks": [task(containers=[container(image=image)])], "failures": []}
        self.assertEqual(self.run_converter([response]), 0)
        findings = self.root / "findings.json"
        findings.write_text(json.dumps({"findings": [finding(1, WEB, kind=ECR, image_count=0)]}))
        output = self.root / "queue.json"
        for as_of, state in ((STAMP, "fresh"), ("2026-01-01T00:00:00Z", "future"),
                             ("2026-01-09T00:00:00Z", "stale")):
            with self.subTest(as_of=as_of):
                self.assertEqual(queue_main(["--findings", str(findings), "--workloads", str(self.out),
                                             "--as-of", as_of, "--output", str(output)]), 0)
                evidence = json.loads(output.read_text())["queue"][0]["evidence"][0]
                self.assertEqual(evidence["context_state"], state)
                self.assertEqual(evidence["workload_live_confirmed"], state == "fresh")
                self.assertEqual(evidence["observed_running_tasks"], 1)
                self.assertEqual(evidence["context_observed_at"], "2026-01-02T03:04:05+00:00")
                self.assertFalse(evidence["package_runtime_observed"])
                self.assertEqual(evidence["remediation_evidence"].get("rollout_observation"),
                                 "ecs_running_image_digest" if state == "fresh" else None)

    def test_missing_and_out_of_scope_observations_supply_no_task_count(self):
        image = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/web:release"
        findings = self.root / "findings.json"
        findings.write_text(json.dumps({"findings": [finding(1, WEB, kind=ECR)]}))
        wrong_region = image.replace(REGION, "us-west-2")
        cases = (
            ("missing inventory", None),
            ("different registry region", container(image=wrong_region)),
            ("digest missing from capture", container(image=image, imageDigest=None)),
        )
        for label, observation in cases:
            with self.subTest(case=label):
                args = ["--findings", str(findings), "--as-of", STAMP]
                if observation is not None:
                    seen = task(containers=[observation])
                    self.assertEqual(self.run_converter([{"tasks": [seen], "failures": []}],
                                                        {"taskArns": [seen["taskArn"]]}), 0, self.message)
                    args.extend(["--workloads", str(self.out)])
                with redirect_stdout(io.StringIO()) as stream:
                    self.assertEqual(queue_main(args), 0)
                group, = json.loads(stream.getvalue())["queue"]
                row, = group["evidence"]
                self.assertEqual(row["context_state"], "missing")
                self.assertFalse(row["workload_live_confirmed"])
                self.assertNotIn("observed_running_tasks", row)

    def test_ecs_provenance_cannot_promote_an_inferred_platform(self):
        observed = datetime(2026, 1, 2, 4, tzinfo=UTC)
        mapping = self.root / "map.json"
        platform = {"architecture": "amd64", "os": "linux"}
        entry = {"account": "111111111111", "region": "us-west-2", "repository": "example/api",
                 "observed_at": STAMP, "index_digest": OTHER, "manifests": [{"digest": DIGEST,
                 "mediaType": "application/vnd.oci.image.manifest.v1+json", "platform": platform}]}
        mapping.write_text(json.dumps({"format": "patch-raccoon/digest-map/v1", "images": [entry]}))
        row = {"account": "111111111111", "region": "us-west-2", "resource_type": ECR,
               "resource_id": f"example/api@{OTHER}", "platform": platform, "workload": "example",
               "observed_at": STAMP, "deployed": True, "deployment_source": "ecs_describe_tasks"}
        child = Asset(row["account"], row["region"], ECR, f"example/api@{DIGEST}")
        self.out.write_text(json.dumps({"workloads": [row]}))
        with self.assertRaisesRegex(InputError, "observed ECR image digest"):
            Inventory.load(self.out, mapping, observed)
        # A separately reported digest must identify a child in the specified index.
        row["running_digest"] = DIGEST
        self.out.write_text(json.dumps({"workloads": [row]}))
        matched, = Inventory.load(self.out, mapping, observed).by_asset[child]
        self.assertEqual(matched.identity_basis, "observed_child")
        row["running_digest"] = "sha256:" + "d" * 64
        self.out.write_text(json.dumps({"workloads": [row]}))
        self.assertFalse(Inventory.load(self.out, mapping, observed).by_asset)
        # Other sources can still provide an independently observed platform.
        del row["running_digest"], row["deployment_source"]
        self.out.write_text(json.dumps({"workloads": [row]}))
        inferred, = Inventory.load(self.out, mapping, observed).by_asset[child]
        self.assertEqual(inferred.identity_basis, "platform_child")

    def test_different_requested_digest_requires_known_index_membership(self):
        response = {"tasks": [task(containers=[container(image=f"{REG}/example/api@{OTHER}")])], "failures": []}
        self.assertEqual(self.run_converter([response]), 0)
        self.assertEqual(self.counts["digest_pin_membership_unverified"], 1)
        child = {"digest": DIGEST, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                 "platform": {"architecture": "amd64", "os": "linux"}}
        entry = {"account": "111111111111", "region": "us-west-2", "repository": "example/api",
                 "index_digest": OTHER, "observed_at": STAMP, "manifests": [child]}
        mapping = {"format": "patch-raccoon/digest-map/v1", "images": [entry]}
        self.assertEqual(self.run_converter([response], digest_map=mapping), 0, self.message)
        self.assertEqual(self.counts["workload_rows"], 1)
        self.assertEqual(json.loads(self.out.read_text())["workloads"][0]["resource_id"], f"example/api@{DIGEST}")
        # An index observed directly does not identify which child ran.
        response["tasks"] = [task(containers=[container(imageDigest=OTHER)])]
        self.assertEqual(self.run_converter([response], digest_map=mapping), 0, self.message)
        self.assertEqual(self.counts["reported_digest_is_index"], 1)
        # A registry in another account cannot corroborate a requested pin.
        response["tasks"] = [task(containers=[container(image=f"{REG}/example/api@{OTHER}")])]
        entry["account"] = "333333333333"
        self.assertEqual(self.run_converter([response], digest_map=mapping), 0, self.message)
        self.assertEqual(self.counts["digest_pin_membership_unverified"], 1)

    def test_describe_failures_invalid_time_and_missing_or_extra_batches_preserve_prior_inventory(self):
        self.out.write_text("old private inventory")
        t = task()
        good = {"tasks": [t], "failures": []}
        for responses, listing, stamp in [
            ([{**good, "failures": [{"arn": t["taskArn"]}]}], None, STAMP),
            ([{"tasks": [t]}], None, STAMP),
            ([{**good, "nextToken": "private"}], None, STAMP),
            ([{**good, "ResponseMetadata": {"HTTPStatusCode": 403}}], None, STAMP),
            ([good], {"taskArns": [t["taskArn"], task(2)["taskArn"]]}, STAMP),
            ([good], {"taskArns": []}, STAMP),
            ([good], {"taskArns": [t["taskArn"]], "NextToken": "private"}, STAMP),
            ([good, {"tasks": [task(containers=[container(imageDigest=OTHER)])], "failures": []}], None, STAMP),
            ([good], None, "2026-01-02"),
            ([{"tasks": [task(containers=[])], "failures": []}], None, STAMP),
            ([{"tasks": [task(clusterArn=f"{TASK_SCOPE}:cluster/wrong")], "failures": []}], None, STAMP),
        ]:
            with self.subTest(response_count=len(responses), listing=listing, stamp=stamp):
                self.assertEqual(self.run_converter(responses, listing, stamp), 2)
                self.assertEqual(self.out.read_text(), "old private inventory")

    def test_empty_listing_and_distinct_standalone_workloads(self):
        self.assertEqual(self.run_converter([], {"taskArns": []}), 0, self.message)
        self.assertEqual(self.counts, {"tasks_observed": 0, "workload_rows": 0})
        inventory = json.loads(self.out.read_text())
        self.assertEqual(inventory["workloads"], [])
        self.assertEqual(inventory["ecs_capture"], {"scope": "listed_tasks_reconciled",
                         "observed_at": "2026-01-02T03:04:05+00:00", "counts": self.counts})
        self.assertEqual(self.run_converter([]), 2)
        image = "111111111111.dkr-ecr.us-west-2.on.aws/example/api"
        tasks = [task(i, group="family:example", containers=[container(image=image)]) for i in (1, 2)]
        self.assertEqual(self.run_converter([{"tasks": tasks, "failures": []}]), 0, self.message)
        rows = json.loads(self.out.read_text())["workloads"]
        self.assertEqual([r["workload"] for r in rows], [t["taskArn"] + "#api" for t in tasks])

    def test_output_cannot_replace_a_source(self):
        page = self.root / "tasks-0.json"
        response = {"tasks": [], "failures": []}
        self.assertEqual(self.run_converter([response], output=page), 2)
        self.assertEqual(json.loads(page.read_text()), response)

    def test_task_definition_split_is_scoped_optional_and_private(self):
        def private_brief(queue):
            path = self.root / "brief.txt"
            cli("patchqueue", *queue, "--format", "brief", "--output", path)
            return path.read_text()

        image = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/web:release"
        page = self.root / "describe.json"
        findings = self.root / "findings.json"
        findings.write_text(json.dumps({"findings": [finding(1, f"web@{DIGEST}", kind=ECR)]}))
        queue = ["--findings", findings, "--workloads", self.out, "--as-of", STAMP]
        tasks = [task(n, containers=[container(image=image)]) for n in range(4)]
        extra = task(9, group="service:second", containers=[container(image=image)])
        baseline = None
        for revisions in ((), (7, 7, 8), (7, 8, 8)):
            for item, rev in zip(tasks, revisions):
                item["taskDefinitionArn"] = f"{TASK_SCOPE}:task-definition/fictional-rollout:{rev}"
            batch = [*tasks, tasks[0], extra]
            converted = []
            for ordered in (batch, list(reversed(batch))):
                page.write_text(json.dumps({"tasks": ordered, "failures": []}))
                cli("contrib.ecs_inventory", "--observed-at", STAMP, "--output", self.out, page)
                converted.append(self.out.read_bytes())
            self.assertEqual(*converted)
            report = json.loads(cli("patchqueue", *queue))
            decisions = [(g["id"], g["action"], g["priority"]) for g in report["queue"]]
            metrics = cli("patchqueue", *queue, "--format", "metrics-jsonl")
            if baseline is None:
                baseline = (decisions, metrics)
            self.assertEqual((decisions, metrics), baseline)
            evidence = {e["workload"].split("/service/")[-1]: e for g in report["queue"] for e in g["evidence"]}
            row = evidence["example#api"]
            self.assertEqual(row["observed_running_tasks"], 4)
            self.assertNotIn("task_definition_counts", evidence["second#api"])
            brief = private_brief(queue)
            if not revisions:
                self.assertNotIn("task_definition_counts", row)
                self.assertIn("revision unreported (4)", brief)
                continue
            self.assertEqual(row["task_definition_counts"], {
                "fictional-rollout:7": revisions.count(7), "fictional-rollout:8": revisions.count(8)})
            self.assertIn(f"fictional-rollout:7 ({revisions.count(7)})", brief)
            self.assertIn("revision unreported (1)", brief)
            self.assertNotIn("fictional-rollout", metrics)
            self.assertNotIn("fictional-rollout", json.dumps(make_plan([], report)))

        stale = [*queue[:-1], "2026-01-09T00:00:00Z"]
        self.assertNotIn("fictional-rollout", private_brief(stale))
        old = json.loads(cli("patchqueue", *stale))
        self.assertTrue(any(e.get("task_definition_counts") and e["context_state"] == "stale"
                            and not e["workload_live_confirmed"] for g in old["queue"] for e in g["evidence"]))

    def test_invalid_or_conflicting_task_definition_preserves_prior_capture(self):
        valid = f"{TASK_SCOPE}:task-definition/example:3"
        self.out.write_text("prior")
        for bad in (valid.replace("us-east-1", "us-west-2"), valid.replace("222222222222", "111111111111"),
                    valid.replace("arn:aws:", "arn:aws-cn:"), valid[:-2], valid[:-1] + "0", "example:3", False):
            with self.subTest(value=bad):
                self.assertEqual(self.run_converter([{"failures": [], "tasks": [task(taskDefinitionArn=bad)]}]), 2)
                self.assertEqual(self.out.read_text(), "prior")
        for different in ({"taskDefinitionArn": valid[:-1] + "4"}, {}):
            self.assertEqual(self.run_converter([{"tasks": [task(taskDefinitionArn=valid)], "failures": []},
                                                 {"tasks": [task(**different)], "failures": []}]), 2)
            self.assertEqual(self.out.read_text(), "prior")

    def test_inventory_validates_task_definition_totals_and_source(self):
        self.assertEqual(self.run_converter([{"failures": [], "tasks": [task()]}]), 0)
        row, = json.loads(self.out.read_text())["workloads"]
        for value in (None, [], {"demo": 1}, {"demo:1": 0}, {"demo:1": True},
                      {"demo:1": 1, "demo:2": 1}, {"demo:1": -1}, {"demo:1": "1"}):
            self.out.write_text(json.dumps({"workloads": [{**row, "task_definition_counts": value}]}))
            with self.assertRaisesRegex(InputError, "task_definition_counts"):
                Inventory.load(self.out, None, datetime(2026, 1, 2, 4, tzinfo=UTC))
        for source in ("ecs_describe_tasks", "workload_inventory"):
            edited = {**row, "deployment_source": source, "task_definition_counts": {"demo:1": 1}}
            del edited["observed_running_tasks"]
            self.out.write_text(json.dumps({"workloads": [edited]}))
            with self.assertRaisesRegex(InputError, "task_definition_counts"):
                Inventory.load(self.out, None, datetime(2026, 1, 2, 4, tzinfo=UTC))
