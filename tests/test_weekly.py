"""Synthetic weekly runs. No live account, issue service or scheduler."""

from contextlib import chdir, closing, redirect_stdout
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from make_demo import ACCOUNT, ECR, HOST_1, REGION, WEB, finding, target
from contrib import collect_resource_tags, guided_inputs, weekly
from contrib.connections import FORMAT as SETUP
from patchqueue.inputs import InputError
from patchqueue.pages import FORMAT


class WeeklyTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.enterContext(chdir(tmp))
        self.root = Path("private")
        self.root.mkdir(mode=0o700)
        self.state = self.root / "weekly-demo"
        self.config = {"format": SETUP, "source": {"type": "aws", "profile": "fictional-reader",
                                                   "region": REGION, "account": ACCOUNT},
                       "destinations": [{"type": "github", "repo": "fictional/private"}]}
        self.save()
        self.clock = datetime.now(UTC)
        self.enterContext(patch("contrib.tickets.IssueAPI", side_effect=AssertionError("issue request")))
        self.enterContext(patch("contrib.collect_inspector.fetch_page", side_effect=AssertionError("AWS read")))
        self.enterContext(patch("contrib.collect_inspector.require_sso_profile", side_effect=AssertionError("SSO")))

    def save(self):
        (self.root / "demo.json").write_text(json.dumps(self.config))

    def capture(self, age=1, count=1, *, image=False, **overrides):
        stamp = self.clock - timedelta(hours=age)
        path = self.root / f"example-{age}"
        path.mkdir()
        rows = [finding(i, WEB, kind=ECR, package="private-data", updated=stamp.isoformat()) if image
                else finding(i, HOST_1, package="private-data", updated=stamp.isoformat()) for i in range(count)]
        raw = json.dumps({"findings": rows}).encode()
        page = path / "page-000001.json"
        page.write_bytes(raw)
        manifest = {
            "format": FORMAT, "region": REGION, "filterCriteria": weekly.single_account_filters(ACCOUNT),
            "startedAt": stamp.isoformat(), "completedAt": stamp.isoformat(), "expectedTotal": count,
            "pages": [{"file": page.name, "sha256": sha256(raw).hexdigest(), "requestTokenSha256": None}],
            **overrides,
        }
        (path / "manifest.json").write_text(json.dumps(manifest))
        return str(path)

    def cli(self, mode, *argv, rc=0):
        with redirect_stdout(StringIO()) as buf:
            code = weekly.main([mode, "demo", *argv])
        text = buf.getvalue()
        self.assertEqual(code, rc, text)
        for sensitive in ("private-data", "arn:", "fictional", ACCOUNT):
            self.assertNotIn(sensitive, text)
        receipt = json.loads(text)
        self.assertEqual(code, receipt["exit_code"])
        return receipt

    def check(self, rc=0, window="6"):
        return self.cli("check", "--within-hours", window, rc=rc)

    def first(self, *args, **kwargs):
        return self.cli("run", "--bootstrap", "--capture", self.capture(10), *args, **kwargs)

    def guided_fixture(self, age):
        stamp = self.clock - timedelta(hours=age)
        directory = self.root / f"guided-{age}"
        directory.mkdir()
        tags = directory / "resource-tags"
        tags.mkdir()
        repo, digest = WEB.split("@")
        task = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task/sample"
        scope = {"schema": collect_resource_tags.SCOPE_SCHEMA, "account": ACCOUNT, "region": REGION,
                 "tag_keys": ["Owner"], "resources": [{"kind": collect_resource_tags.REPOSITORY, "id": repo}]}
        data = {"schema": collect_resource_tags.RESOURCES_SCHEMA,
                "resources": [{"kind": collect_resource_tags.REPOSITORY, "id": repo, "tags": {"Owner": "sample"}}]}
        payload = json.dumps(data).encode()
        (tags / "resources.json").write_bytes(payload)
        docs = {
            directory / "capture.json": {"observed_at": stamp.isoformat()},
            directory / "listed.json": {"taskArns": [task]},
            directory / "describe-1.json": {"failures": [], "tasks": [{"taskArn": task, "lastStatus": "RUNNING",
                "containers": [{"name": "web", "lastStatus": "RUNNING",
                                "image": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{repo}:test",
                                "imageDigest": digest}]}]},
            tags / "manifest.json": {"schema": collect_resource_tags.MANIFEST_SCHEMA, "account": ACCOUNT,
                "region": REGION, "observed_at": stamp.isoformat(), "resource_count": 1, "complete": True,
                "coverage": {ECR: "not_requested", "AWS_EC2_INSTANCE": "not_requested",
                             collect_resource_tags.REPOSITORY: "complete"}, "tag_keys": ["Owner"],
                "resources_sha256": sha256(payload).hexdigest(),
                "scope_sha256": collect_resource_tags.reviewed_scope_sha256(scope)},
            self.root / "tag-scope.json": scope,
            self.root / "routes.json": {"schema": "patch-raccoon/routing-policy/v1",
                "default_owner": "triage", "tags": {"default": {"owner": {"Owner": {"sample": "sample-team"}}}},
                "rules": [{"id": "apps", "fix_kind": "app_dependency", "owner": "fallback",
                           "issue_type": "Task", "destination": "github:fictional/private", "labels": []}]},
            self.root / "workload-context.json": {"workloads": [
                {"workload": f"{task}#web", "owner": "sample-team", "change_target": "sample/build",
                 "environment": "prod"}]},
        }
        for path, document in docs.items():
            path.write_text(json.dumps(document))
        self.config["guided"] = {"provider": "ecs", "routing_policy": "private/routes.json",
                                 "tag_scope": "private/tag-scope.json",
                                 "workload_context": "private/workload-context.json"}
        self.save()
        return directory

    def guided_findings(self, age):
        capture = Path(self.capture(age, count=2, image=True))
        manifest = json.loads((capture / "manifest.json").read_bytes())
        stamp = manifest["startedAt"]
        raw = json.dumps({"findings": [
            finding(i, WEB, kind=ECR, manager="PYTHON", package="sample-lib", version="1.2.3",
                    severity="CRITICAL", path="/usr/lib/site-packages/sample_lib-1.2.3.dist-info/METADATA",
                    updated=stamp) for i in (1, 2)]}).encode()
        (capture / "page-000001.json").write_bytes(raw)
        manifest["pages"][0]["sha256"] = sha256(raw).hexdigest()
        (capture / "manifest.json").write_text(json.dumps(manifest))
        return capture

    def test_guided_receipt_copy_is_bounded_and_exclusive(self):
        source = Path("input.json")
        target = self.root / "receipt.json"
        source.write_bytes(b"data")
        with patch.object(guided_inputs, "MAX_JSON_BYTES", 4):
            guided_inputs.copy_receipt(source, target)
            with self.assertRaises(FileExistsError):
                guided_inputs.copy_receipt(source, target)
            self.assertEqual(target.read_bytes(), b"data")
            target.unlink()
            with patch.object(guided_inputs, "open_regular_binary", return_value=BytesIO(b"extra")):
                with self.assertRaisesRegex(InputError, "byte limit"):
                    guided_inputs.copy_receipt(source, target)
            self.assertFalse(target.exists())

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "requires POSIX O_NOFOLLOW")
    def test_guided_receipt_rejects_symlink_with_nofollow(self):
        source = Path("input.json")
        source.write_bytes(b"data")
        link = Path("link.json")
        link.symlink_to(source)
        target = self.root / "receipt.json"
        with self.assertRaises(InputError):
            guided_inputs.copy_receipt(link, target)
        with patch.object(Path, "is_symlink", return_value=False):
            with self.assertRaises(OSError):
                guided_inputs.copy_receipt(link, target)
        self.assertFalse(target.exists())

    def test_guided_two_previews_pin_routes_and_measure_observed_findings(self):
        for age, bootstrap in ((10, ("--bootstrap",)), (2, ())):
            bundle = self.guided_fixture(age)
            result = self.cli("run", *bootstrap, "--capture", str(self.guided_findings(age)),
                              "--guided-inputs", str(bundle))
            run = self.root / result["output"]
            queue, routing, review = (
                json.loads((run / name).read_bytes())
                for name in ("queue.json", "routing.json", "pilot-review.json")
            )
            self.assertEqual(queue["policy"]["as_of"], routing["as_of"])
            self.assertEqual(routing["as_of"], review["as_of"])
            self.assertEqual(review["findings_on_observed_running_images"], 2)
            item, = review["candidates"]
            self.assertEqual((item["route_status"], item["owner"]), ("resolved", "sample-team"))
            self.assertEqual(item["reasons"], ["P1", "largest_observed_group"])
            self.assertIsNone(review["tickets_closed"])
            self.assertIsNone(review["triage_hours"])
            self.assertFalse((run / "tickets.json").exists())
            self.assertEqual(self.check(window="12")["check"], "ok")
        self.assertEqual(result["comparison"], "compared")
        (run / "routing.json").write_text("{}")
        self.assertEqual(self.check(rc=3, window="12")["check"], "invalid")

    def test_pilot_extra_does_not_expand_mixed_or_unrouted_scopes(self):
        def action(id_, priority, *, observed=True):
            return {"id": id_, "action": "PATCH", "priority": priority, "findings": 3, "assets": 1,
                    "package": "test", "fixed_version": "2", "evidence": [
                        {"asset": {"kind": ECR, "account": ACCOUNT, "region": REGION, "id": WEB},
                         "finding_ref": str(i), "workload": "test", "workload_live_confirmed": True,
                         "image_identity_basis": "exact" if observed or i != 2 else "platform_child"}
                        for i in range(3)]}
        queue = [action("mixed", "P2_VERIFY", observed=False), action("unresolved", "P2_VERIFY"),
                 action("absent-destination", "P2_VERIFY"), action("urgent-review", "P1_NEXT", observed=False),
                 action("urgent-no-destination", "P1_NEXT"), action("p0", "P0_NOW"), action("eligible", "P2_VERIFY")]
        route = {"items": [{"id": a["id"], "status": "review_required" if a["id"] in
                            {"unresolved", "urgent-review"} else "resolved",
                            "owner": "owner", "route": None if a["id"] in {"absent-destination", "urgent-no-destination"}
                            else {"destination": "fictional"}} for a in queue]}
        report = {"queue": queue, "policy": {"as_of": self.clock.isoformat()}}
        result = guided_inputs.pilot_review(report, route)
        self.assertEqual([row["action_id"] for row in result["candidates"]],
                         ["urgent-review", "urgent-no-destination", "eligible"])
        self.assertEqual(result["candidates"][1]["route_status"], "destination_missing")
        self.assertEqual(result["P0_separate_review"], ["p0"])

    def test_guided_rejects_misbound_receipt_even_with_matching_manifest_pin(self):
        bundle = self.guided_fixture(2)
        resources = bundle / "resource-tags" / "resources.json"
        manifest = bundle / "resource-tags" / "manifest.json"
        payload = json.loads(resources.read_text())
        payload["resources"][0]["id"] = "other-repository"
        raw = json.dumps(payload).encode()
        resources.write_bytes(raw)
        receipt = json.loads(manifest.read_text())
        receipt["resources_sha256"] = sha256(raw).hexdigest()
        manifest.write_text(json.dumps(receipt))
        result = self.cli("run", "--bootstrap", "--capture", str(self.guided_findings(2)),
                          "--guided-inputs", str(bundle), rc=2)
        self.assertEqual(result["failure"], "guided_tags")
        self.assertEqual(list(self.root.glob("run-*")), [])

    def test_guided_rejects_wrong_roster_and_does_not_publish(self):
        bundle = self.guided_fixture(2)
        manifest = bundle / "resource-tags" / "manifest.json"
        data = json.loads(manifest.read_text())
        data["scope_sha256"] = "0" * 64
        manifest.write_text(json.dumps(data))
        result = self.cli("run", "--bootstrap", "--capture", str(self.guided_findings(2)),
                          "--guided-inputs", str(bundle), rc=2)
        self.assertEqual(result["failure"], "guided_tags")
        self.assertEqual(list(self.root.glob("run-*")), [])

    def test_weekly_delta_and_preview_without_delivery(self):
        before = self.first()
        self.assertEqual(before["tickets"], {"mode": "preview", "destinations": 1, "created": 0,
                                             "updated": 0, "planned": 1, "held_back": 1})
        self.assertEqual(before["comparison"], "baseline")
        self.assertEqual(before["run_metrics"]["findings_per_distinct_change"], 1)
        self.assertIsNone(before["run_metrics"]["unmatched_image_share"])
        self.assertEqual(before["trend"], {"state": "baseline"})
        self.assertEqual(self.check()["latest"], before)
        self.assertEqual(before["accounts"], {"expected": 1, "verified": 1})
        self.assertEqual(before["inputs"]["evidence_gaps"], ["inventory_not_supplied"])
        later = self.cli("run", "--capture", self.capture(count=0))
        self.assertNotEqual(later["run_id"], before["run_id"])
        self.assertEqual(later["previous_run_id"], before["run_id"])
        self.assertEqual(later["comparison"], "compared")
        self.assertEqual(later["trend"]["state"], "compared")
        self.assertEqual(later["trend"]["previous"]["distinct_findings"], 1)
        self.assertIsNone(later["trend"]["change"]["findings_per_distinct_change"])
        self.assertEqual(later["tickets"]["planned"], 0)
        directory = self.root / later["output"]
        queue = json.loads((directory / "queue.json").read_text())
        self.assertEqual(queue["delta"]["counts"]["no_longer_observed"], 1)
        self.assertEqual(queue["delta"]["counts"]["scanner_closed"], 0)
        actions = queue["delta"]["actions"]["changes"]
        self.assertEqual({row["state"] for row in actions.values()}, {"absent_unverified"})
        self.assertEqual(later["assessment"], {"scanner_coverage": "not_checked", "remediation": "not_checked"})
        self.assertEqual(self.check()["latest"], later)
        self.assertFalse((self.root / "ticket-state").exists())
        if os.name == "posix":
            for path in [self.state, directory, *directory.iterdir(), *self.state.iterdir()]:
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_failed_attempt_triggers_alert_and_does_not_replace_baseline(self):
        before = self.first()
        failed = self.cli("run", "--capture", self.capture(4, expectedTotal=2), rc=2)
        self.assertEqual(failed["failure"], "rank_compare")
        self.assertEqual(failed["accounts"]["verified"], 0)
        self.assertIsNone(failed["tickets"]["held_back"])
        self.assertEqual(self.check(3)["latest"], failed)
        self.assertNotIn("output", failed)
        self.assertEqual(len(list(self.root.glob("run-*"))), 1)
        corrected = self.cli("run", "--capture", self.capture(2))
        self.assertEqual(corrected["previous_run_id"], before["run_id"])

    def test_missing_stale_future_wrong_scope_and_empty_inventory(self):
        self.assertEqual(self.check(3)["check"], "missing")
        self.assertFalse(self.state.exists())
        for age, fields, reason in ((30, {}, "freshness"), (-2, {}, "scope"),
                                    (3, {"filterCriteria": {}}, "scope"),
                                    (4, {"region": "us-west-1"}, "rank_compare")):
            with self.subTest(age=age):
                result = self.cli("run", "--bootstrap", "--capture", self.capture(age, **fields), rc=2)
                self.assertEqual(result["failure"], reason)
                self.assertEqual(self.check(3)["check"], "incomplete")
        inventory = self.root / "inventory.json"
        self.config["workloads"] = str(inventory)
        self.save()
        valid = self.capture(1)
        for rows in ([], [target(HOST_1, "example", observed_at=(self.clock - timedelta(days=4)).isoformat())]):
            inventory.write_text(json.dumps({"workloads": rows}))
            result = self.cli("run", "--bootstrap", "--capture", valid, rc=2)
            self.assertEqual(result["failure"], "freshness")
            self.assertIn(result["inputs"]["inventory"], ("stale_or_future", "empty"))

    def test_receipt_history_keeps_capture_age_scope_and_gaps(self):
        inventory = self.root / "inventory.json"
        self.config["workloads"] = str(inventory)
        self.save()
        stamp = (self.clock - timedelta(hours=1)).isoformat()
        row = target(WEB, "example", kind=ECR, observed_at=stamp)
        doc = {"workloads": [row], "kubernetes_capture": {
            "scope": "supplied_pods_only", "observed_at": stamp,
            "cluster": "private-data",
            "counts": {"pods_observed": 2, "workload_rows": 1, "missing_or_unusable_image_digest": 1},
        }}
        inventory.write_text(json.dumps(doc))
        before = self.cli("run", "--bootstrap", "--capture", self.capture(10, image=True))
        inputs = before["inputs"]
        self.assertEqual(inputs["inventory_capture"]["observed_at"], stamp)
        self.assertEqual(inputs["inventory_capture"]["unusable_digest_rows"], 1)
        self.assertEqual(inputs["evidence_gaps"], [
            "inventory_coverage_limited_to_supplied_scope", "inventory_missing_or_unusable_digests",
        ])
        self.assertEqual(self.check()["latest"], before)
        doc["workloads"][0]["observed_at"] = (self.clock - timedelta(days=4)).isoformat()
        doc["kubernetes_capture"]["observed_at"] = doc["workloads"][0]["observed_at"]
        inventory.write_text(json.dumps(doc))
        failed = self.cli("run", "--capture", self.capture(2, image=True), rc=2)
        self.assertEqual(failed["failure"], "freshness")
        self.assertIn("inventory_receipt_stale", failed["inputs"]["evidence_gaps"])
        self.assertEqual(self.check(3)["latest"], failed)

    def test_no_implicit_rebaseline_replay_or_tampered_baseline(self):
        capture = self.capture(9)
        self.assertEqual(self.cli("run", "--capture", capture, rc=2)["failure"], "baseline")
        good = self.cli("run", "--capture", capture, "--bootstrap")
        self.assertEqual(self.cli("run", "--capture", capture, "--bootstrap", rc=2)["failure"], "baseline")
        self.assertEqual(self.cli("run", "--capture", capture, rc=2)["failure"], "rank_compare")
        path = self.root / good["output"] / "snapshot.json"
        path.write_bytes(path.read_bytes() + b" ")
        self.assertEqual(self.cli("run", "--capture", self.capture(7), rc=2)["failure"], "baseline")

    def test_crash_is_visible_and_lock_is_released(self):
        with patch.object(weekly, "preview", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.first()
        latest = self.check(3)["latest"]
        self.assertEqual((latest["stage"], latest["status"]), ("preview", "running"))
        self.assertIsNone(latest["exit_code"])
        self.cli("run", "--capture", self.capture(8), "--bootstrap")

    def test_overlap_never_starts_collection(self):
        state = weekly.state_directory("demo", create=True)
        lock_path = weekly._ensure_private_state_file(state / "writer.lock", create=True)
        with closing(sqlite3.connect(lock_path)) as other:
            other.execute("BEGIN IMMEDIATE")
            busy = self.cli("run", "--bootstrap", "--collect", "--expect-total", "1", rc=2)
        self.assertEqual(busy["failure"], "lock")
        self.assertFalse((state / "history.sqlite3").exists())

    def test_scheduled_collection_requires_fresh_count_and_catches_failures(self):
        self.assertEqual(self.cli("run", "--bootstrap", "--collect", rc=2)["failure"], "setup")
        with patch.object(weekly, "collect_selected", side_effect=weekly.CollectionError("private-data")):
            self.assertEqual(self.cli("run", "--bootstrap", "--collect", "--expect-total", "1",
                                      rc=2)["failure"], "collect")
        with patch.object(weekly, "collect_selected") as collect:
            capture = Path(self.capture())
            collect.side_effect = lambda path, *args: capture.rename(path)
            result = self.cli("run", "--bootstrap", "--collect", "--expect-total", "1")
            self.assertEqual(collect.call_args.args[1:], ("fictional-reader", REGION, ACCOUNT, 1))
            self.assertTrue((self.root / result["output"] / "capture" / "manifest.json").is_file())

    def test_deadline_clock_and_output_integrity(self):
        before = self.first()
        with patch.object(weekly, "now", return_value=self.clock + timedelta(hours=8)):
            self.assertEqual(self.check(3)["check"], "missed")
        with patch.object(weekly, "now", return_value=self.clock + timedelta(hours=18)):
            self.assertEqual(self.check(3, "24")["check"], "stale")
        with patch.object(weekly, "now", return_value=self.clock - timedelta(hours=1)):
            self.assertEqual(self.check(3)["check"], "invalid")
        self.config["destinations"] = []
        self.save()
        self.assertEqual(self.check(3)["check"], "invalid")
        self.config["destinations"] = [{"type": "github", "repo": "fictional/private"}]
        self.save()
        (self.root / before["output"] / "brief.txt").unlink()
        self.assertEqual(self.check(3)["check"], "invalid")
        self.assertEqual(self.cli("run", "--capture", self.capture(), rc=2)["failure"], "baseline")

    def slot(self, hours):
        return (self.clock - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def test_scheduled_slot_retries_only_failed_attempts(self):
        self.first()
        slot = ("--scheduled-at", self.slot(3))
        failed = self.cli("run", *slot, "--capture", self.capture(2, expectedTotal=22), rc=2)
        self.assertEqual(failed["phases"]["rank_compare"], "failed")
        completed = self.cli("run", *slot, "--capture", self.capture(1))
        self.assertNotEqual(completed["run_id"], failed["run_id"])
        self.assertEqual(completed["slot_id"], failed["slot_id"])
        self.assertEqual(completed["scheduled_at"], weekly.utc_slot(slot[1]))
        self.assertEqual(set(completed["phases"].values()), {"passed"})
        manifest = (self.root / "example-1/manifest.json").read_bytes()
        self.assertEqual(completed["inputs"]["sha256"]["manifest"], sha256(manifest).hexdigest())
        duplicate = self.cli("run", *slot, "--collect", "--expect-total", "1", rc=4)
        self.assertEqual(duplicate["status"], "skipped")
        self.assertEqual(duplicate["completed_run_id"], completed["run_id"])
        current = self.cli("check", *slot, "--within-hours", "4")
        self.assertEqual(current["latest"], completed)
        self.assertEqual(self.cli("check", *slot, "--within-hours", "1", rc=3)["check"], "missed")
        other = self.cli("check", "--scheduled-at", self.slot(2), "--within-hours", "4", rc=3)
        self.assertEqual(other["check"], "missed")

    def test_slot_rejects_old_capture_future_timestamp_and_naive_clock(self):
        result = self.first("--scheduled-at", self.slot(3), rc=2)
        self.assertEqual(result["failure"], "freshness")
        future = self.cli("run", "--bootstrap", "--scheduled-at", self.slot(-2),
                          "--collect", "--expect-total", "0", rc=2)
        self.assertEqual(future["failure"], "setup")
        with self.assertRaises(ValueError):
            weekly.utc_slot("2026-12-01T00:00:00")

    def test_unrelated_inventory_and_digest_map_cannot_pass(self):
        inventory = self.root / "inventory.json"
        mapping = self.root / "mapping.json"
        self.config.update(workloads=str(inventory), digest_map=str(mapping))
        self.save()
        observed_at = self.clock.isoformat()
        valid = target(HOST_1, "example", observed_at=observed_at)
        maps = {"format": "patch-raccoon/digest-map/v1", "images": [
            {"account": ACCOUNT, "region": REGION, "repository": "sample", "observed_at": observed_at,
             "index_digest": "sha256:" + "a" * 64, "manifests": []}]}
        capture = self.capture()
        for input_name in ("workloads", "digest_map"):
            for key, foreign in (("account", "222222222222"), ("region", "us-west-2")):
                with self.subTest(input_name=input_name, field=key):
                    workloads = {"workloads": [({**valid, key: foreign} if input_name == "workloads" else valid)]}
                    images = maps if input_name == "workloads" else {
                        **maps, "images": [{**maps["images"][0], key: foreign}]}
                    inventory.write_text(json.dumps(workloads))
                    mapping.write_text(json.dumps(images))
                    result = self.cli("run", "--bootstrap", "--capture", capture, rc=2)
                    self.assertEqual(result["failure"], "inventory_scope")
                    self.assertEqual(self.check(3)["check"], "incomplete")

    def test_ad_hoc_attempt_does_not_hide_exact_scheduled_success(self):
        slot = ("--scheduled-at", self.slot(4))
        scheduled = self.cli("run", "--bootstrap", *slot, "--capture", self.capture(3))
        adhoc = self.cli("run", "--capture", self.capture(2))
        self.assertEqual(self.check()["latest"], adhoc)
        self.assertEqual(self.cli("check", *slot, "--within-hours", "6")["latest"], scheduled)
        self.cli("run", "--capture", self.capture(1, expectedTotal=9), rc=2)
        self.assertEqual(self.check(3)["check"], "incomplete")
        self.assertEqual(self.cli("check", *slot, "--within-hours", "6")["latest"], scheduled)

    def test_optional_source_is_never_silently_dropped(self):
        self.config["kev"] = "private/unsupported.json"
        self.save()
        self.assertEqual(self.first(rc=2)["failure"], "setup")

    def test_local_only_inventory(self):
        inventory = self.root / "inventory.json"
        inventory.write_text(json.dumps({"workloads": [target(HOST_1, "example", observed_at=self.clock.isoformat())]}))
        self.config.update(workloads=str(inventory), destinations=[])
        self.save()
        result = self.first()
        self.assertEqual(result["inputs"]["inventory"], "fresh")
        self.assertEqual(result["tickets"]["destinations"], 0)
        self.assertFalse((self.root / result["output"] / "tickets.json").exists())
        self.assertEqual(self.check()["check"], "ok")

    def test_cli_offline_from_fresh_checkout(self):
        # Resolve modules from the pinned source while running in an isolated private directory.
        env = {"PYTHONPATH": str(Path(__file__).resolve().parents[1])}
        for argv in (["run", "demo", "--capture", self.capture(), "--bootstrap"],
                     ["check", "demo", "--within-hours", "2"]):
            result = subprocess.run([sys.executable, "-S", "-m", "contrib.weekly", *argv], env=env,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout)["exit_code"], 0)

    @unittest.skipUnless(os.name == "posix", "POSIX file mode checks")
    def test_weekly_rejects_loose_mode_state_files(self):
        self.first()
        state = weekly.state_directory("demo")
        lock_path = state / "writer.lock"
        db_path = state / "history.sqlite3"
        self.assertEqual(lock_path.stat().st_mode & 0o077, 0)
        self.assertEqual(db_path.stat().st_mode & 0o077, 0)

        cap = self.capture(1)
        for bad_mode in (0o644, 0o660):
            lock_path.chmod(bad_mode)
            try:
                res = self.cli("run", "--capture", cap, rc=2)
                self.assertEqual(res["failure"], "storage")
                self.assertEqual(self.check(3)["check"], "invalid")
            finally:
                lock_path.chmod(0o600)

            db_path.chmod(bad_mode)
            try:
                res = self.cli("run", "--capture", cap, rc=2)
                self.assertEqual(res["failure"], "storage")
                self.assertEqual(self.check(3)["check"], "invalid")
            finally:
                db_path.chmod(0o600)

        # Positive: once restored to 0o600, both check and run succeed again.
        self.assertEqual(self.check()["check"], "ok")
        self.assertEqual(self.cli("run", "--capture", cap)["exit_code"], 0)

    @unittest.skipUnless(os.name == "posix", "POSIX file mode checks")
    def test_ensure_private_state_file_direct_checks(self):
        target_path = self.root / "direct.state"
        created = weekly._ensure_private_state_file(target_path, create=True)
        self.assertEqual(created, target_path)
        self.assertEqual(target_path.stat().st_mode & 0o077, 0)
        self.assertEqual(weekly._ensure_private_state_file(target_path, create=False), target_path)
        self.assertEqual(weekly._ensure_private_state_file(target_path, create=True), target_path)

        for bad_mode in (0o644, 0o660):
            target_path.chmod(bad_mode)
            try:
                for create in (False, True):
                    with self.subTest(mode=oct(bad_mode), create=create):
                        with self.assertRaises(ValueError):
                            weekly._ensure_private_state_file(target_path, create=create)
            finally:
                target_path.chmod(0o600)

        if hasattr(os, "mkfifo"):
            fifo_path = self.root / "direct.fifo"
            os.mkfifo(fifo_path, 0o600)
            for create in (False, True):
                with self.subTest(fifo_create=create):
                    with self.assertRaises(ValueError):
                        weekly._ensure_private_state_file(fifo_path, create=create)

        # Verify O_NONBLOCK is passed for create=True as well.
        seen_flags = []
        real_open = os.open

        def _spy_open(path, flags, mode=0o777, *args, **kwargs):
            seen_flags.append(flags)
            return real_open(path, flags, mode, *args, **kwargs)

        with patch("contrib.weekly.os.open", side_effect=_spy_open):
            weekly._ensure_private_state_file(target_path, create=True)
        self.assertEqual(len(seen_flags), 1)
        self.assertTrue(seen_flags[0] & os.O_NONBLOCK)
        self.assertTrue(seen_flags[0] & os.O_NOFOLLOW)

        # Missing regular file with create=False raises FileNotFoundError for weekly.check().
        missing_state = self.root / "absent.state"
        with self.assertRaises(FileNotFoundError):
            weekly._ensure_private_state_file(missing_state, create=False)

        # Unconditional symlink rejection (live and dangling) under both real O_NOFOLLOW and O_NOFOLLOW=0.
        sym_path = self.root / "direct.link"
        sym_path.symlink_to(target_path)
        dangling_target = self.root / "never_created.state"
        dangling_link = self.root / "dangling.link"
        dangling_link.symlink_to(dangling_target)

        def _forbid_link_open(path, flags, mode=0o777, *args, **kwargs):
            if Path(path) in (sym_path, dangling_link):
                raise AssertionError("os.open must not run on symlink")
            return real_open(path, flags, mode, *args, **kwargs)

        for link in (sym_path, dangling_link):
            for create in (False, True):
                for nofollow_zero in (False, True):
                    with self.subTest(link=link.name, create=create, nofollow_zero=nofollow_zero):
                        with patch("contrib.weekly.os.open", side_effect=_forbid_link_open):
                            if nofollow_zero:
                                with patch.object(os, "O_NOFOLLOW", 0):
                                    with self.assertRaises(ValueError):
                                        weekly._ensure_private_state_file(link, create=create)
                            else:
                                with self.assertRaises(ValueError):
                                    weekly._ensure_private_state_file(link, create=create)
        self.assertFalse(dangling_target.exists())

        # Existing state directory missing history.sqlite3 reports check=="missing".
        self.first()
        state = weekly.state_directory("demo")
        (state / "history.sqlite3").unlink()
        self.assertEqual(self.check(3)["check"], "missing")

        # PermissionError from Path.is_symlink maps cleanly in both check() and run().
        cap = self.capture(1)
        with patch.object(Path, "is_symlink", side_effect=PermissionError("EACCES")):
            self.assertEqual(self.check(3)["check"], "invalid")
            self.assertEqual(self.cli("run", "--capture", cap, rc=2)["failure"], "storage")

    def test_checksum_regular_file_and_boundary_guards(self):
        # Empty and multi-chunk regular files match sha256(bytes).
        empty = self.root / "empty.bin"
        empty.write_bytes(b"")
        self.assertEqual(weekly.checksum(empty), sha256(b"").hexdigest())

        data = b"synthetic-payload"
        regular = self.root / "regular.bin"
        regular.write_bytes(data)
        with patch.object(weekly, "_CHECKSUM_CHUNK_BYTES", 5):
            self.assertEqual(weekly.checksum(regular), sha256(data).hexdigest())

        # Directory and missing path are rejected cleanly.
        for bad in (self.root / "missing.bin", self.root):
            with self.subTest(bad=bad.name), self.assertRaises(ValueError):
                weekly.checksum(bad)

        # Size boundary: exact limit succeeds, limit + 1 fails without huge disk writes.
        with patch.object(weekly, "MAX_JSON_BYTES", len(data)):
            self.assertEqual(weekly.checksum(regular), sha256(data).hexdigest())
        with patch.object(weekly, "MAX_JSON_BYTES", len(data) - 1):
            with self.assertRaises(ValueError):
                weekly.checksum(regular)

        # Growing file: fstat reports size within cap, chunked read enforces cap.
        real_fstat = os.fstat

        def _shrunk_fstat(fd):
            st = real_fstat(fd)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink,
                                   st.st_uid, st.st_gid, 4, st.st_atime, st.st_mtime, st.st_ctime))

        with patch.object(weekly, "MAX_JSON_BYTES", len(data) - 1), \
                patch.object(weekly, "_CHECKSUM_CHUNK_BYTES", 5), \
                patch("contrib.weekly.os.fstat", side_effect=_shrunk_fstat):
            with self.assertRaises(ValueError):
                weekly.checksum(regular)

        if os.name == "posix":
            seen_flags = []
            real_open = os.open

            def _spy_open(path, flags, *args, **kwargs):
                seen_flags.append(flags)
                return real_open(path, flags, *args, **kwargs)

            with patch("contrib.weekly.os.open", side_effect=_spy_open):
                self.assertEqual(weekly.checksum(regular), sha256(data).hexdigest())
            self.assertEqual(len(seen_flags), 1)
            self.assertTrue(seen_flags[0] & os.O_NOFOLLOW)
            self.assertTrue(seen_flags[0] & os.O_NONBLOCK)
            self.assertEqual(seen_flags[0] & os.O_ACCMODE, os.O_RDONLY)

            # Live and dangling symlinks are rejected before os.open (including O_NOFOLLOW=0).
            sym = self.root / "regular.link"
            sym.symlink_to(regular)
            dangling = self.root / "dangling-checksum.link"
            dangling.symlink_to(self.root / "absent-target.bin")

            def _forbid_open(path, flags, *args, **kwargs):
                if Path(path) in (sym, dangling):
                    raise AssertionError("os.open must not run on symlink")
                return real_open(path, flags, *args, **kwargs)

            for link in (sym, dangling):
                for nofollow_zero in (False, True):
                    with self.subTest(link=link.name, nofollow_zero=nofollow_zero):
                        with patch("contrib.weekly.os.open", side_effect=_forbid_open):
                            if nofollow_zero:
                                with patch.object(os, "O_NOFOLLOW", 0), self.assertRaises(ValueError):
                                    weekly.checksum(link)
                            else:
                                with self.assertRaises(ValueError):
                                    weekly.checksum(link)

            # Simulated symlink TOCTOU race hits O_NOFOLLOW (ELOOP) -> ValueError.
            with patch.object(Path, "is_symlink", return_value=False), \
                    patch.object(Path, "is_file", return_value=True):
                with self.assertRaises(ValueError):
                    weekly.checksum(sym)

            if hasattr(os, "mkfifo"):
                fifo = self.root / "checksum.fifo"
                os.mkfifo(fifo, 0o600)
                with self.assertRaises(ValueError):
                    weekly.checksum(fifo)
                # Simulated FIFO TOCTOU race must not block thanks to O_NONBLOCK + fstat S_ISREG.
                with patch.object(Path, "is_file", return_value=True):
                    with self.assertRaises(ValueError):
                        weekly.checksum(fifo)
