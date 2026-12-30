"""Offline counterexamples for grouping, retirement, exceptions and lifecycle."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from contrib.connections import FORMAT as SETUP_FORMAT
from contrib.group_ticket_apply import make_approval
from contrib.issue_api import DeliveryError
from contrib.ticket_lifecycle import RECEIPTS, fingerprint
from contrib.ticket_plan import DIAGNOSTIC_REVIEW, EXCEPTIONS, asset_key, build_plan
from contrib.tickets import validate_plan
from make_demo import ACCOUNT, AS_OF, ECR, HOST_1, HOST_2, REGION, STALE, T, WEB, finding, target
from patchqueue import Capture, Policy, diagnose
from patchqueue.inputs import InputError
from patchqueue.pages import FORMAT

DEST = {"type": "github", "repo": "sample-org/review"}
ROOT = Path(__file__).resolve().parents[1]


def route(report, action, scopes, kind="host_patch", owner="platform"):
    route_ = {"destination": "github:sample-org/review", "issue_type": "review", "labels": ["review"]}
    fields = {"owner": owner, "owner_source": "tag", "status": "resolved", "route": route_}
    item = {"id": action, **fields, "fix_kind": kind,
            "scopes": [{"asset": asset, "workload": workload, **fields,
                        "owner_tag_keys": ["Owner"], "tag_capture_state": "fresh"}
                       for asset, workload in scopes]}
    return {"schema": "patch-raccoon/routing-preview/v1", "as_of": report["policy"]["as_of"],
            "queue_sha256": fingerprint(report["queue"]), "items": [item]}


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def save(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data))
        return path

    def queue(self, findings, inventory=(), **kw):
        return diagnose(self.save("source.json", {"findings": findings}),
                        policy=Policy(AS_OF), workloads=self.save("workloads.json", {"workloads": list(inventory)}), **kw)

    def test_fallback_groups_only_shared_remediation_surface_and_honors_caps(self):
        report = self.queue([finding(1, HOST_1), finding(2, HOST_2), finding(3, WEB, kind=ECR),
                             finding(4, HOST_2, fixed="2.0.0")])
        plan = build_plan(report, DEST)
        self.assertEqual(sorted(len(i["action_ids"]) for i in plan["issues"]), [1, 1, 2])
        self.assertEqual(build_plan(report, DEST, cap=1)["counts"]["issues_held"], 2)
        self.assertEqual(build_plan(report, DEST, cap=0)["counts"]["actions_held"], 4)
        self.assertEqual(build_plan(report, DEST, minimum_priority="P1")["counts"]["actions_held"], 4)
        with self.assertRaises(DeliveryError):
            validate_plan(plan)

    def test_exact_target_groups_distinct_packages_but_separates_owners(self):
        findings = [finding(1, HOST_1), finding(2, HOST_1, package="unrelated"), finding(3, HOST_2)]
        inventory = [target(HOST_1, "demo", change_target="retail"), target(HOST_2, "other", change_target="retail", owner="other")]
        report = self.queue(findings, inventory)
        before = deepcopy(report)
        plan = build_plan(report, DEST)
        self.assertEqual(sorted(len(issue["action_ids"]) for issue in plan["issues"]), [1, 2])
        self.assertEqual(report, before)
        self.assertEqual({i["id"] for i in plan["issues"]},
                         {i["id"] for i in build_plan(report, dict(DEST, repo="Sample-Org/Review"))["issues"]})
        self.assertFalse({i["id"] for i in plan["issues"]} &
                         {i["id"] for i in build_plan(report, dict(DEST, repo="different/review"))["issues"]})

    def test_same_target_keeps_different_resource_surfaces_and_remediation_types_separate(self):
        report = self.queue([finding(1, HOST_1), finding(2, WEB, kind=ECR), finding(3, WEB, kind=ECR, fixed="NotAvailable", package="unfixed-lib")],
                            [target(HOST_1, "host", change_target="shared"),
                             target(WEB, "service", kind=ECR, change_target="shared")])
        self.assertTrue(all(a["change_target"] == "shared" for a in report["queue"]))
        plan = build_plan(report, DEST, cap=10)
        self.assertEqual(len(plan["issues"]), 3)
        self.assertEqual({i["action"] for i in plan["issues"]}, {"PATCH", "MITIGATE"})
        self.assertTrue(all(len(i["action_ids"]) == 1 for i in plan["issues"]))

    def test_route_requires_exact_queue_and_scope(self):
        report = self.queue([finding(1, HOST_1)])
        action, = report["queue"]
        routing = route(report, action["id"], [(action["evidence"][0]["asset"], None)])
        self.assertEqual(build_plan(report, DEST, routing=routing)["issues"][0]["owner"], "platform")
        self.assertFalse(build_plan(report, dict(DEST, repo="elsewhere/review"), routing=routing)["issues"])
        routing["items"][0]["scopes"] = []
        self.assertFalse(build_plan(report, DEST, routing=routing)["issues"])
        routing["queue_sha256"] = "a" * 64
        with self.assertRaises(InputError):
            build_plan(report, DEST, routing=routing)

    def test_distinct_urgent_holds_fail_even_if_another_destination_is_configured(self):
        report = self.queue([finding(1, HOST_1), finding(2, HOST_2, package="second")])
        p0, p1 = report["queue"]
        # Use the canonical priority labels enforced by the queue consumers.
        from patchqueue.history import TIERS
        p0["priority"], p1["priority"] = TIERS[:2]
        def routed(action):
            return route(report, action["id"], [(action["evidence"][0]["asset"], None)])
        routing = routed(p0)
        routing["items"].extend(routed(p1)["items"])
        for item in routing["items"][1:]:
            for scoped in [item, *item["scopes"]]:
                scoped["route"]["destination"] = "github:other/restricted"
        with self.assertRaisesRegex(InputError, p1["id"] + ": route_targets_another_destination"):
            build_plan(report, DEST, routing=routing)
        with self.assertRaises(InputError) as exc:
            build_plan(report, DEST, routing=routing, cap=0)
        self.assertIn(p0["id"] + ": issue_cap", str(exc.exception))
        self.assertIn(p1["id"] + ": route_targets_another_destination", str(exc.exception))
        self.assertNotIn("github:other/restricted", str(exc.exception))
        diagnostic = build_plan(report, DEST, routing=routing, cap=0, preview_only=True)
        self.assertEqual(diagnostic["schema"], DIAGNOSTIC_REVIEW)
        self.assertEqual(set(diagnostic["urgent_blockers"]), {p0["id"], p1["id"]})
        with self.assertRaises(InputError):
            make_approval(diagnostic, DEST, "601", [p0["id"]], [])
        with self.assertRaisesRegex(InputError, p0["id"] + ": route_missing"):
            build_plan(report, DEST)
        both = routed(p0)
        both["items"].extend(routed(p1)["items"])
        with self.assertRaisesRegex(InputError, p1["id"] + ": below_minimum_priority"):
            build_plan(report, DEST, routing=both, minimum_priority="P0")
        self.assertEqual(build_plan(report, DEST, routing=both)["urgent_blockers"], {})

    def test_opt_in_verifies_image_lineage_without_faking_remediation(self):
        from patchqueue.routing import preview

        examples = ROOT / "examples"
        scan = examples / "review-demos/urgent-trivy-os.json"
        report = diagnose(scan, policy=Policy(AS_OF), kev=examples / "kev.json")
        action, = report["queue"]
        policy = self.save("routes.json", {
            "schema": "patch-raccoon/routing-policy/v1", "default_owner": "triage",
            "rules": [{"id": "image", "fix_kind": "likely_base_image", "owner": "registry",
                       "labels": [], "issue_type": "Task", "destination": "github:sample-org/review"}]})
        routes = preview(report, policy)
        before = deepcopy(report)
        self.assertEqual(action["priority"], "P1_NEXT")
        with self.assertRaisesRegex(InputError, "route_not_resolved"):
            build_plan(report, DEST, routing=routes)
        accepted = build_plan(report, DEST, routing=routes, verify_base_image=True)
        issue, = accepted["issues"]
        self.assertIs(accepted["verify_base_image_opt_in"], True)
        self.assertEqual(accepted["urgent_blockers"], {})
        self.assertEqual((issue["kind"], issue["basis"], issue["action"], issue["priority"], issue["owner"]),
                         ("verify_base_image", "verify_base_image", "VERIFY_BASE_IMAGE", "P1_NEXT", "registry"))
        self.assertIs(issue["review_only"], True)
        self.assertIs(issue["lineage_verified"], False)
        self.assertEqual(issue["action_ids"], [action["id"]])
        self.assertEqual(issue["actions"][0]["action"], "PATCH")
        self.assertEqual(report, before)

        with self.assertRaisesRegex(InputError, "requires a matching"):
            build_plan(report, DEST, verify_base_image=True)
        with self.assertRaisesRegex(InputError, "requires a confidential"):
            build_plan(report, dict(DEST, visibility="public"), routing=routes, verify_base_image=True)
        with self.assertRaisesRegex(InputError, "another_destination"):
            build_plan(report, dict(DEST, repo="sample-org/other"), routing=routes, verify_base_image=True)

        for field, value in (("lineage_verified", True), ("owner_source", "default"), ("status", "resolved"),
                             ("priority", "P2_VERIFY"), ("rule_ids", [])):
            with self.subTest(field=field):
                untrusted = deepcopy(routes)
                untrusted["items"][0][field] = value
                with self.assertRaises(InputError):
                    build_plan(report, DEST, routing=untrusted, verify_base_image=True)
        inconsistent = deepcopy(routes)
        inconsistent["items"][0]["scopes"][0]["asset"]["id"] += "-other"
        with self.assertRaisesRegex(InputError, "route_scope_mismatch"):
            build_plan(report, DEST, routing=inconsistent, verify_base_image=True)

        forged = deepcopy(report)
        # A forged routing-preview entry still needs the queue's actual OS identity.
        forged["queue"][0]["evidence"][0]["package_context"].pop("trivy_package_class")
        forged_routes = deepcopy(routes)
        forged_routes["queue_sha256"] = fingerprint(forged["queue"])
        with self.assertRaisesRegex(InputError, "route_not_resolved"):
            build_plan(forged, DEST, routing=forged_routes, verify_base_image=True)

        low = diagnose(scan, policy=Policy(AS_OF))
        low_plan = build_plan(low, DEST, routing=preview(low, policy), verify_base_image=True)
        self.assertEqual(low_plan["issues"], [])

    def test_exception_requires_actual_no_fix_even_with_unroutable_action(self):
        report = self.queue([finding(1, HOST_1, fixed=None)])
        action, = report["queue"]
        sidecar = {"schema": EXCEPTIONS, "exceptions": [
            {"action_id": action["id"], "owner": "platform", "review_by": T}]}
        issue, = build_plan(report, DEST, exceptions=sidecar)["issues"]
        self.assertTrue(issue["exception"]["overdue"])
        self.assertEqual(build_plan(report, DEST, exceptions=sidecar, cap=0)["overdue_exceptions"], [action["id"]])
        fixed = self.queue([finding(1, HOST_1)])
        action, = fixed["queue"]
        sidecar["exceptions"][0]["action_id"] = action["id"]
        routing = route(fixed, action["id"], [(action["evidence"][0]["asset"], None)])
        routing["items"][0]["status"] = "conflict"
        with self.assertRaises(InputError):
            build_plan(fixed, DEST, routing=routing, exceptions=sidecar, cap=0, minimum_priority="P0")

    def test_retirement_requires_review_route_and_unprotected_image(self):
        workloads = self.save("workloads.json", {"workloads": []})
        scope = {"account": ACCOUNT, "region": REGION, "repository": "web"}
        digest = WEB.partition("@")[2]
        directory = self.save("scope.json", {"format": "patch-raccoon/retirement-scope/v1",
                            "observed_at": T, "workloads_sha256": sha256(workloads.read_bytes()).hexdigest(),
                            "all_consumers_checked": True, "retention_checked": True,
                            "images": [dict(scope, platform_digest=digest)]})
        evidence = self.save("ecr.json", {"schema": "patch-raccoon/ecr-image-evidence/v1", "observed_at": T,
                             "reviewed_protected_tag_patterns": ["keep*"],
                             "images": [dict(scope, digest=digest, pushed_at=STALE, tags=["fixture"])],
                             "lifecycle_receipts": []})
        report = self.queue([finding(1, WEB, kind=ECR, image_count=0)], retirement_scope=directory,
                            ecr_image_evidence=evidence)
        asset = report["retirement_review"]["candidates"][0]["asset"]
        routing = route(report, "retire:" + fingerprint(asset_key(asset))[:20], [(asset, None)], kind="retirement")
        self.assertFalse(build_plan(report, DEST, routing=routing)["issues"])
        issue, = build_plan(report, DEST, routing=routing, retirement=True)["issues"]
        self.assertEqual(issue["action"], "RETIRE_REVIEW")
        self.assertEqual(issue["retirement"]["last_pushed"]["age_days"], 8)
        policy = self.save("routes.json", {
            "schema": "patch-raccoon/routing-policy/v1", "default_owner": "triage", "tags": {},
            "rules": [{"id": "retire", "fix_kind": "retirement", "owner": "registry",
                       "labels": [], "issue_type": "Task", "destination": "github:sample-org/review"}]})
        private = self.root / "private"
        private.mkdir(mode=0o700)
        self.save(private / "team.json", {"format": SETUP_FORMAT, "destinations": [DEST],
                                         "source": {"type": "file", "file": "source.json"}})
        common = ["--findings", str(self.root / "source.json"), "--workloads", str(workloads),
                  "--as-of", AS_OF.isoformat(), "--retirement-scope", str(directory),
                  "--ecr-image-evidence", str(evidence)]
        env = {"PATH": "", "HOME": str(self.root), "PYTHONPATH": str(ROOT)}
        def run(module, *args):
            result = subprocess.run([sys.executable, "-S", "-m", module, *args], cwd=self.root,
                                    env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        run("patchqueue", *common, "--format", "json", "--output", "private/queue.json")
        run("patchqueue", *common, "--routing-policy", str(policy), "--format", "routing-json",
            "--output", "private/routes.json")
        run("contrib.ticket_plan", "team", "--only", "github:sample-org/review",
            "--queue", "private/queue.json", "--routing", "private/routes.json",
            "--retirement", "--require-owner", "--out", "retirement")
        generated = json.loads((private / "ticket-review-retirement.json").read_text())
        self.assertEqual([(i["kind"], i["owner"]) for i in generated["issues"]],
                         [("retirement", "registry")])
        report["ecr_image_evidence"]["images"][0]["protection_state"] = "matched"
        self.assertFalse(build_plan(report, DEST, routing=routing, retirement=True)["issues"])

    def capture(self, day, status, **filters):
        d = self.root / ("capture-" + str(day))
        d.mkdir(exist_ok=True)
        page = self.save(d / "page-000001.json", {"findings": [
            finding(1, HOST_1, status=status)] if status else []})
        self.save(d / "manifest.json", {"format": FORMAT, "region": REGION,
                  "filterCriteria": {"awsAccountId": [{"comparison": "EQUALS", "value": ACCOUNT}], **filters},
                  "startedAt": f"2026-12-{day:02d}T00:00:00Z", "completedAt": f"2026-12-{day:02d}T00:01:00Z",
                  "expectedTotal": int(bool(status)), "pages": [{"file": page.name,
                      "sha256": sha256(page.read_bytes()).hexdigest(), "requestTokenSha256": None}]})
        return diagnose(Capture(d), policy=Policy(AS_OF.replace(day=day))), d

    def history(self, **filters):
        report, path = self.capture(1, "ACTIVE", **filters)
        prior = build_plan(report, DEST)
        receipt = {"id": prior["issues"][0]["id"], "remote": "1", "delivery": "a" * 32,
                   "state": "accepted", "accepted_at": "2026-12-01T21:00:00Z", "note": None}
        return dict(previous=report, prior_plan=prior, previous_capture=path, project_id="112",
                    capture=self.root / "capture-2", receipts={
                        "schema": RECEIPTS, "project_id": "112", "plan_sha256": fingerprint(prior),
                        "tickets": [receipt]})

    def test_closed_alone_is_not_proof_and_partial_capture_does_not_draft(self):
        history = self.history()
        for status in (None, "SUPPRESSED", "ACTIVE", "CLOSED"):
            report, _ = self.capture(2, status)
            plan = build_plan(report, DEST, history=history)
            self.assertEqual(plan["notes"], [])
            if status == "CLOSED":
                self.assertEqual(plan["skipped_notes"][0]["reason"], "scanner_closed_needs_remediation_proof")
        with self.assertRaises(InputError):
            build_plan(report, DEST, history=history | {"project_id": "666"})

    def test_active_only_manifest_cannot_authorize_lifecycle_states(self):
        f = {"findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}]}
        history = self.history(**f)
        report, _ = self.capture(2, "CLOSED", **f)
        with self.assertRaises(InputError):
            build_plan(report, DEST, history=history)

    def test_cli_outputs_private_review_only_cannot_apply_or_overwrite(self):
        private = self.root / "private"
        private.mkdir(mode=0o700)
        self.save(private / "team.json", {"format": SETUP_FORMAT, "destinations": [DEST],
                                         "source": {"type": "file", "file": "source.json"}})
        self.save("queue.json", self.queue([finding(1, HOST_1)]))
        cmd = [sys.executable, "-S", "-m", "contrib.ticket_plan", "team", "--only", "github:sample-org/review",
               "--queue", "queue.json", "--out", "review"]
        env = {"PATH": "", "HOME": str(self.root), "PYTHONPATH": str(ROOT)}
        def run(*args):
            return subprocess.run([*cmd, *args], cwd=self.root, env=env, text=True, capture_output=True)
        for extra, expected in (
            (("--routing", "does-not-exist.json"), "--routing: expected a readable"),
            (("--routing", str(self.save("routes.json", {"schema": "patch-raccoon/routing-policy/v1"}))),
             "not the routing policy"),
            (("--retirement",), "requires a matching --routing"),
            (("--require-owner",), "a proposed issue has no owner"),
        ):
            bad = run(*extra)
            self.assertEqual(bad.returncode, 2, bad.stderr)
            self.assertIn(expected, bad.stderr)
            self.assertNotIn("does-not-exist.json", bad.stderr)
            self.assertFalse((private / "ticket-review-review.json").exists())
        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(ACCOUNT, result.stdout)
        self.assertEqual((private / "ticket-review-review.json").stat().st_mode & 0o077, 0)
        self.assertEqual(run().returncode, 2)
        self.assertEqual(run("--apply").returncode, 2)
        from patchqueue.history import TIERS
        urgent = self.queue([finding(1, HOST_1)])
        action, = urgent["queue"]
        action["priority"] = TIERS[0]
        self.save("queue.json", urgent)
        denied = run("--out", "urgent")
        self.assertEqual(denied.returncode, 2, denied.stderr)
        self.assertIn(action["id"] + ": route_missing", denied.stderr)
        self.assertNotIn(ACCOUNT, denied.stderr)
        self.assertFalse((private / "ticket-review-urgent.json").exists())
        diagnostic = run("--out", "diagnostic", "--preview-only")
        self.assertEqual(diagnostic.returncode, 0, diagnostic.stderr)
        first, second, third = diagnostic.stdout.splitlines()
        self.assertEqual(first, "Preview only (not deliverable). Urgent actions held: 1.")
        self.assertEqual(second.strip(), action["id"] + ": route_missing")
        self.assertTrue(third.startswith("Private review:"))
        self.assertNotIn(ACCOUNT, diagnostic.stdout)
        self.assertEqual(json.loads((private / "ticket-review-diagnostic.json").read_text())["schema"],
                         DIAGNOSTIC_REVIEW)

    def test_one_command_plan_with_routing_policy_and_assignee_identity(self):
        private = self.root / "private"
        private.mkdir(mode=0o700)
        self.save("source.json", {"findings": [finding(1, HOST_1), finding(2, HOST_2)]})
        policy = self.save(private / "rules.json", {
            "schema": "patch-raccoon/routing-policy/v1",
            "default_owner": "triage",
            "owner_assignees": {"platform": ["alice"]},
            "rules": [{"id": "host", "fix_kind": "host_patch", "owner": "platform",
                       "labels": ["review"], "issue_type": "Task", "destination": "github:sample-org/review"}],
        })
        self.save(private / "team.json", {
            "format": SETUP_FORMAT, "destinations": [DEST],
            "source": {"type": "file", "file": "source.json"},
            "routing_policy": str(policy),
        })
        env = {"PATH": "", "HOME": str(self.root), "PYTHONPATH": str(ROOT)}
        res = subprocess.run(
            [sys.executable, "-S", "-m", "contrib.ticket_plan", "team",
             "--only", "github:sample-org/review", "--out", "direct"],
            cwd=self.root, env=env, text=True, capture_output=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        plan = json.loads((private / "ticket-review-direct.json").read_text())
        self.assertIn(f"Plan SHA-256: {fingerprint(plan)}.", res.stdout)
        self.assertEqual(plan["issues"][0]["route"]["assignees"], ["alice"])

        bad = subprocess.run(
            [sys.executable, "-S", "-m", "contrib.ticket_plan", "team",
             "--only", "github:sample-org/review", "--queue", "source.json",
             "--capture", "unused", "--out", "bad"],
            cwd=self.root, env=env, text=True, capture_output=True,
        )
        self.assertEqual(bad.returncode, 2)
        self.assertIn("Use either --queue or --capture", bad.stderr)

        bad_src = subprocess.run(
            [sys.executable, "-S", "-m", "contrib.ticket_plan", "team",
             "--only", "github:sample-org/review", "--capture", "unused", "--out", "bad-src"],
            cwd=self.root, env=env, text=True, capture_output=True,
        )
        self.assertEqual(bad_src.returncode, 2)
        self.assertIn("--capture requires an AWS source", bad_src.stderr)

        report = self.queue([finding(1, HOST_1)])
        action, = report["queue"]
        legacy = route(report, action["id"], [(action["evidence"][0]["asset"], None)])
        alice = route(report, action["id"], [(action["evidence"][0]["asset"], None)])
        bob = route(report, action["id"], [(action["evidence"][0]["asset"], None)])
        pair_ab = route(report, action["id"], [(action["evidence"][0]["asset"], None)])
        pair_ba = route(report, action["id"], [(action["evidence"][0]["asset"], None)])
        alice["items"][0]["route"]["assignees"] = ["alice"]
        alice["items"][0]["scopes"][0]["route"]["assignees"] = ["alice"]
        bob["items"][0]["route"]["assignees"] = ["bob"]
        bob["items"][0]["scopes"][0]["route"]["assignees"] = ["bob"]
        pair_ab["items"][0]["route"]["assignees"] = ["alice", "bob"]
        pair_ab["items"][0]["scopes"][0]["route"]["assignees"] = ["alice", "bob"]
        pair_ba["items"][0]["route"]["assignees"] = ["bob", "alice"]
        pair_ba["items"][0]["scopes"][0]["route"]["assignees"] = ["bob", "alice"]
        id_legacy = build_plan(report, DEST, routing=legacy)["issues"][0]["id"]
        id_alice = build_plan(report, DEST, routing=alice)["issues"][0]["id"]
        id_bob = build_plan(report, DEST, routing=bob)["issues"][0]["id"]
        self.assertEqual(len({id_legacy, id_alice, id_bob}), 3)
        self.assertEqual(
            build_plan(report, DEST, routing=pair_ab)["issues"][0]["id"],
            build_plan(report, DEST, routing=pair_ba)["issues"][0]["id"],
        )
        for bad_assn in ("alice", ["atatt3_secret"], ["alice", "alice"]):
            tampered = route(report, action["id"], [(action["evidence"][0]["asset"], None)])
            tampered["items"][0]["route"]["assignees"] = bad_assn
            tampered["items"][0]["scopes"][0]["route"]["assignees"] = bad_assn
            held = build_plan(report, DEST, routing=tampered)
            self.assertEqual(held["issues"], [])
            self.assertEqual(held["held_actions"][action["id"]], "invalid_route_fields")

    def test_stale_workload_holds_with_explicit_reason_instead_of_scope_mismatch(self):
        from patchqueue.history import TIERS
        from patchqueue.routing import preview

        policy = self.save("routes.json", {
            "schema": "patch-raccoon/routing-policy/v1", "default_owner": "triage",
            "rules": [{"id": "host", "fix_kind": "host_patch", "owner": "platform",
                       "labels": ["review"], "issue_type": "Task", "destination": "github:sample-org/review"}],
        })
        findings = [finding(1, HOST_1), finding(2, HOST_2), finding(3, "i-00000000000000003")]
        inventory = [
            target(HOST_1, "fresh-svc", observed_at=T),
            target(HOST_2, "stale-svc", observed_at=STALE),
        ]
        report = self.queue(findings, inventory)
        by_workload = {a["evidence"][0]["workload"]: a for a in report["queue"]}
        fresh_action = by_workload["fresh-svc"]
        stale_action = by_workload["stale-svc"]
        missing_action = by_workload[None]
        self.assertEqual(stale_action["evidence"][0]["context_state"], "stale")
        self.assertEqual(missing_action["evidence"][0]["context_state"], "missing")

        routes = preview(report, policy)
        planned = build_plan(report, DEST, routing=routes)
        selected_ids = {aid for issue in planned["issues"] for aid in issue["action_ids"]}
        self.assertEqual(selected_ids, {fresh_action["id"], missing_action["id"]})
        self.assertEqual(planned["held_actions"], {stale_action["id"]: "workload_context_stale"})

        # A tampered asset scope on a stale workload still reports route_scope_mismatch.
        tampered = deepcopy(routes)
        for item in tampered["items"]:
            if item["id"] == stale_action["id"]:
                item["scopes"][0]["asset"]["id"] = "i-fffffffffffffffff"
        tampered_plan = build_plan(report, DEST, routing=tampered)
        self.assertEqual(tampered_plan["held_actions"][stale_action["id"]], "route_scope_mismatch")

        # Urgent action with stale workload fails closed with workload_context_stale.
        urgent = deepcopy(report)
        for action in urgent["queue"]:
            if action["id"] == stale_action["id"]:
                action["priority"] = TIERS[1]
        urgent_routes = preview(urgent, policy)
        with self.assertRaisesRegex(InputError, stale_action["id"] + ": workload_context_stale"):
            build_plan(urgent, DEST, routing=urgent_routes)

        # Bundled Inspector example under a stale clock reports workload_context_stale, not route_scope_mismatch.
        from datetime import UTC, datetime

        examples = ROOT / "examples"
        stale_report = diagnose(
            examples / "inspector.json",
            policy=Policy(datetime(2026, 12, 20, 20, 0, tzinfo=UTC)),
            workloads=examples / "workloads.json",
        )
        stale_example_plan = build_plan(
            stale_report, DEST,
            routing=preview(stale_report, examples / "setups/routing-policy.json"),
            preview_only=True,
        )
        self.assertEqual(stale_example_plan["counts"]["issues_selected"], 0)
        self.assertNotIn("route_scope_mismatch", stale_example_plan["counts"]["held_by_reason"])
        self.assertEqual(stale_example_plan["counts"]["held_by_reason"].get("workload_context_stale"), 8)

    def test_route_destination_matching_is_case_insensitive_in_plan_and_preview(self):
        report = self.queue([finding(1, HOST_1)])
        action, = report["queue"]
        mixed_dest = {"type": "github", "repo": "Sample-Org/Review"}
        lower_route = route(report, action["id"], [(action["evidence"][0]["asset"], None)])
        lower_route["items"][0]["route"]["destination"] = "github:sample-org/review"
        lower_route["items"][0]["scopes"][0]["route"]["destination"] = "github:sample-org/review"

        plan_lower = build_plan(report, mixed_dest, routing=lower_route)
        self.assertEqual(len(plan_lower["issues"]), 1)
        approved = make_approval(plan_lower, mixed_dest, "101", [plan_lower["issues"][0]["id"]], ["review"])
        self.assertEqual(len(approved["writes"]), 1)

        upper_route = deepcopy(lower_route)
        upper_route["items"][0]["route"]["destination"] = "github:Sample-Org/Review"
        upper_route["items"][0]["scopes"][0]["route"]["destination"] = "github:Sample-Org/Review"
        plan_upper = build_plan(report, DEST, routing=upper_route)
        self.assertEqual(len(plan_upper["issues"]), 1)
        self.assertEqual(len(make_approval(plan_upper, DEST, "101", [plan_upper["issues"][0]["id"]], ["review"])["writes"]), 1)

        other_route = deepcopy(lower_route)
        other_route["items"][0]["route"]["destination"] = "github:sample-org/other"
        other_route["items"][0]["scopes"][0]["route"]["destination"] = "github:sample-org/other"
        self.assertEqual(build_plan(report, mixed_dest, routing=other_route)["held_actions"],
                         {action["id"]: "route_targets_another_destination"})
        bad_plan = deepcopy(plan_lower)
        bad_plan["issues"][0]["route"]["destination"] = "github:sample-org/other"
        with self.assertRaises(InputError):
            make_approval(bad_plan, mixed_dest, "101", [bad_plan["issues"][0]["id"]], ["review"])

        for non_str in (None, 123):
            non_str_route = deepcopy(lower_route)
            non_str_route["items"][0]["route"]["destination"] = non_str
            non_str_route["items"][0]["scopes"][0]["route"]["destination"] = non_str
            self.assertEqual(build_plan(report, mixed_dest, routing=non_str_route)["held_actions"],
                             {action["id"]: "route_targets_another_destination"})
            non_str_plan = deepcopy(plan_lower)
            non_str_plan["issues"][0]["route"]["destination"] = non_str
            with self.assertRaises(InputError):
                make_approval(non_str_plan, mixed_dest, "101", [non_str_plan["issues"][0]["id"]], ["review"])
