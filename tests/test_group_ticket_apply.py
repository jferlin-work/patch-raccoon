"""Reconstructed offline CLI write and recovery controls; fake GitHub only."""
from contextlib import closing
from datetime import timedelta
from hashlib import sha256
import json
import sqlite3
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from contrib.connections import FORMAT, target_name
from contrib.ticket_lifecycle import fingerprint
from contrib.ticket_plan import build_plan
from make_demo import AS_OF, HOST_1, HOST_2, finding
from patchqueue import Policy, diagnose
from test_ticket_plan import route

ROOT = Path(__file__).resolve().parents[1]
DEST = {"type": "github", "repo": "sample-org/review"}


class GroupApplyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        bin_ = self.root / "bin"
        bin_.mkdir()
        self.remote = self.root / "remote"
        self.remote.mkdir()
        gh = bin_ / "gh"
        gh.write_text("#!" + sys.executable + "\n" + (ROOT / "tests/fake_issue_client.py").read_text())
        gh.chmod(0o700)
        self.env = {"PATH": str(bin_), "HOME": str(self.root), "FAKE_REMOTE": str(self.remote), "PYTHONPATH": str(ROOT)}
        self.config(DEST)
        self.plan = self.fixture("first")
        self.id = self.plan["issues"][0]["id"]

    def write(self, filename, doc):
        path = self.private / filename
        path.write_text(json.dumps(doc))
        path.chmod(0o600)
        return path

    def config(self, dest):
        self.write("team.json", {"format": FORMAT, "source": {"type": "file", "file": "private/source.json"},
                                 "destinations": [dest]})

    def fixture(self, name, dest=DEST, hours=0, labels=False, owner_source="tag", routing_enabled=True):
        report = diagnose(self.write("source.json", {"findings": [finding(1, HOST_1), finding(2, HOST_2)]}),
                          policy=Policy(AS_OF + timedelta(hours=hours)))
        routing = None
        if routing_enabled:
            packed = []
            for index, item in enumerate(report["queue"]):
                if labels and index:
                    continue  # Test one grouped claim alongside an unrelated legacy change.
                row = route(report, item["id"], [(item["evidence"][0]["asset"], None)])
                selected = row["items"][0]
                selected["owner_source"] = owner_source
                info = selected["route"]
                info["destination"] = target_name(dest)
                info["labels"] = ["review"] if labels else []
                selected["scopes"][0]["owner_source"] = owner_source
                packed.append(selected)
            routing = row | {"items": packed}
        plan = build_plan(report, dest, routing=routing, cap=1)
        self.write(name + ".json", plan)
        return plan

    def call(self, op, *args, name="first", dest=DEST, digest=None, expected=0):
        stem = name + "-approval"
        if digest is None:
            file = name + ".json" if op == "prepare" else "group-approval-" + stem + ".json"
            digest = fingerprint(json.loads((self.private / file).read_bytes()))
        result = subprocess.run([sys.executable, "-S", "-m", "contrib.group_ticket_apply", op, "team",
                                 "--only", target_name(dest), "--plan", "private/" + name + ".json",
                                 "--approval", stem, "--sha256", digest, *args],
                                cwd=self.root, env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def prepare(self, name="first", project="101", dest=DEST, flags=(), expected=0):
        plan = json.loads((self.private / (name + ".json")).read_bytes())
        return self.call("prepare", "--issue", plan["issues"][0]["id"], "--project-id", project, *flags,
                         name=name, dest=dest, expected=expected)

    def posts(self):
        calls = self.remote / "calls"
        return [row for line in calls.read_text().splitlines() if (row := json.loads(line))[1] == "POST"] if calls.exists() else []

    def verification_plan(self, dest):
        from patchqueue.history import TIERS

        plan = self.fixture("base-review", dest)
        issue, = plan["issues"]
        plan["verify_base_image_opt_in"] = True
        issue.update(kind="verify_base_image", basis="verify_base_image", action="VERIFY_BASE_IMAGE",
                     lineage_verified=False, review_only=True, priority=TIERS[0])
        issue["route"]["labels"] = ["auto-patch"]
        issue["actions"] = issue["actions"][:1]
        issue["action_ids"] = issue["action_ids"][:1]
        for action in issue["actions"]:
            action.update(action="PATCH", priority=TIERS[0])
        self.write("base-review.json", plan)
        return plan

    def test_urgent_base_verification_does_not_claim_fix_or_export_remediation_receipt(self):
        dest = DEST | {"detail": "full-evidence"}
        self.config(dest)
        plan = self.verification_plan(dest)
        self.prepare("base-review", dest=dest)
        approved = json.loads((self.private / "group-approval-base-review-approval.json").read_bytes())
        write, = approved["writes"]
        self.assertTrue(write["title"].startswith("Verify base image"))
        self.assertIn("Build lineage is unverified", write["body"])
        self.assertNotIn("Candidate fix", write["body"])
        self.assertNotIn("rebuild", write["body"].lower())
        self.assertEqual(write["labels"], [])
        self.assertEqual(json.loads(self.call("apply", name="base-review", dest=dest).stdout), {"created": 1})
        self.assertEqual(json.loads(self.call("apply", name="base-review", dest=dest).stdout), {"unchanged": 1})
        self.call("receipts", "--out", "base-review", name="base-review", dest=dest)
        receipts = json.loads((self.private / "group-receipts-base-review.json").read_bytes())
        self.assertEqual(receipts["tickets"], [])
        issue, = plan["issues"]
        del plan["verify_base_image_opt_in"], issue["lineage_verified"], issue["review_only"]
        issue.update(kind="change", basis="change_target", action="PATCH")
        issue["route"]["labels"] = []
        self.write("intent-conflict.json", plan)
        self.prepare("intent-conflict", dest=dest)
        denied = self.call("apply", name="intent-conflict", dest=dest, expected=2)
        self.assertIn("different review or remediation intent", denied.stderr)
        self.assertEqual(len(self.posts()), 1)
        issue["id"] = "f" * 20
        self.write("separate-fix.json", plan)
        self.prepare("separate-fix", dest=dest)
        # The common mock permits only one issue per destination; this step
        # explicitly permits a second issue and leaves the first untouched.
        client = Path(self.env["PATH"]) / "gh"
        client.write_text(client.read_text().replace(
            'else "1"', 'else "2"').replace('assert not state["issues"]', 'assert key not in state["issues"]')
            .replace('"number":1', '"number":2').replace('number=1', 'number=2'))
        self.assertEqual(json.loads(self.call("apply", name="separate-fix", dest=dest).stdout), {"created": 1})
        # Once actual remediation is tracked, do not post redundant verification.
        redundant = self.call("apply", name="base-review", dest=dest, expected=2)
        self.assertIn("already tracked by another issue", redundant.stderr)
        self.assertEqual(len(self.posts()), 2)

    def test_base_verification_requires_explicit_unverified_urgent_evidence(self):
        from copy import deepcopy
        from contrib.group_ticket_apply import make_approval
        from patchqueue.history import TIERS
        from patchqueue.inputs import InputError

        plan = self.verification_plan(DEST)
        issue, = plan["issues"]
        for overrides in ({"lineage_verified": True}, {"action": "PATCH"}, {"basis": "change_target"},
                          {"kind": "change"}, {"priority": TIERS[-1]}, {"review_only": False}):
            invalid = deepcopy(plan)
            invalid["issues"][0].update(overrides)
            with self.assertRaises(InputError):
                make_approval(invalid, DEST, "101", [issue["id"]], [])

        del plan["verify_base_image_opt_in"]
        with self.assertRaisesRegex(InputError, "explicitly opted-in"):
            make_approval(plan, DEST, "101", [issue["id"]], [])

    def test_enterprise_base_verification_payload_stays_opaque(self):
        from contrib.group_ticket_apply import make_approval

        dest = {"type": "gitlab", "repo": "group/review"}
        plan = self.verification_plan(dest)
        issue, = plan["issues"]
        write, = make_approval(plan, dest, "101", [issue["id"]], [])["writes"]
        self.assertEqual(write["body"], write["marker"])
        self.assertRegex(write["body"], r"^Patch Raccoon reference: [0-9a-f]{24}$")
        self.assertNotIn("Verify base image", write["title"])
        self.assertEqual(write["labels"], [])

    def large_fixture(self, dest):
        plan = self.fixture("large", dest)
        issue = plan["issues"][0]
        original = issue["actions"][0]
        for i in range(150):
            ident = f"{i:020x}"
            evidence = (original.get("evidence") or {
                "candidate_fix": "2.0", "assets": 1, "advisories": [], "advisory_count": 0,
            }) | {"package": f"sample-{i % 6}", "findings": i + 1}
            if i == 0:
                issue["actions"] = []
                issue["action_ids"] = []
            issue["actions"].append(original | {"id": ident, "evidence": evidence})
            issue["action_ids"].append(ident)
        issue["finding_refs"] = ["private-finding-a", "private-finding-b", "private-finding-a"]
        self.write("large.json", plan)
        return plan

    def test_thresholds_are_inclusive_use_distinct_refs_and_keep_hard_cap(self):
        from contrib.group_ticket_apply import make_approval

        dest = DEST | {"detail": "full-evidence"}
        plan = self.large_fixture(dest)
        issue, = plan["issues"]
        args = (plan, dest, "101", [issue["id"]], [])
        base = make_approval(*args)
        self.assertEqual(base, make_approval(*args, display={}))
        self.assertNotIn("group_display", base)
        high = make_approval(*args, display={"actions": 151, "distinct_findings": 3})
        self.assertNotIn("Grouped actions:", high["writes"][0]["body"])
        self.assertEqual(high["writes"][0]["body"].count("Action summary "), 3)
        for display in ({"actions": 150}, {"actions": 151, "distinct_findings": 2}):
            custom = make_approval(*args, display=display)
            self.assertEqual(custom["group_display"], display)
            self.assertEqual(custom["writes"], base["writes"])

    def test_thresholds_bind_to_approval_and_are_prepare_only(self):
        dest = DEST | {"detail": "full-evidence"}
        self.config(dest)
        self.large_fixture(dest)
        self.prepare("large", dest=dest, flags=("--large-group-actions", "151", "--large-group-findings", "3"))
        path = self.private / "group-approval-large-approval.json"
        approved = json.loads(path.read_bytes())
        self.assertEqual(approved["group_display"], {"actions": 151, "distinct_findings": 3})
        self.call("apply", "--large-group-actions", "1", name="large", dest=dest, expected=2)
        self.call("apply", digest="0" * 64, name="large", dest=dest, expected=2)
        self.assertFalse(self.posts())
        self.assertEqual(json.loads(self.call("apply", name="large", dest=dest).stdout), {"created": 1})

    def test_thresholds_refuse_invalid_values_and_opaque_or_reference_modes(self):
        from contrib.group_ticket_apply import make_approval
        from patchqueue.inputs import InputError

        elevated = DEST | {"detail": "full-evidence"}
        for dest, display, error in (
            (DEST, {"actions": 4}, InputError),
            ({"type": "gitlab", "repo": "group/review"}, {"actions": 4}, InputError),
            (elevated, {"distinct_findings": 0}, InputError),
            (elevated, {"actions": True}, InputError),
            (elevated, {"assets": 2}, InputError),
        ):
            plan = self.large_fixture(dest)
            with self.assertRaises(error):
                make_approval(plan, dest, "101", [plan["issues"][0]["id"]], [], display=display)

    def test_large_private_group_keeps_complete_membership_and_bounds_body(self):
        dest = DEST | {"detail": "full-evidence"}
        self.config(dest)
        plan = self.large_fixture(dest)
        self.prepare("large", dest=dest)
        approved = json.loads((self.private / "group-approval-large-approval.json").read_bytes())
        write, = approved["writes"]
        self.assertEqual(write["action_ids"], plan["issues"][0]["action_ids"])
        self.assertIn("Grouped actions: 150.", write["body"])
        self.assertIn("Distinct input findings across this group: 2.", write["body"])
        self.assertIn("Showing 3 of 150 distinct action summaries;", write["body"])
        self.assertEqual(write["body"].count("Action summary "), 3)
        self.assertLess(len(write["body"].splitlines()), 30)
        self.assertNotIn("private-finding", write["body"])
        self.assertLess(write["body"].index("Distinct input findings: 150"),
                        write["body"].index("Distinct input findings: 149"))
        self.assertEqual(json.loads(self.call("apply", name="large", dest=dest).stdout), {"created": 1})
        self.assertEqual(json.loads(self.call("apply", name="large", dest=dest).stdout), {"unchanged": 1})
        post, = self.posts()
        self.assertEqual(post[3]["body"].rsplit("\n", 1)[0], write["body"])

    def test_large_group_does_not_expand_reference_only_or_package_only_visibility(self):
        from contrib.group_ticket_apply import make_approval

        for dest in (DEST, DEST | {"detail": "package-and-fix"}, {"type": "gitlab", "repo": "group/review"}):
            plan = self.large_fixture(dest)
            approved = make_approval(plan, dest, "101", [plan["issues"][0]["id"]], [])
            legacy = make_approval(plan, dest, "101", [plan["issues"][0]["id"]], [], legacy=True)
            if dest.get("detail") == "package-and-fix":
                self.assertNotIn("Distinct input findings", approved["writes"][0]["body"])
                self.assertIn("Showing 3 of 6 distinct action summaries;", approved["writes"][0]["body"])
            else:
                self.assertEqual(approved, legacy)

    def test_old_large_approval_can_be_verified_for_recovery_but_not_applied(self):
        from contrib.group_ticket_apply import make_approval, verify_approval
        from patchqueue.inputs import InputError

        dest = DEST | {"detail": "full-evidence"}
        plan = self.large_fixture(dest)
        legacy = make_approval(plan, dest, "101", [plan["issues"][0]["id"]], [], legacy=True)
        for operation in ("reconcile", "receipts"):
            verify_approval(plan, dest, legacy, fingerprint(legacy), operation)
        with self.assertRaisesRegex(InputError, "Re-prepare"):
            verify_approval(plan, dest, legacy, fingerprint(legacy), "apply")
        with self.assertRaises(InputError):
            verify_approval(plan, dest, legacy, "0" * 64, "reconcile")

    def test_pre_coverage_plan_is_recovery_only(self):
        from contrib.group_ticket_apply import apply, make_approval, verify_approval
        from patchqueue.inputs import InputError

        plan = self.large_fixture(DEST)
        selected = [plan["issues"][0]["id"]]
        plan.pop("urgent_blockers")
        with self.assertRaisesRegex(InputError, "Regenerate the ticket plan"):
            make_approval(plan, DEST, "101", selected, [])
        old = make_approval(plan, DEST, "101", selected, [], recovery=True)
        for operation in ("reconcile", "receipts"):
            verify_approval(plan, DEST, old, fingerprint(old), operation)
        with self.assertRaisesRegex(InputError, "Regenerate the ticket plan"):
            verify_approval(plan, DEST, old, fingerprint(old), "apply")
        with self.assertRaisesRegex(InputError, "Regenerate the ticket plan"):
            apply(None, None, plan, old)
        from contrib.ticket_plan import DIAGNOSTIC_REVIEW
        diagnostic = plan | {"schema": DIAGNOSTIC_REVIEW, "urgent_blockers": {}}
        with self.assertRaisesRegex(InputError, "Only a deliverable ticket plan"):
            apply(None, None, diagnostic, old)

    def test_exact_approval_and_idempotent_apply_with_minimal_detail(self):
        self.prepare()
        self.assertFalse((self.remote / "calls").exists())
        self.call("apply", digest="0" * 64, expected=2)
        self.assertFalse((self.remote / "calls").exists())
        self.assertEqual(json.loads(self.call("apply").stdout), {"created": 1})
        self.assertEqual(json.loads(self.call("apply").stdout), {"unchanged": 1})
        post, = self.posts()
        self.assertNotIn("demo-lib", post[3]["body"])
        self.assertNotIn(HOST_1, post[3]["body"])
        self.call("receipts", "--out", "result")
        accepted = json.loads((self.private / "group-receipts-result.json").read_bytes())["tickets"]
        self.assertEqual(accepted[0]["id"], self.id)

    def test_public_elevated_and_unconfigured_jira_destinations_are_preview_only(self):
        for dest in (DEST | {"visibility": "public"}, {"type": "gitlab", "repo": "group/review", "detail": "full-evidence"},
                     {"type": "jira", "site": "example.atlassian.net", "key": "DEMO", "issue_type_id": "10001"}):
            self.config(dest)
            self.fixture("blocked", dest)
            self.prepare("blocked", dest=dest, expected=2)
            self.assertFalse((self.remote / "calls").exists())

    def test_mismatching_provider_project_or_privacy_refuses_all_posts(self):
        self.prepare(project="987")
        self.call("apply", expected=2)
        self.assertFalse(self.posts())
        self.fixture("privacy")
        self.prepare("privacy")
        (self.remote / "fault").write_text("gh-public")
        self.call("apply", name="privacy", expected=2)
        self.assertFalse(self.posts())

    def test_unknown_create_reconciles_exact_receipt_without_retrying(self):
        self.prepare()
        fault = self.remote / "fault"
        fault.write_text("gh-lost")
        self.call("apply", expected=2)
        fault.unlink()
        self.call("apply", expected=2)
        self.assertEqual(len(self.posts()), 1)
        self.call("reconcile", "--item", self.id, "--remote", "1")
        self.call("apply")
        self.assertEqual(len(self.posts()), 1)

    def test_unknown_comment_and_stale_reopen_and_approved_detail(self):
        self.prepare()
        self.call("apply")
        dest = dict(DEST, detail="package-and-fix")
        self.config(dest)
        for i, name in enumerate(("old", "closed", "new"), 1):
            self.assertEqual(self.fixture(name, dest, i)["issues"][0]["id"], self.id)
            self.prepare(name, dest=dest)
        fault = self.remote / "fault"
        fault.write_text("gh-closed")
        self.assertEqual(json.loads(self.call("apply", name="closed", dest=dest).stdout), {"closed": 1})
        fault.unlink()
        self.assertEqual(json.loads(self.call("apply", name="old", dest=dest).stdout), {"older": 1})
        fault.write_text("gh-lost")
        self.call("apply", name="new", dest=dest, expected=2)
        fault.unlink()
        self.call("apply", name="new", dest=dest, expected=2)
        self.assertEqual(len(self.posts()), 2)
        self.call("reconcile", "--item", self.id, "--remote", "1", "--comment", "1", name="new", dest=dest)
        self.assertEqual(json.loads(self.call("apply", name="new", dest=dest).stdout), {"unchanged": 1})

    def test_no_route_or_default_owner_remains_preview_only_before_any_provider_call(self):
        self.fixture("unrouted", routing_enabled=False)
        self.prepare("unrouted", expected=2)
        self.fixture("default", owner_source="default")
        self.prepare("default", expected=2)
        self.assertFalse((self.remote / "calls").exists())

    def test_same_immutable_repo_with_renamed_locator_never_posts_a_duplicate(self):
        self.prepare()
        self.call("apply")
        # Fictional GitHub now reports the same immutable ID at a different exact locator.
        dest = dict(DEST, repo="sample-org/renamed")
        client = Path(self.env["PATH"]) / "gh"
        client.write_text(client.read_text().replace("sample-org/review", "sample-org/renamed"))
        self.config(dest)
        self.fixture("renamed", dest=dest)
        self.prepare("renamed", dest=dest)
        denied = self.call("apply", name="renamed", dest=dest, expected=2)
        self.assertIn("Immutable GitHub repository is bound to another locator", denied.stderr)
        self.assertEqual(len(self.posts()), 1)

    def test_old_unindexed_ledger_from_other_locator_holds_before_first_post(self):
        state = self.private / "ticket-state"
        state.mkdir(mode=0o700)
        old_name = sha256(b"github:sample-org/old-name").hexdigest() + ".sqlite3"
        old_path = state / old_name
        old_path.touch(mode=0o600)
        old_path.chmod(0o600)
        with closing(sqlite3.connect(old_path)) as legacy, legacy:
            legacy.execute("CREATE TABLE project (id TEXT PRIMARY KEY)")
            legacy.execute("INSERT INTO project VALUES ('101')")
        old_path.chmod(0o600)
        self.prepare()
        denied = self.call("apply", expected=2)
        self.assertIn("older ledger uses this immutable project ID", denied.stderr)
        self.assertFalse(self.posts())
        self.assertFalse((state/"github-locators.sqlite3-journal").exists())

    def test_current_non_github_ledgers_have_separate_numeric_project_namespaces(self):
        state = self.private / "ticket-state"
        state.mkdir(mode=0o700)
        for provider in ("gitlab", "jira"):
            path = state / (sha256((provider + ":other").encode()).hexdigest() + ".sqlite3")
            path.touch(mode=0o600)
            path.chmod(0o600)
            with closing(sqlite3.connect(path)) as prior, prior:
                prior.execute("CREATE TABLE project (id TEXT PRIMARY KEY)")
                prior.execute("INSERT INTO project VALUES ('101')")
                prior.execute("CREATE TABLE provider_identity (kind TEXT PRIMARY KEY)")
                prior.execute("INSERT INTO provider_identity VALUES (?)", (provider,))
            path.chmod(0o600)
        self.prepare()
        self.assertEqual(json.loads(self.call("apply").stdout), {"created": 1})
        self.assertEqual(len(self.posts()), 1)

    def test_labels_have_explicit_approval_and_group_claim_blocks_legacy(self):
        self.fixture("labels", labels=True)
        self.prepare("labels", expected=2)
        self.prepare("labels", flags=["--allow-label", "review"])
        self.call("apply", name="labels")
        self.assertEqual(self.posts()[0][3]["labels"], ["review"])
        result = subprocess.run([sys.executable, "-S", str(ROOT / "start.py"), "run", "team", "--sync-tickets"],
                                cwd=self.root, env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(len(self.posts()), 1)

    def test_old_imports_keep_one_provider_and_one_approval_boundary(self):
        from contrib import group_ticket_apply, issue_api, issue_transport, ticket_plan, tickets
        from contrib.tickets import apply, observations, plan, preview
        from contrib.tickets.providers import api, transport

        self.assertEqual(tickets.__all__, ("plan", "preview", "apply"))
        self.assertIs(ticket_plan, plan)
        self.assertIs(group_ticket_apply, apply)
        self.assertIs(group_ticket_apply.make_approval, preview.make_approval)
        self.assertIs(group_ticket_apply.draft, preview.draft)
        self.assertIs(tickets.main, observations.main)
        self.assertIs(issue_api, api)
        self.assertIs(issue_transport, transport)
        self.assertIs(tickets.IssueAPI, api.IssueAPI)

    def test_legacy_prepare_and_package_apply_share_approval_and_ledger(self):
        from contrib.tickets import preview

        self.prepare()
        approval = json.loads((self.private / "group-approval-first-approval.json").read_bytes())
        self.assertEqual(approval, preview.make_approval(self.plan, DEST, "101", [self.id], []))
        self.assertFalse((self.remote / "calls").exists())
        command = [sys.executable, "-S", "-m", "contrib.tickets.apply", "apply", "team",
                   "--only", target_name(DEST), "--plan", "private/first.json",
                   "--approval", "first-approval", "--sha256"]
        denied = subprocess.run([*command, "0" * 64], cwd=self.root, env=self.env, text=True, capture_output=True)
        self.assertEqual(denied.returncode, 2, denied.stdout + denied.stderr)
        self.assertFalse((self.remote / "calls").exists())
        applied = subprocess.run([*command, fingerprint(approval)], cwd=self.root,
                                 env=self.env, text=True, capture_output=True)
        self.assertEqual(applied.returncode, 0, applied.stdout + applied.stderr)
        self.assertEqual(json.loads(applied.stdout), {"created": 1})
        self.assertEqual(json.loads(self.call("apply").stdout), {"unchanged": 1})
        self.assertEqual(len(self.posts()), 1)

    def test_batch_prepare_discovers_project_approves_route_labels_and_assignees(self):
        from contrib.tickets.preview import make_approval
        from patchqueue.inputs import InputError

        plan = self.fixture("batch", labels=True)
        for issue in plan["issues"]:
            issue["route"]["assignees"] = ["alice"]
        self.write("batch.json", plan)
        # Missing assignee approval fails closed with zero provider calls even with --discover-project-id.
        with self.assertRaisesRegex(InputError, "assignee was not explicitly approved"):
            make_approval(plan, DEST, "101", [plan["issues"][0]["id"]], ["review"])
        denied = self.call("prepare", "--all-issues", "--allow-route-labels", "--discover-project-id",
                           name="batch", expected=2)
        self.assertIn("Grouped operation refused.", denied.stderr)
        self.assertFalse((self.remote / "calls").exists())
        # Conflicting flag combinations and prepare-only flags on apply fail closed.
        self.call("prepare", "--all-issues", "--issue", plan["issues"][0]["id"],
                  "--project-id", "101", name="batch", expected=2)
        self.call("prepare", "--all-issues", "--project-id", "101", "--discover-project-id",
                  name="batch", expected=2)
        # Full streamlined prepare -> apply sends labels and assignees.
        prep = self.call("prepare", "--all-issues", "--allow-route-labels", "--allow-route-assignees",
                         "--discover-project-id", name="batch")
        self.assertIn("Read-only project ID lookup performed; no issues written.", prep.stdout)
        self.assertFalse(self.posts())
        for bad_flag in (["--all-issues"], ["--allow-route-labels"], ["--allow-assignee", "alice"],
                         ["--allow-route-assignees"], ["--discover-project-id"]):
            self.call("apply", *bad_flag, name="batch", expected=2)
        self.assertEqual(json.loads(self.call("apply", name="batch").stdout), {"created": 1})
        self.assertEqual(self.posts()[0][3]["labels"], ["review"])
        self.assertEqual(self.posts()[0][3]["assignees"], ["alice"])

        # Token-like assignee rejected during prepare with zero provider calls.
        bad = self.fixture("bad-assignee")
        bad["issues"][0]["route"]["assignees"] = ["ghp_" + "a" * 30]
        self.write("bad-assignee.json", bad)
        calls_before = (self.remote / "calls").read_text()
        self.call("prepare", "--all-issues", "--allow-route-assignees", "--discover-project-id",
                  name="bad-assignee", expected=2)
        self.assertEqual((self.remote / "calls").read_text(), calls_before)

        # Direct API call rejects string coercion and falsy non-list assignee values.
        from contrib.tickets.providers.api import DeliveryError, IssueAPI
        api = IssueAPI(DEST, grouped=True)
        for bad_value in ("alice", None, 0, False, {}):
            with self.assertRaises(DeliveryError):
                api.create("Title", "Body", assignees=bad_value)

    def test_batch_route_labels_support_over_16_union_and_diagnose_invalid_labels(self):
        from copy import deepcopy
        from contrib.tickets.preview import MAX_BATCH_LABELS, MAX_ISSUE_LABELS, checked_labels
        from patchqueue.inputs import InputError

        self.assertEqual(len(checked_labels([f"l-{i}" for i in range(MAX_ISSUE_LABELS)])), MAX_ISSUE_LABELS)
        with self.assertRaises(InputError):
            checked_labels([f"l-{i}" for i in range(MAX_ISSUE_LABELS + 1)])
        self.assertEqual(
            len(checked_labels([f"l-{i}" for i in range(MAX_BATCH_LABELS)], limit=MAX_BATCH_LABELS)),
            MAX_BATCH_LABELS,
        )
        with self.assertRaises(InputError):
            checked_labels([f"l-{i}" for i in range(MAX_BATCH_LABELS + 1)], limit=MAX_BATCH_LABELS)
        for unsafe in ("sec:urgent", "team alpha", "a" * 49, "ghp_" + "a" * 30):
            with self.assertRaises(InputError):
                checked_labels([unsafe])

        findings = [finding(i + 1, f"i-{i + 1:017x}") for i in range(17)]
        report = diagnose(self.write("multi-source.json", {"findings": findings}), policy=Policy(AS_OF))
        items = []
        for idx, action in enumerate(report["queue"]):
            row = route(report, action["id"], [(action["evidence"][0]["asset"], None)])["items"][0]
            row["route"]["labels"] = [f"team-{idx}"]
            row["scopes"][0]["route"]["labels"] = [f"team-{idx}"]
            items.append(row)
        routing = {"schema": "patch-raccoon/routing-preview/v1", "as_of": report["policy"]["as_of"],
                   "queue_sha256": fingerprint(report["queue"]), "items": items}
        plan_17 = build_plan(report, DEST, routing=routing, cap=20)
        self.assertEqual(len(plan_17["issues"]), 17)
        self.write("labels17.json", plan_17)
        prep = self.call("prepare", "--all-issues", "--allow-route-labels", "--project-id", "101", name="labels17")
        self.assertIn("Approval SHA-256:", prep.stdout)
        approved = json.loads((self.private / "group-approval-labels17-approval.json").read_bytes())
        self.assertEqual(approved["approved_labels"], sorted(f"team-{i}" for i in range(17)))

        # Disallowed characters, spaces, secrets, >16 per issue, duplicates, non-lists, and >200 batch union
        # fail before any provider GET with clear static diagnostics and zero value leakage.
        for case, label_value, expected_msg in (
            ("colon", ["sec:urgent"], "not allowed for grouped delivery"),
            ("space", ["team alpha"], "not allowed for grouped delivery"),
            ("long", ["a" * 49], "not allowed for grouped delivery"),
            ("token", ["ghp_" + "a" * 30], "not allowed for grouped delivery"),
            ("per-issue-cap", [f"lbl-{i}" for i in range(MAX_ISSUE_LABELS + 1)], f"per-issue limit ({MAX_ISSUE_LABELS})"),
            ("duplicate", ["dup", "dup"], "duplicate values"),
            ("non-list", "review", "must be a list"),
        ):
            with self.subTest(case=case):
                bad = deepcopy(plan_17)
                bad["issues"][0]["route"]["labels"] = label_value
                self.write(f"bad-{case}.json", bad)
                res = self.call("prepare", "--all-issues", "--allow-route-labels", "--discover-project-id",
                                name=f"bad-{case}", expected=2)
                self.assertIn(expected_msg, res.stderr)
                if isinstance(label_value, list) and case in {"colon", "space", "long", "token"}:
                    self.assertNotIn(label_value[0], res.stderr)
                self.assertFalse((self.remote / "calls").exists())

        # Over MAX_BATCH_LABELS across 17 issues (12 distinct valid labels each = 204 > 200).
        over_batch = deepcopy(plan_17)
        for idx, issue in enumerate(over_batch["issues"]):
            issue["route"]["labels"] = [f"b{idx}-{j}" for j in range(12)]  # 17 * 12 = 204 > 200
        self.write("over-batch.json", over_batch)
        res = self.call("prepare", "--all-issues", "--allow-route-labels", "--discover-project-id",
                        name="over-batch", expected=2)
        self.assertIn(f"batch limit ({MAX_BATCH_LABELS})", res.stderr)
        self.assertFalse((self.remote / "calls").exists())
