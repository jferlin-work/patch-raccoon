"""Synthetic fleet controls: no credentials, network, or external destinations."""
from copy import deepcopy
import unittest

from patchqueue.fleet import ProjectionLimit, change_key, report_projection, summarize_verified_index
from patchqueue.inputs import InputError


A, B = "111111111111", "222222222222"
REGION = "us-east-1"
AS_OF = "2026-12-14T00:00:00+00:00"


def scope(account, environments, *, region=REGION, status="complete", fix="2"):
    s = dict(account=account, region=region, status=status)
    if status != "complete":
        return s
    rows = [dict(
        action="PATCH", asset={"kind": "AWS_ECR_CONTAINER_IMAGE", "account": account,
                                "region": region, "id": "fictional@sha256:" + "a" * 64},
        finding_ref="fictional-finding", scanner="inspector", severity="CRITICAL", kev=False,
        owner=owner, environment=env, manager="PYTHON", package="example",
        reported_version="1", fixed_version=fix, remediation_surface="ecr_image_build",
        evidence_kind="installed", workload_live_confirmed=True, image_identity_basis="exact",
    ) for owner, env in environments]
    q = [{"action": "PATCH", "id": "stable-action", "evidence": rows}] if rows else []
    s["projection"] = report_projection({"queue": q}, account, region, team_by_owner={"ops": "platform"})
    return s


def summarize(*scopes, by="account"):
    return summarize_verified_index({
        "as_of": AS_OF, "all_requested_scopes_complete": all(s["status"] == "complete" for s in scopes),
        "scopes": scopes,
    }, by)


class FleetTests(unittest.TestCase):
    def test_scoped_dedup_and_cross_environment_presence(self):
        a = scope(A, [("ops", "dev"), ("ops", "dev"), ("ops", "stage")])
        b = scope(B, [("ops", "prod")])
        result = summarize(a, b, by="team")
        self.assertEqual(result["verified_ranked_counts"], dict(findings=2, assets=2, actions=2,
                                                                critical=2, known_exploited=0, kev_unknown=0))
        grp, = result["groups"]
        self.assertEqual(grp["team"], "platform")
        cross, = result["environment_comparisons"]
        self.assertEqual([e["environment"] for e in cross["environments"]], ["dev", "prod", "stage"])
        self.assertTrue(result["environment_presence_not_absence"])
        self.assertEqual(result, summarize(b, a, by="team"))

    def test_overlap_and_unknown_are_visible_without_false_totals(self):
        a = scope(A, [("ops", "dev"), (None, "unknown"), ("field", "dev")])
        result = summarize(a, scope(B, [], status="failed"), by="owner")
        self.assertFalse(result["all_requested_scopes_complete"])
        self.assertEqual(result["scopes"][1]["status"], "failed")
        self.assertEqual(result["verified_ranked_counts"]["findings"], 1)
        self.assertEqual(sum(g["findings"] for g in result["groups"]), 3)
        self.assertTrue(result["groups_can_overlap"])
        self.assertIsNone(result["groups"][-1]["owner"])
        self.assertEqual(result["environment_comparisons"], [])

    def test_incompatible_fixes_stay_separate_and_empty_account_is_not_omitted(self):
        a = scope(A, [("ops", "dev")], fix="2")
        b = scope(B, [("ops", "prod")], fix="3")
        result = summarize(a, b, scope(A, [], region="us-west-2"))
        self.assertEqual(result["environment_comparisons"], [])
        self.assertEqual(summarize(scope(A, []))["groups"][0]["findings"], 0)

    def test_duplicate_or_cross_scope_payload_fails_closed(self):
        a = scope(A, [("ops", "dev")])
        with self.assertRaisesRegex(InputError, "duplicate"):
            summarize(a, deepcopy(a))
        b = dict(a, account=B)
        with self.assertRaisesRegex(InputError, "verified scope"):
            summarize(b)
        with self.assertRaisesRegex(InputError, "missing"):
            summarize(dict(account=A, region=REGION, status="complete"))

    def test_unverified_or_conflicting_change_never_implies_environment_presence(self):
        a = scope(A, [("ops", "dev")])
        b = scope(B, [("ops", "prod")])
        b["projection"][0]["change"] = None
        self.assertEqual(summarize(a, b)["environment_comparisons"], [])

    def test_unobserved_and_declared_copies_cannot_be_compared(self):
        row = {"action":"PATCH", "scanner":"inspector", "manager":"PYTHON", "package":"example",
               "reported_version":"1", "fixed_version":"2", "remediation_surface":"ecr_image_build",
               "evidence_kind":"installed", "workload_live_confirmed":True, "image_identity_basis":"exact"}
        self.assertIsNotNone(change_key(row))
        for changes in ({"workload_live_confirmed":False}, {"image_identity_basis":"platform_child"},
                        {"evidence_kind":"declared_manifest"}, {"unverified_resource":"unknown"}):
            with self.subTest(changes=changes):
                self.assertIsNone(change_key({**row, **changes}))

    def test_projected_rows_have_a_post_join_budget(self):
        repeated = {"queue":[{"action":"PATCH", "id":"example", "evidence":[{}]}]}
        with self.assertRaises(ProjectionLimit):
            report_projection(repeated, A, REGION, row_limit=0)

    def test_missing_os_architecture_does_not_establish_candidate_compatibility(self):
        row = {"action":"PATCH", "scanner":"inspector", "manager":"OS", "package":"example",
               "reported_version":"1", "fixed_version":"2", "remediation_surface":"ec2_instance_package",
               "evidence_kind":"os_database", "workload_live_confirmed":True, "image_identity_basis":"exact"}
        self.assertIsNone(change_key(row))
        self.assertIsNotNone(change_key({**row, "arch":"X86_64"}))
        self.assertNotEqual(change_key({**row, "arch":"X86_64"}), change_key({**row, "arch":"ARM64"}))
