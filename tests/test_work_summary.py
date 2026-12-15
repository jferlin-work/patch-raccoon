"""Review counts use unique scanner references and explicit deployment evidence."""

import unittest

from patchqueue.output import work_closing
from patchqueue.work_summary import work_summary


def evidence(ref, *, match=None, bound=True, host=False):
    return {
        "asset": {"kind": "AWS_EC2_INSTANCE" if host else "CONTAINER_IMAGE", "id": ref,
                  "account": "", "region": ""},
        "context_state": "stale" if match == "stale" else "fresh" if match else "missing",
        "remediation_surface": "ec2_instance_package" if host else "container_image_build",
        "remediation_evidence": {"basis": "portable_asset" if bound else "unbound_scanner_report"},
        "finding_ref": ref, "workload": "app" if match else None,
        "image_identity_basis": "platform_child" if match == "inferred" else "exact",
        "workload_live_confirmed": match in {"observed", "inferred"}, "asset_live_positive": False,
        "reasons": [],
    }


def group(id_, *rows, action="PATCH"):
    return dict(id=id_, evidence=rows, action=action)


class WorkSummaryTests(unittest.TestCase):
    def test_overlap_mixed_evidence_and_distinct_actions(self):
        rows = [
            group("first", evidence("same", match="observed"), evidence("same", match="inferred")),
            group("second", evidence("same", match="inferred")),
            group("third", evidence("unmatched")),
            group("fourth", evidence("stale", match="stale")),
            group("fifth", evidence("bound-missing", bound=False)),
            group("sixth", evidence("host", host=True)),
            group("seventh", dict(evidence("no-fix"), reasons=["package_fix_reported_unavailable"]),
                  action="MITIGATE"),
            group("eighth", evidence("disputed"), action="VERIFY_FIX"),
        ]
        confirmed_unmatched = {"asset": rows[2]["evidence"][0]["asset"], "reason": "no_workload_row"}
        possible_index_child = {"asset": rows[4]["evidence"][0]["asset"], "reason": "possible_index_child"}
        inventory = {"unmatched_finding_assets": [confirmed_unmatched, possible_index_child]}
        work = work_summary(rows, True, inventory)
        by_category = {r["category"]: (r["actions"], r["distinct_findings"]) for r in work["categories"]}
        self.assertEqual(by_category, {
            "mixed_image_patch": (1, 1), "inferred_image_patch": (1, 1),
            "unmatched_image_review": (1, 1), "unknown_image_patch": (2, 2),
            "host_patch": (1, 1), "mitigation_no_fix": (1, 1), "verify_fix": (1, 1),
        })
        self.assertEqual((work["distinct_actions"], work["distinct_findings"]), (8, 7))
        self.assertEqual(work["findings_per_distinct_change"], 7 / 8)
        unknown = work_summary(rows[:3], False)
        self.assertEqual(unknown["categories"], [
            {"category": "unknown_image_patch", "actions": 3, "distinct_findings": 2},
        ])
        self.assertIsNone(work_summary([], False)["findings_per_distinct_change"])
        possible = {"unmatched_finding_assets": [dict(confirmed_unmatched, reason="possible_index_child")]}
        self.assertEqual(work_summary(rows[2:3], True, possible)["categories"][0]["category"],
                         "unknown_image_patch")
        self.assertEqual(work_summary(rows[2:3], True)["categories"][0]["category"], "unknown_image_patch")

    def test_closing_counts_only_reviewed_retirement_assets_in_selection(self):
        retained = evidence("included")
        scope = [group("a", retained), group("b", dict(evidence("another"),
                       reasons=["package_fix_reported_unavailable"]), action="MITIGATE")]
        work = work_summary(scope, True)
        self.assertEqual(work_closing({}, scope, work), (None, 1))
        retirement = {"retirement_review": {"candidates": [
            {"asset": retained["asset"]}, {"asset": evidence("excluded")["asset"]},
        ]}}
        self.assertEqual(work_closing(retirement, scope, work), (1, 1))


    def test_readable_and_csv_closing_share_work_buckets(self):
        import csv
        from io import StringIO
        from unittest.mock import patch
        from patchqueue.output import print_work_summary, summary_csv

        groups = [group("patch", evidence("p")), group("host", evidence("h", host=True)),
                  group("check", evidence("c"), action="VERIFY_FIX"),
                  group("exception", dict(evidence("e"), reasons=["package_fix_reported_unavailable"]),
                        action="MITIGATE")]
        readable, output = StringIO(), StringIO()
        print_work_summary({}, groups, False, [], readable)
        with patch("patchqueue.output.csv_export.impact", return_value=([], [])):
            summary_csv(groups, False, output)
        closing = next(row for row in csv.DictReader(StringIO(output.getvalue()))
                       if row["row_type"] == "work_closing")
        self.assertEqual([closing[key] for key in ("actions", "fix_checks", "mitigations_for_exception_review",
                                                   "host_patches", "reviewed_retirement_candidates")],
                         ["1", "1", "1", "1", ""])
        self.assertIn("Unknown-workload image patches: 1 change, 1 finding.", readable.getvalue())
        self.assertIn("4 distinct scanner findings total.", readable.getvalue())

    def test_closing_orders_by_distinct_findings_not_actions(self):
        from io import StringIO
        from patchqueue.output import print_work_summary

        offsets = [evidence(ref) for ref in ("same", "two", "three")]
        groups = [group("missing", *offsets)]
        groups += [group(str(i), evidence("same", match="observed")) for i in range(3)]
        groups.append(group("mixed", evidence("four", match="observed"), evidence("four")))
        inventory = {"unmatched_finding_assets": [
            {"asset": row["asset"], "reason": "no_workload_row"} for row in offsets]}
        for markdown in (False, True):
            stream = StringIO()
            print_work_summary({"inventory_matching": inventory}, groups, True, [], stream, markdown=markdown)
            closing = stream.getvalue().split("Closing review: ")[1].splitlines()
            self.assertEqual(closing[:4], [
                "4 distinct scanner findings total.",
                "  Unmatched image patches: 1 change, 3 findings.",
                "  Observed image patches: 3 changes, 1 finding.",
                "  Mixed-evidence image patches: 1 change, 1 finding.",
            ])
            self.assertIn("Retirement is unknown", stream.getvalue())
            self.assertIn("Next for unmatched images", stream.getvalue())
