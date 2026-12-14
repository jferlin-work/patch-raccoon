"""Review counts use unique scanner references and explicit deployment evidence."""

import unittest

from patchqueue.work_summary import work_summary


def evidence(ref, *, match=None, bound=True, host=False):
    return {
        "asset": {"kind": "AWS_EC2_INSTANCE" if host else "CONTAINER_IMAGE"},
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
        work = work_summary(rows, True)
        by_category = {r["category"]: (r["actions"], r["distinct_findings"]) for r in work["categories"]}
        self.assertEqual(by_category, {
            "observed_image_patch": (1, 1), "inferred_image_patch": (1, 1),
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
