"""Trend counting and comparison stay separate from package expansion and ticket delivery."""

import unittest

from patchqueue.history_metrics import compare_metrics, run_metrics
from patchqueue.inputs import ECR, InputError
import test_action_history


def image(identifier):
    return {"kind": ECR, "account": "111111111111", "region": "us-east-1", "id": identifier}


def evidence(ref, asset, *, workload=None, state="missing", basis="inspector_repository_digest", live=False):
    return {"finding_ref": ref, "asset": asset, "workload": workload, "context_state": state,
            "remediation_evidence": {"basis": basis}, "asset_live_positive": live}


def action(id_, *rows):
    return {"id": id_ * 20, "evidence": rows}


class HistoryMetricTests(unittest.TestCase):
    def test_distinct_findings_share_ignores_duplicate_and_indeterminate_evidence(self):
        missing, exact, stale, ambiguous = map(image, ("missing", "exact", "stale", "ambiguous"))
        first = evidence("same", missing)
        queue = [action("a", first, evidence("same", exact, workload="prod", state="fresh"),
                        evidence("stale", stale, workload="prod", state="stale"),
                        evidence("ambiguous", ambiguous)),
                 action("b", first, evidence("missing", missing),
                        evidence("unverified", ambiguous, basis="unverified"))]
        inventory = {"unmatched_finding_assets": [
            {"asset": missing, "reason": "no_workload_row"},
            {"asset": ambiguous, "reason": "possible_index_child"},
        ]}
        metrics = run_metrics(queue, inventory)
        self.assertEqual(metrics["distinct_findings"], 5)
        self.assertEqual(metrics["findings_per_distinct_change"], 2.5)
        self.assertEqual(metrics["bound_image_findings"], 4)
        self.assertEqual(metrics["assessed_image_findings"], 2)
        self.assertEqual(metrics["unmatched_image_findings"], 1)
        self.assertEqual(metrics["unmatched_image_share"], 0.5)
        self.assertIsNone(run_metrics(queue, None)["unmatched_image_share"])
        self.assertIsNone(run_metrics([], inventory)["findings_per_distinct_change"])

    def test_legacy_policy_and_input_changes_never_invent_trends(self):
        prior, current = test_action_history.snapshot(1, {}, {}), test_action_history.snapshot(2, {}, {})
        prior["run_metrics"] = run_metrics([], None)
        current["run_metrics"] = run_metrics([], {})
        compare = test_action_history.ActionHistoryTests().analyze
        self.assertEqual(compare(prior, current)["run_metrics"]["state"], "inventory_inputs_changed")
        del prior["run_metrics"]
        self.assertEqual(compare(prior, current)["run_metrics"]["state"], "legacy_snapshot")
        self.assertIsNone(compare_metrics(current["run_metrics"], current["run_metrics"], True)["change"]
                         ["unmatched_image_share"])
        current["run_metrics"]["distinct_changes"] = 1
        with self.assertRaisesRegex(InputError, "counts disagree"):
            compare(prior, current)


if __name__ == "__main__":
    unittest.main()


class TrendRenderTests(unittest.TestCase):
    def test_readable_delta_shows_denominators_and_unknown(self):
        from io import StringIO
        from patchqueue.output import print_run_trends

        old = {"findings_per_distinct_change": 3.5, "unmatched_image_share": None,
               "assessed_image_findings": 0, "bound_image_findings": 4}
        current = {"findings_per_distinct_change": 2, "unmatched_image_share": 0.25,
                   "assessed_image_findings": 4, "bound_image_findings": 5}
        out = StringIO()
        print_run_trends({"delta": {"run_metrics": {"state": "compared", "previous": old,
                                                  "current": current}}}, out)
        self.assertIn("3.50 -> 2.00", out.getvalue())
        self.assertIn("unknown -> 25.00%", out.getvalue())
        self.assertIn("0 of 4 -> 4 of 5", out.getvalue())
        self.assertIn("do not verify cleanup", out.getvalue())
