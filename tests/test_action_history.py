"""Action history is additive and never infers scanner closure from absence."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, REGION, arn
from patchqueue.history import SCHEMA, compare
from patchqueue.inputs import InputError


def snapshot(day, states, actions):
    result = {"schema": SCHEMA, "region": REGION, "expected_total": len(states),
              "started_at": f"2026-12-0{day}T00:00:00Z", "completed_at": f"2026-12-0{day}T00:01:00Z",
              "ranked_as_of": "2026-12-09T00:00:00Z",
              "filter_criteria": {"awsAccountId": [{"comparison": "EQUALS", "value": ACCOUNT}]},
              "ranking_policy": {"engine": "test", "max_context_age_hours": 48, "max_runtime_age_hours": 48,
                                 "max_epss_age_days": 7, "high_epss": .1},
              "findings": {arn(i): {"status": status, "priority": "P2_VERIFY" if status == "ACTIVE" else None,
                                    "reason": "test" if status == "ACTIVE" else None}
                           for i, status in states.items()}}
    if actions is not None:
        result["actions"] = {key * 20: sorted(arn(i) for i in members) for key, members in actions.items()}
    return result


class ActionHistoryTests(unittest.TestCase):
    def analyze(self, previous, current):
        with TemporaryDirectory() as directory:
            baseline = Path(directory) / "previous.json"
            baseline.write_text(json.dumps(previous))
            return compare(current, baseline)

    def test_lifecycle_membership_substitutions_and_observed_net_drop(self):
        before = snapshot(1, dict.fromkeys(range(1, 11), "ACTIVE"),
                          {"a": [1], "b": [2, 3], "c": [4], "d": [5], "e": [6], "f": [7, 8], "0": [9, 10]})
        after = snapshot(2, {1: "CLOSED", 3: "SUPPRESSED", 4: "ACTIVE", 5: "ACTIVE",
                             6: "ACTIVE", 7: "ACTIVE", 9: "ACTIVE", 11: "ACTIVE", 12: "ACTIVE", 13: "ACTIVE"},
                         {"c": [4], "d": [5, 11], "e": [6], "f": [7], "0": [9, 12], "1": [13]})
        delta = self.analyze(before, after)
        self.assertEqual(delta["changes"]["scanner_closed"], [arn(1)])
        history = delta["actions"]
        self.assertEqual(history["state"], "compared")
        self.assertEqual(history["observed_net_active_finding_drop"], 2)
        self.assertIsNone(history["expected_finding_drop"])
        changes = {key[0]: value for key, value in history["changes"].items()}
        self.assertEqual({key: value["state"] for key, value in changes.items()},
                         {"a": "scanner_closed", "b": "absent_unverified", "c": "unchanged", "d": "expanded",
                          "e": "unchanged", "f": "reduced", "0": "membership_changed", "1": "new"})
        self.assertEqual(changes["a"]["scanner_closed"], [arn(1)])
        self.assertEqual(changes["b"]["scanner_closed"], [])
        self.assertEqual(changes["b"]["absent_unverified"], [arn(2)])
        self.assertEqual(changes["b"]["still_observed_not_in_action"], [arn(3)])

    def test_legacy_policy_and_invalid_membership(self):
        legacy = snapshot(1, {1: "ACTIVE"}, None)
        previous = snapshot(1, {1: "ACTIVE"}, {"a": [1]})
        current = snapshot(2, {1: "CLOSED"}, {})
        self.assertEqual(self.analyze(legacy, current)["actions"]["state"], "legacy_snapshot")
        current["ranking_policy"]["engine"] = "different"
        self.assertEqual(self.analyze(previous, current)["actions"]["state"], "policy_changed")
        previous["actions"]["a" * 20].append(arn(2))
        with self.assertRaisesRegex(InputError, "distinct, ranked"):
            self.analyze(previous, current)
