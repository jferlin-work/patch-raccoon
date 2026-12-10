"""Contracts for local Python callers and parity with the installed CLI."""

from contextlib import redirect_stdout
from datetime import UTC, datetime
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from patchqueue import Capture, InputError, Policy, diagnose
from patchqueue.__main__ import main


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class PublicApiTests(unittest.TestCase):
    def test_demo_cli_and_library_agree(self):
        as_of = datetime.fromisoformat((EXAMPLES / "as-of.txt").read_text().strip())
        report = diagnose(
            (str(EXAMPLES / "inspector.json"), EXAMPLES / "portable.json"),
            policy=Policy(as_of, sla_days={"CRITICAL": 15}),
            workloads=EXAMPLES / "workloads.json", coverage=EXAMPLES / "coverage.json",
            kev=EXAMPLES / "kev.json", epss=EXAMPLES / "epss.csv", max_finding_age_hours=72,
        )
        stream = StringIO()
        with redirect_stdout(stream):
            self.assertEqual(main(["--demo", "--sla", "critical=15", "--max-finding-age-hours", "72",
                                   "--format", "json"]), 0)
        self.assertEqual(json.loads(json.dumps(report)), json.loads(stream.getvalue()))

    def test_single_file_and_count_check(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.json"
            path.write_text('{"findings": []}', encoding="utf-8")
            self.assertEqual(diagnose(str(path), expect_total=0)["queue"], [])
            with self.assertRaisesRegex(InputError, "distinct finding count"):
                diagnose(path, expect_total=1)
            with self.assertRaises(InputError):
                diagnose(EXAMPLES / "portable.json", expect_total=1)

    def test_reject_invalid_sources_and_option_combinations(self):
        valid = EXAMPLES / "inspector.json"
        for source, options in (
            ([], {}), ([1], {}), ({}, {}), ("missing.json", {}), (None, {}),
            (valid, {"expect_total": True}), (valid, {"max_finding_age_hours": -1}),
            (valid, {"policy": {}}), (valid, {"digest_map": "map.json"}),
            (valid, {"retirement_scope": "scope.json"}), (valid, {"previous": "old.json"}),
            (valid, {"coverage": [None]}),
            (Capture("local", 2), {"expect_total": 1}),
        ):
            with self.subTest(source=source, options=options), self.assertRaises(InputError):
                diagnose(source, **options)
        for directory, count in ((None, 0), ("local", False), ("local", -1)):
            with self.subTest(directory=directory, count=count), self.assertRaises(InputError):
                Capture(directory, count)

    def test_policy_checks_input_at_construction(self):
        now = datetime.now(UTC)
        for options in ({"as_of": datetime.now()}, {"high_epss": float("nan")}, {"high_epss": True},
                        {"high_epss": "0.1"}, {"top": False}, {"max_context_age_hours": 0},
                        {"max_runtime_age_hours": -1}, {"max_epss_age_days": 10**100}):
            with self.subTest(options=options), self.assertRaises(InputError):
                Policy(**{"as_of": now, **options})
        thresholds = {"HIGH": 30}
        policy = Policy(now, sla_days=thresholds)
        thresholds["HIGH"] = 0
        self.assertEqual(policy.sla_days, {"HIGH": 30})
