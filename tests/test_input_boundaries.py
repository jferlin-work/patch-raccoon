"""Small fictional snapshots with reduced budgets exercise both sides of each limit."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from make_demo import AS_OF, ECR, HOST_1, HOST_2, STALE, WEB, finding, target
from patchqueue import InputError, Policy, diagnose
from patchqueue.__main__ import error_detail
from test_brief import cli


class InputBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, name, **document):
        path = self.root / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_exact_product_or_no_record_construction(self):
        row = finding(1, HOST_1)
        row["resources"].extend([{"type": "AWS_LAMBDA_FUNCTION"}, *finding(2, HOST_2)["resources"]])
        packages = row["packageVulnerabilityDetails"]["vulnerablePackages"]
        packages.append(dict(packages[0], name="other"))
        source = self.write("scan", findings=[row])
        with patch("patchqueue.adapters.MAX_PAIRS_PER_FINDING", 4):
            report = diagnose(source)
        self.assertEqual(report["diagnostics"]["evidence_rows"], 4)
        self.assertEqual(report["diagnostics"]["excluded_lambda_package_resource"], 1)
        with patch("patchqueue.adapters.Record") as constructor:
            for limit in (1, 3):
                with self.subTest(limit=limit), patch("patchqueue.adapters.MAX_PAIRS_PER_FINDING", limit):
                    with self.assertRaisesRegex(InputError, "Inspector finding exceeds"):
                        diagnose(source)
            constructor.assert_not_called()

    def test_pair_limit_across_files_counts_only_latest_active_packages(self):
        first = self.write("one", findings=[finding(1, HOST_1), finding(2, HOST_2, updated=STALE)])
        second = self.write("two", findings=[finding(2, HOST_2, status="CLOSED"), finding(3, HOST_2)])
        with patch("patchqueue.adapters.MAX_INSPECTOR_PAIRS", 2):
            self.assertEqual(diagnose([first, second])["diagnostics"]["evidence_rows"], 2)
        with patch("patchqueue.adapters.MAX_INSPECTOR_PAIRS", 1):
            with self.assertRaisesRegex(InputError, "Inspector run exceeds"):
                diagnose([second, first])

    def test_join_preflight_counts_repeated_matches_and_unmatched_rows_across_sources(self):
        rows = [finding(i, WEB, kind=ECR) for i in (1, 2, 3)]
        rows[-1]["resources"][0]["details"]["awsEcrContainerImage"]["registry"] = "unverified"
        sources = [self.write("scan", findings=rows), Path(__file__).resolve().parents[1] / "examples/portable.json"]
        inventory = self.write("inventory", workloads=[
            target(WEB, "one", kind=ECR), target(WEB, "two", kind=ECR, observed_at=STALE),
        ])
        # Two exact records x two workloads, one inexact record, one unmatched portable record.
        with patch("patchqueue.triage.MAX_EVIDENCE_ROWS", 6):
            report = diagnose(sources, workloads=inventory, policy=Policy(AS_OF))
        self.assertEqual(report["diagnostics"]["evidence_rows"], 6)
        with patch("patchqueue.triage.MAX_EVIDENCE_ROWS", 5), patch("patchqueue.triage.evidence") as build:
            with self.assertRaisesRegex(InputError, "evidence rows"):
                diagnose(sources, workloads=inventory, policy=Policy(AS_OF))
            build.assert_not_called()

    def test_ecs_revisions_are_budgeted_per_evidence_copy(self):
        source = self.write("scan", findings=[finding(i, WEB, kind=ECR) for i in (1, 2)])
        inventory = self.write("inventory", workloads=[dict(
            target(WEB, "web", kind=ECR), deployment_source="ecs_describe_tasks",
            observed_running_tasks=3, task_definition_counts={"web:1": 1, "web:2": 2},
        )])
        with patch("patchqueue.triage.MAX_TASK_DEFINITION_ENTRIES", 4):
            report = diagnose(source, workloads=inventory)
        self.assertEqual(report["diagnostics"]["evidence_rows"], 2)
        with patch("patchqueue.triage.MAX_TASK_DEFINITION_ENTRIES", 3), patch("patchqueue.triage.evidence") as build:
            with self.assertRaisesRegex(InputError, "ECS task definition entries"):
                diagnose(source, workloads=inventory)
            build.assert_not_called()

    def test_diagnostic_escapes_nonprinting_characters_and_preserves_plain_text(self):
        self.assertEqual(error_detail("fictional\tcafé\nbatch"), r"fictional\tcaf\u00e9\nbatch")
        self.assertEqual(error_detail("example: file not found"), "example: file not found")

    def test_private_errors_are_printable_and_aggregate_errors_stay_generic(self):
        ref = "fictional-café-batch"
        source = self.write("scan", findings=[dict(finding(1, HOST_1), findingArn=ref, status="PENDING")])
        with self.assertRaises(InputError) as failure:
            diagnose(source)
        self.assertIn(ref, str(failure.exception))  # API retains the original private diagnostic.
        result = cli("--findings", source, check=False)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn(r"fictional-caf\u00e9-batch: status", result.stderr)
        self.assertTrue(result.stderr.removesuffix("\n").isprintable())
        for options in (("--format", "metrics-jsonl"), ("--gate", "kev-or-critical-live-fix")):
            result = cli("--findings", source, *options, check=False)
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            self.assertNotIn("fictional", result.stderr)
            self.assertNotIn(str(source), result.stderr)
            self.assertIn("rerun", result.stderr)

    def test_private_error_keeps_reason_after_long_reference(self):
        row = dict(finding(1, HOST_1), findingArn="example-" + "x" * 600, resources=[])
        result = cli("--findings", self.write("scan", findings=[row]), check=False)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertTrue(result.stderr.startswith("patchqueue: example-"))
        self.assertIn(" ... ", result.stderr)
        self.assertTrue(result.stderr.endswith(": no impacted resources\n"))

    def test_unknown_argument_is_displayed_as_printable_text(self):
        result = cli("--demo", "--example\tlabel", check=False)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn(r"--example\tlabel", result.stderr)
        self.assertNotIn("\t", result.stderr)
