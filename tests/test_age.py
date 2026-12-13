"""Elapsed-time diagnostics must use scanner first observation and count finding references once."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from contrib.gcp_occurrences import convert
from make_demo import EC2, ECR, HOST_1, WEB, cve, finding, target
from patchqueue import Policy, diagnose
from patchqueue.__main__ import main
from patchqueue.inputs import InputError
from test_gcp_occurrences import IMAGE, sample


class AgeTests(unittest.TestCase):
    def setUp(self):
        data = TemporaryDirectory()
        self.addCleanup(data.cleanup)
        self.home = Path(data.name)
        self.now = "2026-06-16T12:00:00Z"

    def write(self, name, data):
        path = self.home / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def cli(self, *args, fmt="json"):
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(StringIO()):
            self.assertEqual(main([*map(str, args), "--format", fmt, "--as-of", self.now]), 0)
        return json.loads(output.getvalue()) if fmt == "json" else output.getvalue()

    def brief(self, *args):
        path = self.home / "brief.txt"
        self.cli(*args, "--output", path, fmt="brief")
        return path.read_text(encoding="utf-8")

    def test_exact_deadline_dedup_and_missing_age(self):
        first_times = (
            "2026-06-01T15:00:01+03:00",  # One second before deadline.
            "2026-06-01T12:00:00Z",
            "2026-06-01T11:59:59.999999Z",
            None,
            "2026-06-16T12:00:01Z",
        )
        rows = []
        for num, first in enumerate(first_times):
            row = finding(num + 1, HOST_1, severity="CRITICAL", updated=self.now)
            if first is not None:
                row["firstObservedAt"] = first
            rows.append(row)
        rows.append(finding(6, HOST_1, severity="LOW", updated=self.now))
        rows[-1]["firstObservedAt"] = "2026-05-01T12:00:00Z"
        rows[2]["packageVulnerabilityDetails"]["vulnerablePackages"].append(
            {**rows[2]["packageVulnerabilityDetails"]["vulnerablePackages"][0], "name": "second-package"}
        )
        inputs = self.write("findings.json", {"findings": rows + [rows[2]]})
        workloads = self.write("workloads.json", {"workloads": [
            {**target(HOST_1, name, change_target="synthetic/shared"), "observed_at": self.now}
            for name in ("sample-a", "sample-b")
        ]})
        args = ["--findings", inputs, "--workloads", workloads]
        original = self.cli(*args)
        report = self.cli(*args, "--sla", "critical=15,HIGH=30")
        self.assertEqual(report["finding_age"], {
            "oldest_age_days": 46, "known_age_findings": 4, "unknown_age_findings": 2,
            "sla": {"applicable_findings": 5, "overdue_findings": 1, "unknown_age_findings": 2},
        })
        outcomes = {r["finding_ref"]: r for g in report["queue"] for r in g["evidence"]}
        self.assertEqual([(outcomes[row["findingArn"]]["age_days"], outcomes[row["findingArn"]]["sla_overdue"])
                          for row in rows], [(14, False), (15, False), (15, True),
                                             (None, None), (None, None), (46, None)])
        self.assertEqual(outcomes[rows[0]["findingArn"]]["first_observed_at"], "2026-06-01T12:00:01+00:00")
        self.assertIsNone(outcomes[rows[3]["findingArn"]]["first_observed_at"])
        self.assertEqual([(g["id"], g["priority"]) for g in original["queue"]],
                         [(g["id"], g["priority"]) for g in report["queue"]])
        for action in report["queue"]:
            self.assertEqual(action["overdue_findings"], 1)
            self.assertEqual(action["sla_unknown_age_findings"], 0 if action["package"] == "second-package" else 2)
            self.assertEqual(action["oldest_age_days"], 15 if action["package"] == "second-package" else 46)
        brief = self.brief(*args, "--sla", "critical=15")
        self.assertEqual(brief.count("Findings past your SLA in this change: 1"), 2)
        self.assertEqual(brief.count("Cannot check the SLA for 2 findings with unknown age."), 1)
        self.assertNotIn("sla", original["finding_age"])
        self.assertTrue(all(g["sla_unknown_age_findings"] is None for g in original["queue"]))
        self.assertNotIn("SLA", self.brief(*args))
        self.assertIn("1 overdue of 5", self.cli(*args, "--sla", "critical=15", fmt="text"))
        self.assertEqual(self.cli(*args, fmt="metrics-jsonl"),
                         self.cli(*args, "--sla", "critical=15", fmt="metrics-jsonl"))

    def test_unknown_age_warning_only_for_applicable_findings_across_scanners(self):
        host = finding(1, HOST_1)
        host["firstObservedAt"] = "2026-06-01T12:00:00Z"  # Exactly at the limit.
        image = finding(2, WEB, kind=ECR, advisory=cve(1))
        gcp, _ = convert([sample()], IMAGE)
        inputs = [self.write("aws.json", {"findings": [host, image]}), self.write("gcp.json", gcp),
                  Path(__file__).resolve().parents[1] / "examples" / "trivy.json"]
        policy = Policy(datetime.fromisoformat(self.now), sla_days={"HIGH": 15, "MEDIUM": 30})
        report = diagnose(inputs, policy=policy)
        args = [arg for path in inputs for arg in ("--findings", path)]
        args += ["--sla", "high=15,medium=30"]
        self.assertEqual(json.loads(json.dumps(report)), self.cli(*args))
        self.assertEqual(report["finding_age"]["sla"], {
            "applicable_findings": 4, "unknown_age_findings": 3, "overdue_findings": 0,
        })
        # The low-severity GCP package is outside policy, even though its age is also unknown.
        counts = {}
        for group in report["queue"]:
            row, = group["evidence"]
            counts[row["scanner"], row["asset"]["kind"], group["package"]] = group["sla_unknown_age_findings"]
        self.assertEqual(counts, {
            ("inspector", EC2, "demo-lib"): 0, ("inspector", ECR, "demo-lib"): 1,
            ("google-artifact-analysis", "CONTAINER_IMAGE", "sample-lib"): 1,
            ("google-artifact-analysis", "CONTAINER_IMAGE", "other-lib"): 0,
            ("trivy", "CONTAINER_IMAGE", "example-lib"): 1,
        })
        brief = self.brief(*args)
        self.assertEqual(brief.count("Cannot check the SLA for 1 finding with unknown age."), 3)
        self.assertNotIn("Findings past your SLA", brief)

    def test_portable_time_and_trivy_without_discovery_date(self):
        samples = Path(__file__).resolve().parents[1] / "examples"
        portable = json.loads((samples / "portable.json").read_text())
        portable["findings"][0].update(first_observed_at="2026-06-05T12:00:00Z", severity="MEDIUM")
        report = self.cli("--findings", self.write("portable.json", portable), "--findings", samples / "trivy.json",
                          "--sla", "medium=10")
        findings = {row["scanner"]: row for action in report["queue"] for row in action["evidence"]}
        self.assertEqual(findings["sample-adapter"]["age_days"], 11)
        self.assertTrue(findings["sample-adapter"]["sla_overdue"])
        self.assertIsNone(findings["trivy"]["age_days"])
        self.assertIsNone(findings["trivy"]["sla_overdue"])
        portable["findings"][0]["first_observed_at"] = "2026-06-05T12:00:00"
        with self.assertRaises(SystemExit):
            self.cli("--findings", self.write("bad-time.json", portable))

    def test_reject_invalid_targets_and_keep_existing_output(self):
        data = self.write("no-findings.json", {"findings": []})
        output = self.home / "report.json"
        output.write_text("earlier output")
        for arg in ("critical=-1", "high=1.5", "urgent=5", "HIGH=1,high=2", "high=", "", "high=1000000000"):
            with self.subTest(arg=arg), self.assertRaises(SystemExit):
                self.cli("--findings", data, "--sla", arg, "--output", output)
        self.assertEqual(output.read_text(), "earlier output")
        with self.assertRaises(InputError):
            Policy(datetime.now(UTC), sla_days={"CRITICAL": True})
        empty = self.cli("--findings", data, "--sla", "low=0")
        self.assertEqual(empty["finding_age"]["sla"]["applicable_findings"], 0)
        self.assertIsNone(empty["finding_age"]["oldest_age_days"])
