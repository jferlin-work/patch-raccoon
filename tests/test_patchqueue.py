from datetime import timedelta
import gzip
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from make_demo import (
    ARCHIVE, AS_OF, ECR, HOST_1, HOST_2, STALE, WEB,
    arn, cve, finding, scenario, target,
)
from patchqueue.inputs import InputError
from patchqueue.output import summary
from patchqueue.triage import P0, P1, P2, P3, Policy, run

ROOT = Path(__file__).resolve().parents[1]
NOW = AS_OF
LIVE_DATE = AS_OF.date().isoformat()
OLD_DATE = (AS_OF - timedelta(days=30)).date().isoformat()
FUTURE_DATE = (AS_OF + timedelta(days=4)).date().isoformat()


class QueueTest(unittest.TestCase):
    def setUp(self):
        workdir = TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        self.path = Path(workdir.name)

    def json_to(self, name, data):
        file = self.path / name
        file.write_text(json.dumps(data), encoding="utf-8")
        return file

    def epss_to(self, score_date=LIVE_DATE, score=0.55):
        file = self.path / "intel.csv.gz"
        with gzip.open(file, "wt", encoding="utf-8") as stream:
            if score_date:
                stream.write(f"#model_version:demo,score_date:{score_date}\n")
            stream.write(f"cve,epss,percentile\n{cve(1)},{score},0.5\n")
        return file

    def queue(self, findings, workloads=None, *, kev=None, epss=None, coverage=None, top=20):
        return run(
            findings=[self.json_to("findings.json", {"findings": findings})],
            workloads=self.json_to("workloads.json", {"workloads": workloads}) if workloads is not None else None,
            kev_path=self.json_to("kev.json", {"vulnerabilities": [{"cveID": cve(i)} for i in kev]})
            if kev else None, epss_path=epss, coverage=coverage or [], policy=Policy(NOW, top=top),
        )

    def test_demo_changes_rank_and_groups_one_fix(self):
        findings, workloads, _, coverage = scenario()
        report = self.queue(findings, workloads, kev=[20, 23],
                            epss=ROOT / "examples" / "epss.csv",
                            coverage=[self.json_to("coverage.json", coverage)])
        self.assertEqual(report["diagnostics"]["distinct_findings_ranked"], 26)
        self.assertEqual(report["diagnostics"]["excluded_closed"], 1)
        self.assertEqual(report["diagnostics"]["duplicate_finding_rows"], 1)
        self.assertEqual(report["baseline"]["urgent_findings_outside_severity_top"],
                         sorted([arn(21), arn(22), arn(23)]))
        self.assertEqual(report["sources"]["coverage"]["fresh_active_scan_rows"], 1)
        self.assertIsNone(report["sources"]["coverage"]["percent_covered"])
        self.assertTrue(any(item["findings"] == item["assets"] == 2 for item in report["queue"]))

    def test_positive_kev_outranks_critical_with_higher_inspector_score(self):
        rows = [finding(1, WEB, kind=ECR, severity="MEDIUM", image_count=3),
                finding(2, ARCHIVE, kind=ECR, severity="CRITICAL", inspector_score=10)]
        targets = [target(WEB, "live", kind=ECR, exposure="public"),
                   target(ARCHIVE, "old", kind=ECR, deployed=False)]
        r = self.queue(rows, targets, kev=[1], top=1)
        self.assertEqual(r["queue"][0]["priority"], P0)
        self.assertEqual(r["baseline"]["top_arns"], [arn(2)])
        self.assertEqual(r["baseline"]["urgent_findings_outside_severity_top"], [arn(1)])

    def test_active_image_does_not_borrow_inactive_public_workload_exposure(self):
        finding_ = finding(1, WEB, kind=ECR, severity="MEDIUM", image_count=5)
        targets = [target(WEB, "private-live", kind=ECR, owner="svc", exposure="private"),
                   target(WEB, "public-inactive", kind=ECR, owner="dr", exposure="public", deployed=False)]
        report = self.queue([finding_], targets, kev=[1])
        evidence = {e["workload"]: e for g in report["queue"] for e in g["evidence"]}
        self.assertEqual({row["priority"] for row in evidence.values()}, {P1})
        self.assertTrue(evidence["public-inactive"]["asset_live_positive"])
        self.assertFalse(evidence["public-inactive"]["workload_live_confirmed"])

    def test_ecr_heuristic_not_reachable_does_not_downgrade_known_exploitation(self):
        row = finding(1, WEB, kind=ECR, image_count=0, reachable="NOT_REACHABLE",
                      reason="PACKAGE_NOT_IN_DOCKERFILE_WORKLOAD_PATH")
        r = self.queue([row], [target(WEB, "web", kind=ECR, exposure="public")], kev=[1])
        self.assertEqual(r["queue"][0]["priority"], P0)
        signal = r["queue"][0]["evidence"][0]["runtime"]
        self.assertEqual(signal["reachability_basis"], "image_path_heuristic")
        self.assertFalse(signal["fresh_positive"])

    def test_ec2_observations_are_package_specific(self):
        row = finding(1, HOST_1, reachable="REACHABLE", reason="PROCESS_OBSERVED_IN_EC2_RUNTIME")
        other = finding(1, HOST_1, package="not-observed", reachable="NOT_REACHABLE",
                        reason="PROCESS_NOT_OBSERVED_IN_EC2_RUNTIME")
        row["packageVulnerabilityDetails"]["vulnerablePackages"] += other["packageVulnerabilityDetails"]["vulnerablePackages"]
        report = self.queue([row])
        signals = {e["package"]: e["runtime"]["fresh_positive"]
                   for g in report["queue"] for e in g["evidence"]}
        self.assertEqual(signals, {"demo-lib": True, "not-observed": False})

    def test_urgent_without_patch_is_in_mitigation_queue(self):
        r = self.queue([finding(1, HOST_1, fixed=None)],
                       [target(HOST_1, "payments", exposure="public")], kev=[1])
        group = r["queue"][0]
        self.assertEqual((group["action"], group["priority"]), ("MITIGATE", P0))
        self.assertIsNone(group["fixed_version"])

    def test_partial_fix_is_not_applied_to_all_packages(self):
        row = finding(1, HOST_1)
        other = finding(2, HOST_1, fixed=None, package="no-patch")
        row["fixAvailable"] = "PARTIAL"
        row["packageVulnerabilityDetails"]["vulnerablePackages"] += other["packageVulnerabilityDetails"]["vulnerablePackages"]
        r = self.queue([row], [target(HOST_1, "payments", exposure="public")], kev=[1])
        self.assertEqual({g["package"]: g["action"] for g in r["queue"]},
                         {"demo-lib": "PATCH", "no-patch": "MITIGATE"})

    def test_unscoped_assets_or_different_fix_versions_are_not_combined(self):
        items = [finding(1, HOST_1), finding(2, HOST_2, fixed="1.2.5")]
        same_cohort = [target(HOST_1, "api-1", change_target="api"),
                       target(HOST_2, "api-2", change_target="api")]
        self.assertEqual(len(self.queue(items, same_cohort)["queue"]), 2)
        items[1] = finding(2, HOST_2)
        self.assertEqual(len(self.queue(items)["queue"]), 2)
        self.assertEqual(len(self.queue(items, same_cohort)["queue"]), 1)
        changed_owner = [same_cohort[0], {**same_cohort[1], "owner": "different"}]
        self.assertEqual(len(self.queue(items, changed_owner)["queue"]), 2)

    def test_region_and_account_are_not_guessed_from_equal_resource_ids(self):
        items = [finding(1, HOST_1)]
        row = target(HOST_1, "unrelated", exposure="public")
        for key, value in (("account", "222222222222"), ("region", "us-west-1")):
            with self.subTest(key=key):
                report = self.queue(items, [{**row, key: value}], kev=[1])
                self.assertEqual(report["queue"][0]["priority"], P1)
                self.assertEqual(report["diagnostics"]["workload_inventory_assets_unmatched"], 1)

    def test_tag_without_digest_is_not_silently_joined(self):
        row = finding(1, WEB, kind=ECR, image_count=2)
        del row["resources"][0]["details"]["awsEcrContainerImage"]["imageHash"]
        r = self.queue([row], [target(WEB, "prod", kind=ECR, exposure="public")], kev=[1])
        self.assertEqual(r["queue"][0]["priority"], P1)
        self.assertIn("image_digest_mapping_unavailable", r["queue"][0]["evidence"][0]["reasons"])

    def test_stale_context_not_treated_as_confirmed_live_or_current_owner(self):
        report = self.queue([finding(1, HOST_1)],
                            [target(HOST_1, "service", exposure="public", observed_at=STALE)], kev=[1])
        g = report["queue"][0]
        self.assertEqual(g["priority"], P1)
        self.assertIsNone(g["owner"])
        self.assertEqual(g["evidence"][0]["context_state"], "stale")

    def test_fresh_epss_compared_as_probability_and_aged_feeds_do_not_escalate(self):
        row = finding(1, HOST_1, severity="MEDIUM")
        targets = [target(HOST_1, "service", exposure="public")]
        for dt, state, expected_tier in (
            (LIVE_DATE, "fresh", P1), (OLD_DATE, "stale", P2),
            (FUTURE_DATE, "future", P2), (None, "undated", P2),
        ):
            with self.subTest(dt=dt):
                r = self.queue([row], targets, kev=[2], epss=self.epss_to(dt))
                self.assertEqual(r["queue"][0]["priority"], expected_tier)
                self.assertEqual(r["sources"]["epss"]["state"], state)

    def test_missing_feed_unknown_false_and_no_action_are_distinct(self):
        row = finding(1, HOST_1, severity="LOW")
        row["epss"] = {"score": 0}
        targets = [target(HOST_1, "test", env="nonprod")]
        missing = self.queue([row], targets, epss=None)["queue"][0]
        loaded = self.queue([row], targets, kev=[2], epss=None)["queue"][0]
        self.assertEqual(missing["priority"], P2)
        self.assertIsNone(missing["evidence"][0]["kev"])
        self.assertEqual(loaded["priority"], P3)
        self.assertFalse(loaded["evidence"][0]["kev"])
        self.assertEqual(loaded["evidence"][0]["epss"], 0)
        self.assertEqual(loaded["evidence"][0]["epss_source"], "inspector_timestamp_unavailable")

    def test_snapshot_order_independent_and_latest_closed_wins(self):
        a = finding(1, HOST_1, updated=STALE)
        b = finding(1, HOST_1, updated=STALE, severity="MEDIUM")
        closed = finding(1, HOST_1, status="CLOSED")
        forward, reverse = (self.queue(rows) for rows in ([a, b, closed], [closed, b, a]))
        self.assertEqual(forward, reverse)
        self.assertEqual(forward["queue"], [])
        with self.assertRaisesRegex(InputError, "conflicting latest"):
            self.queue([a, b])

    def test_workload_label_limits_count_utf8_bytes(self):
        for field in ("workload", "owner", "change_target"):
            row = target(HOST_1, "workload")
            row[field] = "é" * 512
            self.queue([finding(1, HOST_1)], [row])
            row[field] += "x"
            with self.assertRaisesRegex(InputError, field):
                self.queue([finding(1, HOST_1)], [row])

    def test_json_output_limit_rejects_before_writing(self):
        from patchqueue.output import render
        report = self.queue([finding(1, HOST_1)], [target(HOST_1, "café")])
        expected = json.dumps(report, indent=2) + "\n"
        stream = StringIO()
        with patch("patchqueue.output.MAX_JSON_OUTPUT_BYTES", len(expected) - 1):
            with self.assertRaisesRegex(InputError, "output byte limit"):
                render(report, "json", stream)
            self.assertEqual(stream.getvalue(), "")
        with patch("patchqueue.output.MAX_JSON_OUTPUT_BYTES", len(expected)):
            render(report, "json", stream)
        self.assertEqual(stream.getvalue(), expected)
        from patchqueue.__main__ import atomic_output
        destination = self.path / "output.json"
        destination.write_text("sentinel", encoding="utf-8")
        before = set(self.path.iterdir())
        with patch("patchqueue.output.MAX_JSON_OUTPUT_BYTES", len(expected) - 1):
            with self.assertRaisesRegex(InputError, "output byte limit"):
                atomic_output(destination, report, "json")
        self.assertEqual(destination.read_text(encoding="utf-8"), "sentinel")
        self.assertEqual(set(self.path.iterdir()), before)
        
    def test_lifecycle_updates_must_agree_on_scope_across_files(self):
        active = finding(1, HOST_1, updated=STALE)
        for change in ("account", "region", "resource", "missing"):
            closed = finding(1, HOST_1, status="CLOSED")
            if change == "account":
                closed["awsAccountId"] = "222222222222"
            elif change == "region":
                closed["resources"][0]["region"] = "us-west-2"
            elif change == "resource":
                closed["resources"][0]["id"] = HOST_2
            else:
                closed["resources"] = []
            first = self.json_to("first.json", {"findings": [active]})
            second = self.json_to("second.json", {"findings": [closed]})
            for paths in ([first, second], [second, first]):
                with self.subTest(change=change), self.assertRaisesRegex(InputError, "lifecycle scope"):
                    run(findings=paths, policy=Policy(NOW), workloads=None, kev_path=None,
                        epss_path=None, coverage=[])

    def test_p2_report_counts_distinct_actions_before_display_cutoff(self):
        same_patch = [finding(i, HOST_1) for i in (1, 2)]
        no_context = self.queue(same_patch)
        self.assertEqual(no_context["p2_review_reasons"], {
            "context_missing": 1, "epss_unknown": 1, "kev_catalog_missing": 1,
            "owner_unknown": 1, "severity_needs_review": 1,
        })
        fully_known = self.queue([same_patch[0]], [target(HOST_1, "workload", env="nonprod")],
                                 kev=[2], epss=self.epss_to(score=0.01))
        self.assertEqual(fully_known["p2_review_reasons"], {"severity_needs_review": 1})

    def test_exploit_signal_only_breaks_epss_ties_inside_p2(self):
        rows = [finding(i, HOST_1, package=f"package-{i}") for i in (1, 2, 3)]
        for row, probability in zip(rows, (0.01, 0.01, 0.5)):
            row["epss"] = {"score": probability}
        rows[1]["exploitAvailable"] = "YES"
        groups = self.queue(rows, top=1)["queue"]
        self.assertEqual([g["package"] for g in groups], ["package-3", "package-2", "package-1"])
        self.assertTrue(all(g["priority"] == P2 for g in groups))
        urgent = self.queue(rows, kev=[1, 2, 3])["queue"]
        self.assertEqual([g["package"] for g in urgent], ["package-3", "package-1", "package-2"])
        self.assertTrue(all(g["priority"] == P1 for g in urgent))

    def test_unsupported_types_counted(self):
        item = finding(1, HOST_1)
        item["resources"][0]["type"] = "AWS_LAMBDA_FUNCTION"
        network = finding(2, HOST_1)
        network["type"] = "NETWORK_REACHABILITY"
        r = self.queue([item, network])
        self.assertEqual(r["diagnostics"]["excluded_resource_type"], 1)
        self.assertEqual(r["diagnostics"]["excluded_finding_type"], 1)
        stream = StringIO()
        summary(r, stream)
        self.assertIn("excluded_resource_type=1 (resources)", stream.getvalue())
        self.assertIn("excluded_finding_type=1 (findings)", stream.getvalue())

    def test_cli_rejects_partial_export_and_preserves_destination(self):
        source = self.json_to("partial.json", {"findings": [finding(1, HOST_1)], "nextToken": "incomplete"})
        output = self.json_to("output.json", {"previous": True})
        result = subprocess.run(
            [sys.executable, "-m", "patchqueue", "--findings", str(source), "--output", str(output)],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("pagination token", result.stderr)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {"previous": True})

    def test_rejects_truncated_kev_catalog(self):
        findings = self.json_to("findings.json", {"findings": [finding(1, HOST_1)]})
        kev = self.json_to("kev.json", {
            "count": 5, "vulnerabilities": [{"cveID": cve(1)}],
        })
        with self.assertRaisesRegex(InputError, "KEV catalog count"):
            run(findings=[findings], workloads=None, kev_path=kev, epss_path=None,
                coverage=[], policy=Policy(NOW))

    def test_rejects_malformed_epss_and_duplicate_context(self):
        with self.assertRaisesRegex(InputError, "expected a number"):
            self.queue([finding(1, HOST_1)], epss=self.epss_to(score="NaN"))
        mapping = target(HOST_1, "same")
        with self.assertRaisesRegex(InputError, "duplicate workload mapping"):
            self.queue([finding(1, HOST_1)], [mapping, mapping])


if __name__ == "__main__":
    unittest.main()
