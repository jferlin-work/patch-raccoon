"""Generated Inspector snapshots through the normal offline CLI."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, HOST_1, REGION, arn, finding
from patchqueue.__main__ import main
from patchqueue.pages import FORMAT


class HistoryTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.filters = {"awsAccountId": [{"comparison": "EQUALS", "value": ACCOUNT}]}
        self.baseline = self.root / "previous.json"

    def capture(self, name, day, states=(), **manifest_changes):
        directory = self.root / name
        directory.mkdir()
        findings = [finding(index, HOST_1, status=status) for index, status in states]
        raw = json.dumps({"findings": findings}).encode()
        page = directory / "page-000001.json"
        page.write_bytes(raw)
        manifest = {
            "format": FORMAT, "region": REGION, "filterCriteria": self.filters,
            "startedAt": f"2026-12-{day:02d}T00:00:00Z",
            "completedAt": f"2026-12-{day:02d}T00:01:00Z", "expectedTotal": len(findings),
            "pages": [{"file": page.name, "sha256": sha256(raw).hexdigest(), "requestTokenSha256": None}],
            **manifest_changes,
        }
        (directory / "manifest.json").write_text(json.dumps(manifest))
        return directory

    def cli(self, *args):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            try:
                code = main([*map(str, args), "--as-of", "2026-12-09T18:00:00Z"])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def record(self, capture, format_="json"):
        code, _, err = self.cli("--findings-dir", capture, "--format", format_, "--output", self.baseline)
        self.assertEqual((code, err), (0, ""))

    def delta(self, capture, *args):
        code, data, error = self.cli("--findings-dir", capture, "--previous", self.baseline, *args)
        self.assertEqual((code, error), (0, ""))
        return json.loads(data)["delta"]

    def test_terminal_and_absent_states_stay_distinct(self):
        first = [(1, "ACTIVE"), (2, "ACTIVE"), (3, "ACTIVE"), (4, "SUPPRESSED"), (5, "CLOSED")]
        second = [(1, "CLOSED"), (2, "SUPPRESSED"), (4, "ACTIVE"), (5, "ACTIVE"), (6, "ACTIVE")]
        self.record(self.capture("a", 1, first))
        d = self.delta(self.capture("b", 2, second))
        expected = {"scanner_closed": 1, "suppressed": 2, "no_longer_observed": 3,
                    "unsuppressed": 4, "reopened": 5, "new": 6}
        for kind, index in expected.items():
            self.assertEqual(d["changes"][kind], [arn(index)])
        self.assertEqual(d["counts"]["persisted"], 4)
        self.assertNotIn("fixed", d["changes"])

    def test_escalation_preserves_explanation_and_skips_changed_policy(self):
        first = self.capture("a", 1, [(1, "ACTIVE")])
        self.record(first, "snapshot-json")
        compact = json.loads(self.baseline.read_text())
        self.assertNotIn("queue", compact)
        second = self.capture("b", 2, [(1, "ACTIVE")])
        kev = self.root / "kev.json"
        kev.write_text(json.dumps({"dateReleased": "2026-12-02", "vulnerabilities": [
            {"cveID": finding(1, HOST_1)["packageVulnerabilityDetails"]["vulnerabilityId"]}]}))
        d = self.delta(second, "--kev", kev)
        self.assertEqual(d["changes"]["escalated"], [{"finding_ref": arn(1), "from": "P2_VERIFY",
                                                     "to": "P1_NEXT", "reason": "known_exploitation"}])
        d = self.delta(second, "--kev", kev, "--high-epss", ".5")
        self.assertEqual((d["priority_comparison"], d["changes"]["escalated"]), ("policy_changed", []))
        code, _, _ = self.cli("--findings-dir", second, "--previous", self.baseline, "--output", self.baseline)
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(self.baseline.read_text()), compact)

    def test_expected_drop_is_explicit_and_visible_even_when_queue_is_empty(self):
        self.record(self.capture("a", 1, [(1, "ACTIVE"), (2, "ACTIVE")]))
        second = self.capture("b", 2, [(1, "CLOSED"), (2, "CLOSED")])
        delta = self.delta(second, "--expected-finding-drop", 1)["actions"]
        self.assertEqual((delta["expected_finding_drop"], delta["observed_net_active_finding_drop"],
                          delta["observed_minus_expected"]), (1, 2, 1))
        output = self.root / "private-brief"
        code, _, error = self.cli("--findings-dir", second, "--previous", self.baseline,
                                  "--expected-finding-drop", 1, "--format", "brief", "--output", output)
        self.assertEqual((code, error), (0, ""))
        self.assertIn("Net active-finding drop in comparable captures: 2; expected: 1", output.read_text())
        self.assertIn("scanner closed", output.read_text())
        self.assertIn("does not verify a rollout", output.read_text())
        self.assertEqual(self.cli("--findings-dir", second, "--expected-finding-drop", "1")[0], 2)
        self.assertEqual(self.cli("--findings-dir", second, "--previous", self.baseline,
                                  "--expected-finding-drop", "-1")[0], 2)

    def test_closed_only_capture_never_measures_active_drop(self):
        filters = {**self.filters, "findingStatus": [{"comparison": "EQUALS", "value": "CLOSED"}]}
        self.record(self.capture("a", 1, [(1, "CLOSED")], filterCriteria=filters))
        second = self.capture("b", 2, [(1, "CLOSED")], filterCriteria=filters)
        self.assertIsNone(self.delta(second)["actions"]["observed_net_active_finding_drop"])
        code, _, err = self.cli("--findings-dir", second, "--previous", self.baseline, "--expected-finding-drop", 1)
        self.assertEqual(code, 2)
        self.assertIn("include ACTIVE findings", err)

    def test_empty_different_scopes_and_ambiguous_time_fail_atomically(self):
        self.record(self.capture("a", 2))
        previous = self.baseline.read_bytes()
        for name, day, options in [
            ("before", 1, {}), ("same", 2, {}), ("overlap", 3, {"startedAt": "2026-12-02T00:00:20Z"}),
            ("future", 12, {}), ("region", 3, {"region": "eu-central-1"}),
            ("severity", 3, {"filterCriteria": {**self.filters, "severity": [{"value": "HIGH", "comparison": "EQUALS"}]}}),
            ("implicit", 3, {"filterCriteria": {}}),
        ]:
            with self.subTest(name=name):
                second = self.capture(name, day, **options)
                dst = self.root / "last-good.json"
                dst.write_text("last good")
                code, out, _ = self.cli("--findings-dir", second, "--previous", self.baseline, "--output", dst)
                self.assertEqual((code, out, dst.read_text()), (2, "", "last good"))
        self.assertEqual(self.baseline.read_bytes(), previous)

    def test_unsupported_and_incomplete_baselines_fail_without_metrics_leak(self):
        self.record(self.capture("a", 1))
        known = json.loads(self.baseline.read_text())
        snap = known["finding_snapshot"]
        second = self.capture("b", 2)
        for invalid in [
            {"schema_version": 2}, {"schema_version": 999, "finding_snapshot": snap},
            {**snap, "schema": "unknown"}, {**snap, "expected_total": None}, {**snap, "expected_total": True},
            {**snap, "findings": {"private-secret-marker": {"status": "ACTIVE"}}, "expected_total": 1},
        ]:
            self.baseline.write_text(json.dumps(invalid))
            code, out, err = self.cli("--findings-dir", second, "--previous", self.baseline, "--format", "metrics-jsonl")
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn("private-secret-marker", err)
            self.assertNotIn(str(self.root), err)

    def test_raw_exports_cannot_invent_capture_scope(self):
        path = self.root / "raw.json"
        path.write_text(json.dumps({"findings": []}))
        code, data, _ = self.cli("--findings", path)
        self.assertEqual(code, 0)
        self.assertNotIn("finding_snapshot", json.loads(data))
        self.assertEqual(self.cli("--findings", path, "--previous", self.baseline)[0], 2)

    def test_snapshot_usage_error_explains_verified_capture(self):
        export = self.root / "raw.json"
        export.write_text('{"findings": []}')
        code, out, err = self.cli("--findings", export, "--format", "snapshot-json",
                                  "--output", self.baseline)
        self.assertEqual((code, out), (2, ""))
        self.assertFalse(self.baseline.exists())
        self.assertIn("--findings-dir CAPTURE and --output FILE", err)
        self.assertIn("a single export cannot establish capture scope or completeness", err)
        self.assertIn("python3 -m contrib.collect_inspector --help", err)
        self.assertIn("docs/history.md", err)

    def test_untested_count_fails_and_verified_empty_is_comparable(self):
        first = self.capture("a", 1)
        manifest = first / "manifest.json"
        fields = json.loads(manifest.read_text())
        fields.pop("expectedTotal")
        manifest.write_text(json.dumps(fields))
        self.record(first)
        second = self.capture("b", 2)
        self.assertEqual(self.cli("--findings-dir", second, "--previous", self.baseline)[0], 2)
        self.assertEqual(self.cli("--findings-dir", first, "--expect-total", "0", "--output", self.baseline)[0], 0)
        self.assertTrue(all(v == 0 for v in self.delta(second)["counts"].values()))
