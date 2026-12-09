from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import HOST_1, REGION, finding
from patchqueue.__main__ import main
from patchqueue.pages import FORMAT

NOW = "2026-01-02T12:00:00Z"
LIMIT = "2026-01-01T12:00:00Z"
OLD = "2026-01-01T11:59:59Z"
FUTURE = "2026-01-03T12:00:00Z"


class FreshnessTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, obj):
        target = self.root / name
        target.write_text(json.dumps(obj))
        return target

    def check(self, *args, enabled=True):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            argv = [str(arg) for arg in args] + ["--as-of", NOW]
            if enabled:
                argv += ["--max-finding-age-hours", "24"]
            self.assertEqual(main(argv), 0)
        return json.loads(out.getvalue()), err.getvalue()

    def test_raw_files_are_independent_and_measure_before_exclusions(self):
        old = self.write("private-fixture.json", {"findings": [finding(1, HOST_1, status="CLOSED", updated=OLD)]})
        missing = finding(2, HOST_1, status="CLOSED")
        del missing["updatedAt"]
        current = self.write("current.json", {"findings": [missing, finding(3, HOST_1, updated=LIMIT)]})
        report, err = self.check("--findings", old, "--findings", current)
        inputs = report["sources"]["finding_freshness"]["inputs"]
        self.assertEqual([i["update_state"] for i in inputs], ["stale", "fresh"])
        self.assertEqual(inputs[1]["missing_updated_at"], 1)
        self.assertEqual(inputs[1]["update_age_hours"], 24)
        self.assertEqual(inputs[0]["collection_state"], "unknown")
        self.assertIn("update_state_stale", err)
        self.assertNotIn(old.name, err)
        self.assertNotIn("arn:", err)
        baseline, err = self.check("--findings", old, "--findings", current, enabled=False)
        self.assertNotIn("finding_freshness", baseline["sources"])
        self.assertNotIn("finding_freshness_warnings", baseline["diagnostics"])
        self.assertEqual(report["queue"], baseline["queue"])
        self.assertEqual(err, "")

    def test_missing_future_and_noninspector_sources(self):
        missing = finding(1, HOST_1)
        del missing["updatedAt"]
        a = self.write("missing.json", {"findings": [missing]})
        b = self.write("future.json", {"findings": [finding(2, HOST_1, updated=FUTURE)]})
        c = Path(__file__).resolve().parents[1] / "examples" / "trivy.json"
        args = ("--findings", a, "--findings", b, "--findings", c)
        report, err = self.check(*args)
        self.assertEqual([i["update_state"] for i in report["sources"]["finding_freshness"]["inputs"]],
                         ["missing", "future", "not_applicable"])
        self.assertIn("update_state_missing", err)
        self.assertIn("update_state_future", err)
        metrics, err = self.check(*args, "--format", "metrics-jsonl")
        original, _ = self.check(*args, "--format", "metrics-jsonl", enabled=False)
        self.assertEqual(metrics, original)
        self.assertNotIn("arn:", err)
        self.assertNotIn(str(self.root), err)

    def test_capture_time_distinct_from_finding_updates_including_empty(self):
        cases = [
            (NOW, [], "empty", "fresh"),
            (NOW, [finding(1, HOST_1, updated=OLD)], "stale", "fresh"),
            (OLD, [finding(1, HOST_1, updated=OLD)], "stale", "stale"),
            (FUTURE, [], "empty", "future"),
        ]
        for completed, findings, updates, collection in cases:
            with self.subTest(updates=updates, collection=collection):
                page = self.write("page-000001.json", {"findings": findings})
                entry = {"file": page.name, "sha256": hashlib.sha256(page.read_bytes()).hexdigest(),
                         "requestTokenSha256": None}
                self.write("manifest.json", {"format": FORMAT, "region": REGION, "filterCriteria": {},
                                             "startedAt": completed, "completedAt": completed, "pages": [entry]})
                report, err = self.check("--findings-dir", self.root)
                item, = report["sources"]["finding_freshness"]["inputs"]
                self.assertEqual((item["update_state"], item["collection_state"]), (updates, collection))
                self.assertEqual(bool(err), updates == "stale" or collection in {"stale", "future"})
