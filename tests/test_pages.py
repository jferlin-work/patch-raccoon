from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from make_demo import HOST_1, REGION, T, finding
from patchqueue import diagnose
from patchqueue.__main__ import main
from patchqueue.inputs import InputError
from patchqueue.pages import Capture, FORMAT


class CaptureTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directory = self.root / "capture"
        self.directory.mkdir()
        self.manifest = self.directory / "manifest.json"
        self.output = self.root / "queue.json"

    def write(self, pages):
        entries = []
        request = None
        for index, response in enumerate(pages, 1):
            name = f"page-{index:06d}.json"
            raw = json.dumps(response).encode("utf-8")
            (self.directory / name).write_bytes(raw)
            entries.append({
                "file": name, "sha256": sha256(raw).hexdigest(), "requestTokenSha256": request,
            })
            token = response.get("nextToken")
            request = sha256(token.encode()).hexdigest() if isinstance(token, str) else None
        manifest = {"format": FORMAT, "region": REGION, "filterCriteria": {},
                    "startedAt": T, "completedAt": T, "pages": entries}
        self.manifest.write_text(json.dumps(manifest))
        return manifest

    def cli(self, *args):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            try:
                code = main(list(args))
            except SystemExit as exc:
                code = exc.code
        return code, stdout.getvalue(), stderr.getvalue()

    def capture(self, *args):
        return self.cli("--findings-dir", str(self.directory), "--as-of", T, *args)

    def test_counts_all_distinct_arns_before_status_and_package_expansion(self):
        active = finding(1, HOST_1)
        pkg = active["packageVulnerabilityDetails"]["vulnerablePackages"][0]
        active["packageVulnerabilityDetails"]["vulnerablePackages"].append({**pkg, "name": "other"})
        self.write([{"findings": [active], "nextToken": "opaque"},
                    {"findings": [finding(2, HOST_1, status="CLOSED")]}])
        code, out, error = self.capture("--expect-total", "2")
        self.assertEqual((code, error), (0, ""))
        d = json.loads(out)["diagnostics"]
        self.assertEqual([d[k] for k in ("capture_pages_verified", "capture_distinct_findings",
                                         "distinct_findings_ranked", "evidence_rows")], [2, 2, 1, 2])

    def test_pair_budget_does_not_reset_between_verified_pages(self):
        self.write([{"findings": [finding(1, HOST_1)], "nextToken": "opaque"},
                    {"findings": [finding(2, HOST_1)]}])
        self.output.write_text("previous")
        with patch("patchqueue.adapters.MAX_INSPECTOR_PAIRS", 1):
            code, out, err = self.capture("--output", str(self.output))
        self.assertEqual((code, out, self.output.read_text()), (2, "", "previous"))
        self.assertIn("resource-package pairs", err)
        with patch("patchqueue.adapters.MAX_INSPECTOR_PAIRS", 2):
            code, out, err = self.capture("--expect-total", "2")
        self.assertEqual((code, err, json.loads(out)["diagnostics"]["evidence_rows"]), (0, "", 2))

    def test_supported_replay_shares_row_and_byte_budgets(self):
        self.write([{"findings": [finding(1, HOST_1)], "nextToken": "opaque"},
                    {"findings": [finding(2, HOST_1)]}])
        bytes_used = sum(path.stat().st_size for path in self.directory.iterdir())
        for bound, exact in (("MAX_CAPTURE_ROWS", 2), ("MAX_CAPTURE_BYTES", bytes_used)):
            with self.subTest(bound=bound), patch("patchqueue.adapters." + bound, exact):
                report = diagnose(Capture(self.directory))
                self.assertEqual(report["diagnostics"]["capture_pages_verified"], 2)
                self.assertEqual(self.capture()[0], 0)
            with self.subTest(bound=bound), patch("patchqueue.adapters." + bound, exact - 1):
                with self.assertRaises(InputError):
                    diagnose(Capture(self.directory))
                code, out, _ = self.capture()
                self.assertEqual((code, out), (2, ""))

    def test_supported_replay_bounds_empty_page_chains(self):
        self.write([{"findings": [], "nextToken": "opaque"}, {"findings": []}])
        with patch("patchqueue.adapters.MAX_CAPTURE_PAGES", 1):
            with self.assertRaisesRegex(InputError, "page or row budget"):
                diagnose(Capture(self.directory))
            code, out, _ = self.capture()
        self.assertEqual((code, out), (2, ""))

    def test_native_page_size_is_always_enforced(self):
        self.write([{"findings": [finding(index, HOST_1) for index in range(101)]}])
        with self.assertRaisesRegex(InputError, "native 100-row page size"):
            list(Capture(self.directory).pages())
        with self.assertRaisesRegex(InputError, "native 100-row page size"):
            diagnose(Capture(self.directory))
        code, out, _ = self.capture()
        self.assertEqual((code, out), (2, ""))

    def test_count_mismatch_keeps_last_good_queue_and_metrics_channel_clean(self):
        self.write([{"findings": [finding(1, HOST_1)]}])
        self.output.write_text("old queue")
        code, out, error = self.capture("--expect-total", "0", "--output", str(self.output),
                                        "--format", "metrics-jsonl")
        self.assertEqual((code, out, self.output.read_text()), (2, "", "old queue"))
        self.assertNotIn(self.directory.name, error)
        self.assertNotIn("arn:", error)

    def test_manifest_expected_total_checked_on_replay(self):
        m = self.write([{"findings": []}])
        for count, override in [(1, []), (1, ["--expect-total", "0"]), (False, []), (-1, [])]:
            with self.subTest(count=count, override=override):
                self.manifest.write_text(json.dumps({**m, "expectedTotal": count}))
                self.assertEqual(self.capture(*override)[0], 2)
        self.manifest.write_text(json.dumps({**m, "expectedTotal": 0}))
        self.assertEqual(self.capture()[0], 0)

    def test_verified_empty(self):
        self.write([{"findings": []}])
        code, out, err = self.capture("--expect-total", "0")
        self.assertEqual((code, err, json.loads(out)["queue"]), (0, "", []))

    def test_missing_middle_missing_terminal_hash_and_chain(self):
        pages = [{"findings": [], "nextToken": "a"}, {"findings": [], "nextToken": "b"}, {"findings": []}]
        for defect in ("missing", "short manifest", "changed content", "wrong request hash", "wrong order"):
            with self.subTest(defect=defect):
                m = self.write(pages)
                if defect == "missing":
                    (self.directory / "page-000002.json").unlink()
                elif defect == "changed content":
                    (self.directory / "page-000001.json").write_text('{"findings": []}')
                elif defect == "short manifest":
                    m["pages"].pop()
                elif defect == "wrong request hash":
                    m["pages"][1]["requestTokenSha256"] = "f" * 64
                else:
                    m["pages"].reverse()
                self.manifest.write_text(json.dumps(m))
                with self.assertRaises(InputError):
                    list(Capture(self.directory).pages())

    def test_duplicate_findings_looped_tokens_and_scope_drift(self):
        example = finding(1, HOST_1)
        other_region = {**example, "findingArn": example["findingArn"].replace(REGION, "us-west-2")}
        cases = [
            [{"findings": [example], "nextToken": "a"}, {"findings": [example]}],
            [{"findings": [], "nextToken": "a"}, {"findings": [], "nextToken": "a"}, {"findings": []}],
            [{"findings": [other_region]}],
            [{"findings": [], "NextToken": "cli-pagination-token"}],
        ]
        for pages in cases:
            self.write(pages)
            with self.assertRaises(InputError):
                list(Capture(self.directory).pages())

    def test_explicit_account_filter_rejects_equal_sized_wrong_scope(self):
        example = finding(1, HOST_1)
        m = self.write([{"findings": [example]}])
        allowed = {"comparison": "EQUALS", "value": "222222222222"}
        rules = [allowed]
        m.update(expectedTotal=1, filterCriteria={"awsAccountId": rules})
        self.manifest.write_text(json.dumps(m))
        with self.assertRaisesRegex(InputError, "outside capture account filter"):
            list(Capture(self.directory).pages())
        rules.append({"comparison": "EQUALS", "value": example["awsAccountId"]})
        self.manifest.write_text(json.dumps(m))
        self.assertEqual(len(list(Capture(self.directory).pages())), 1)
        self.write([{"findings": [{**example, "awsAccountId": "222222222222"}]}])
        with self.assertRaisesRegex(InputError, "disagrees with its ARN"):
            list(Capture(self.directory).pages())

    def test_page_names_cannot_escape_and_symlinks_are_rejected(self):
        m = self.write([{"findings": []}])
        page = self.directory / m["pages"][0]["file"]
        outside = self.root / "outside.json"
        page.rename(outside)
        page.symlink_to(outside)
        with self.assertRaises(InputError):
            list(Capture(self.directory).pages())
        m["pages"][0]["file"] = "../outside.json"
        self.manifest.write_text(json.dumps(m))
        with self.assertRaises(InputError):
            list(Capture(self.directory).pages())

    def test_output_cannot_overwrite_manifest_or_input_page(self):
        m = self.write([{"findings": []}])
        for path in (self.manifest, self.directory / m["pages"][0]["file"]):
            before = path.read_bytes()
            self.assertEqual(self.capture("--output", str(path))[0], 2)
            self.assertEqual(path.read_bytes(), before)

    def test_explicit_total_for_complete_legacy_exports_and_noninspector_rejection(self):
        duplicate = finding(1, HOST_1)
        legacy = self.root / "legacy.json"
        legacy.write_text(json.dumps({"findings": [duplicate, duplicate]}))
        args = ["--findings", str(legacy), "--as-of", T]
        self.assertEqual(self.cli(*args, "--expect-total", "1")[0], 0)
        self.assertEqual(self.cli(*args, "--expect-total", "2")[0], 2)
        legacy.write_text(json.dumps({"format": "patch-raccoon/v1", "source": "synthetic", "findings": []}))
        self.assertEqual(self.cli(*args, "--expect-total", "0")[0], 2)

    def test_missing_output_directory_reports_parent(self):
        self.write([{"findings": []}])
        path = self.root / "missing" / "queue.json"
        code, _, error = self.capture("--output", str(path))
        self.assertEqual(code, 2)
        self.assertIn(str(path.parent), error)
        self.assertNotIn(".queue.json.", error)
