"""Exercise private handoff formats through the CLI on generated and bundled fixtures."""

import csv
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from patchqueue import output
from patchqueue.__main__ import main


class HandoffTests(unittest.TestCase):
    def test_format_dispatch_preserves_public_writers_and_report(self):
        # One private report can be reused for every handoff, then for aggregate metrics.
        with redirect_stdout(StringIO()) as stream:
            self.assertEqual(main(["--demo", "--top", "1", "--format", "json"]), 0)
        report = json.loads(stream.getvalue())
        original = json.dumps(report)
        for fmt in ("brief", "text", "markdown", "csv", "csv-detail", "summary-csv", "metrics-jsonl"):
            with self.subTest(format=fmt):
                direct, routed = StringIO(), StringIO()
                if fmt == "brief":
                    output.brief(report, direct)
                elif fmt == "text":
                    output.summary(report, direct)
                elif fmt == "metrics-jsonl":
                    direct.write(json.dumps(output.metrics(report)) + "\n")
                else:
                    output.handoff(report, fmt, direct)
                output.render(report, fmt, routed)
                self.assertEqual(routed.getvalue(), direct.getvalue())
                self.assertEqual(json.dumps(report), original)

    def test_full_queue_matches_private_json_even_with_top_one(self):
        def demo(format_):
            with redirect_stdout(StringIO()) as stream:
                self.assertEqual(main(["--demo", "--top", "1", "--format", format_]), 0)
            return stream.getvalue()

        groups = json.loads(demo("json"))["queue"]
        entries = list(csv.DictReader(StringIO(demo("csv-detail"))))
        self.assertEqual([e["action_id"] for e in entries], [g["id"] for g in groups])
        self.assertGreater(len(entries), 1)
        markdown = demo("markdown")
        self.assertEqual(sum(line.startswith("## ") for line in markdown.splitlines()), len(groups))
        for entry, group in zip(entries, groups):
            self.assertIn(f"    Action ID: {entry['action_id']}\n", markdown)
            expected = {(r["asset"]["kind"], r["asset"]["id"], r["asset"]["account"], r["asset"]["region"])
                        for r in group["evidence"]}
            assets = json.loads(entry["assets"])
            self.assertEqual([(a["kind"], a["id"], a["account"], a["region"]) for a in assets], sorted(expected))
            self.assertEqual(entry["fixed_version"], group["fixed_version"] or "")
            self.assertEqual(entry["owner"], group["owner"] or "")
            self.assertIn(group["evidence"][0]["reasons"][0], entry["reasons"])

    def test_untrusted_fields_remain_data(self):
        package = '=1+1,"sample"\r\n\n## extra\n<script>example</script>\n[x](https://example.invalid)'
        path = "/packages/\n```\n# section\n> item"
        finding = {"id": "demo", "advisory": "CVE-2099-12345", "severity": "MEDIUM",
                   "asset": {"resource_type": "APPLICATION", "resource_id": "example,one"},
                   "package": {"name": package, "reported_version": "＝1+2", "fixed_version": "+2",
                               "manager": "generic", "path": path}}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "findings.json"
            source.write_text(json.dumps({"source": "example", "format": "patch-raccoon/v1",
                                          "findings": [finding]}), encoding="utf-8")
            for format_ in ("csv-detail", "markdown"):
                out = root / format_
                with redirect_stdout(StringIO()) as stdout:
                    self.assertEqual(main(["--findings", str(source), "--format", format_, "--output", str(out)]), 0)
                self.assertEqual(stdout.getvalue(), "")
                if os.name == "posix":
                    self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            with (root / "csv-detail").open(encoding="utf-8", newline="") as stream:
                entry, = csv.DictReader(stream)
            self.assertEqual(entry["package"], "'" + package)
            self.assertEqual(entry["reported_version"], "'＝1+2")
            self.assertEqual(entry["fixed_version"], "'+2")
            self.assertEqual(json.loads(entry["paths"]), [path])
            self.assertEqual(entry["owner"], "")
            md = (root / "markdown").read_text(encoding="utf-8")
            intro, action = md.split("\n## ", 1)
            self.assertIn("| Scope | Assets |", intro)
            self.assertNotIn("example.invalid", intro)
            self.assertEqual([line for line in action.splitlines() if line and not line.startswith("    ")],
                             ["P2_VERIFY PATCH"])

    def test_empty_results_and_required_private_destination(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "empty.json"
            source.write_text('{"findings":[]}', encoding="utf-8")
            for format_ in ("csv-detail", "markdown"):
                args = ["--findings", str(source), "--format", format_]
                with self.assertRaises(SystemExit) as error, redirect_stderr(StringIO()):
                    main(args)
                self.assertEqual(error.exception.code, 2)
                with redirect_stdout(StringIO()) as stdout:
                    out = root / format_
                    self.assertEqual(main([*args, "--output", str(out)]), 0)
                self.assertEqual(stdout.getvalue(), "")
                exported = out.read_text(encoding="utf-8")
                if format_ == "csv-detail":
                    self.assertEqual(len(list(csv.reader(StringIO(exported)))), 1)
                else:
                    self.assertIn("No supported active package findings", exported)
