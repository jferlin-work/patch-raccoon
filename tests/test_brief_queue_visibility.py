"""Queue visibility reports input exclusions without claiming suppression metadata."""

import csv
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ARCHIVE, AS_OF, ECR, WEB, finding, target
from test_brief import cli


class BriefQueueVisibilityTests(unittest.TestCase):
    def test_capped_brief_uses_full_queue_and_reports_only_input_suppressions(self):
        rows = [finding(1, WEB, kind=ECR, package="grouped"),
                finding(2, ARCHIVE, kind=ECR, package="grouped"),
                finding(3, WEB, kind=ECR, package="separate")]
        suppressed = dict(finding(4, WEB, kind=ECR, package="not-ranked"),
                          status="SUPPRESSED", suppressionReason="Fictional unverified field")
        closed = dict(finding(5, WEB, kind=ECR, package="closed"), status="CLOSED")
        workloads = [target(image, f"demo-{i}", kind=ECR, owner="team-a", env="nonprod",
                            change_target="demo/base") for i, image in enumerate((WEB, ARCHIVE))]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, inventory, output = (root / name for name in ("scan", "inventory", "out"))
            inventory.write_text(json.dumps({"workloads": workloads}))

            def export(findings, format_):
                scan.write_text(json.dumps({"findings": findings}))
                cli("--findings", scan, "--workloads", inventory, "--as-of", AS_OF.isoformat(),
                    "--top", 1, "--format", format_, "--output", output)
                return output.read_text()

            body = export([*rows, suppressed, closed], "brief")
            self.assertIn("Showing 1 of 2 proposed changes.", body)
            self.assertIn("3 distinct ranked findings / 2 proposed changes. Findings per proposed change: 1.50.", body)
            self.assertIn("Suppressed finding records excluded from these inputs: 1.", body)
            self.assertIn("These inputs do not establish suppression reasons or review dates.", body)
            self.assertNotIn("Fictional unverified field", body)
            self.assertEqual(export([*rows, suppressed, closed], "metrics-jsonl"), export(rows, "metrics-jsonl"))

            body = export([suppressed], "brief")
            self.assertIn("Findings per proposed change: not applicable (no proposed changes).", body)
            self.assertIn("Suppressed finding records excluded from these inputs: 1.", body)
            self.assertIn("No supported active package findings", body)

            body = export(rows, "brief")
            self.assertIn("Suppressed finding records excluded from these inputs: 0.", body)
            self.assertNotIn("These inputs do not establish suppression reasons or review dates", body)


    def test_one_finding_with_two_packages_counts_once_in_queue_denominator(self):
        row = finding(1, WEB, kind=ECR, package="pkg-one")
        packages = row["packageVulnerabilityDetails"]["vulnerablePackages"]
        packages.append(dict(packages[0], name="pkg-two", filePath="/tmp/pkg-two"))
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, output = root / "scan", root / "out"
            scan.write_text(json.dumps({"findings": [row]}))

            def export(format_):
                cli("--findings", scan, "--as-of", AS_OF.isoformat(),
                    "--format", format_, "--output", output)
                return output.read_text()

            brief = export("brief")
            self.assertIn("1 distinct ranked finding / 2 proposed changes. Findings per proposed change: 0.50.", brief)
            self.assertEqual(brief.count("Do not add per-change finding counts"), 1)
            self.assertEqual(export("markdown").count("Do not add per-change finding counts"), 1)
            self.assertEqual(sum(int(r["findings"] or 0)
                                 for r in csv.DictReader(StringIO(export("csv")))), 2)
