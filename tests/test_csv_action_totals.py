"""Prove flat handoff counts do not multiply with the number of scope rows."""

import csv
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ARCHIVE, AS_OF, ECR, WEB, finding, target
from test_brief import cli


class FlatActionTotalsTests(unittest.TestCase):
    def test_primary_count_row_is_stable_and_other_exports_retain_totals(self):
        findings = [finding(1, WEB, kind=ECR, package="grouped"),
                    finding(2, ARCHIVE, kind=ECR, package="grouped"),
                    finding(3, WEB, kind=ECR, package="separate")]
        workloads = [target(image, f"demo-{i}", kind=ECR, owner="team-a", env="nonprod",
                            change_target="demo/base") for i, image in enumerate((WEB, ARCHIVE))]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, inventory, output = (root / name for name in ("scan", "inventory", "out"))
            inventory.write_text(json.dumps({"workloads": workloads}))

            def export(format_, *options):
                cli("--findings", scan, "--workloads", inventory, "--as-of", AS_OF.isoformat(),
                    "--format", format_, "--output", output, *options)
                return output.read_text()

            def csv_rows(format_, *options):
                return list(csv.DictReader(StringIO(export(format_, *options))))

            scan.write_text(json.dumps({"findings": findings}))
            expected = {"grouped": (2, 2), "separate": (1, 1)}
            rows = csv_rows("csv", "--handoff-owner", "team-a")
            primary = [row for row in rows if row["scope_row"] == "primary"]
            extra = [row for row in rows if row["scope_row"] == "additional"]
            self.assertEqual(len(primary), 2)
            self.assertEqual(len(extra), 1)
            self.assertEqual((extra[0]["findings"], extra[0]["assets"]), ("", ""))
            self.assertEqual({row["package"]: (int(row["findings"]), int(row["assets"])) for row in primary},
                             expected)
            self.assertEqual(sum(int(row["assets"] or 0) for row in rows), 3)
            self.assertEqual({row["asset_id"] for row in rows}, {WEB, ARCHIVE})

            scan.write_text(json.dumps({"findings": list(reversed(findings))}))
            self.assertEqual(csv_rows("csv", "--handoff-owner", "team-a"), rows)

            report = json.loads(export("json"))
            self.assertEqual({row["package"]: (row["findings"], row["assets"]) for row in report["queue"]},
                             expected)
            detailed = csv_rows("csv-detail")
            self.assertEqual(len(detailed), 2)
            self.assertNotIn("scope_row", detailed[0])
            self.assertEqual({row["package"]: len(json.loads(row["assets"])) for row in detailed},
                             {"grouped": 2, "separate": 1})
