"""Flat CSV keeps its existing bytes while projecting each action reason once."""

from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from make_demo import ARCHIVE, AS_OF, ECR, WEB, cve, finding, target
from patchqueue import Policy, diagnose
from patchqueue import output
from patchqueue.output import csv_export
from test_ecr_evidence import CONFIG, IMAGE

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ROUTES = (None, ("owner", "platform"), ("change_target", "demo/base"))

# Frozen from #55 with the exact fictional inputs below. Owner and target select
# identical actions intentionally, so both filters should produce the same bytes.
BASELINE_CSV_SHA256 = {
    False: ("a77aeac1afb20b15782ae2c02a729daf946703727eef5074e7f7b05cbc5571ac",
            "dae0b7536e58c23e5633ff34390bd021c924789763aeb3509df6bf205fc07257"),
    True: ("7b45619d447352031b69fa722432039220bd30d302d2f070e12df0b2f193fd6a",
           "a9d7ee80d71e28f94d93f158b73fad7963c3971e7d697d4ebae20e8253e60028"),
}


class FlatCsvActionReasonTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.scan, self.inventory, self.ecr = (root / name for name in ("scan", "inventory", "ecr"))
        self.scan.write_text(json.dumps({"findings": [
            finding(1, WEB, kind=ECR, advisory=cve(20)),
            finding(2, ARCHIVE, kind=ECR, package="other-copy", advisory=cve(20)),
        ]}), encoding="utf-8")
        self.inventory.write_text(json.dumps({"workloads": [
            target(WEB, "public", kind=ECR, exposure="public", change_target="demo/base"),
            target(WEB, "private", kind=ECR, change_target="demo/base"),
            target(ARCHIVE, "worker", kind=ECR, owner="other", change_target="demo/other"),
        ]}), encoding="utf-8")
        self.ecr.write_text(json.dumps(dict(CONFIG, images=[IMAGE, dict(
            IMAGE, repository="archive", digest=ARCHIVE.split("@")[1],
        )])), encoding="utf-8")

    def report(self, include_ecr):
        return diagnose(self.scan, workloads=self.inventory, policy=Policy(AS_OF),
                        kev=EXAMPLES / "kev.json", ecr_image_evidence=self.ecr if include_ecr else None)

    def test_one_whole_action_scan_per_exported_action_and_unchanged_csv_bytes(self):
        for include_ecr, expected in BASELINE_CSV_SHA256.items():
            report = self.report(include_ecr)
            for route in ROUTES:
                with self.subTest(include_ecr=include_ecr, route=route):
                    stream = StringIO()
                    with patch.object(csv_export, "action_reasons", wraps=output.action_reasons) as reasons:
                        output.render(report, "csv", stream, route_filter=route)
                    body = stream.getvalue()
                    rows = list(csv.DictReader(StringIO(body)))
                    selected = {a["id"] for a in report["queue"] if route is None or a[route[0]] == route[1]}
                    whole = Counter(call.args[0]["id"] for call in reasons.call_args_list if "id" in call.args[0])
                    local = sum("id" not in call.args[0] for call in reasons.call_args_list)
                    self.assertEqual(whole, Counter({key: 1 for key in selected}))
                    self.assertEqual(local, len(rows))
                    self.assertEqual(sha256(body.encode("utf-8")).hexdigest(), expected[route is not None])

                    grouped = [row for row in rows if row["change_target"] == "demo/base"]
                    self.assertEqual(len(grouped), 2)
                    self.assertEqual(grouped[0]["action_reasons"], grouped[1]["action_reasons"])
                    self.assertNotEqual(grouped[0]["scope_reasons"], grouped[1]["scope_reasons"])
                    primary, extra = grouped
                    self.assertEqual((primary["scope_row"], primary["findings"], primary["assets"]),
                                     ("primary", "1", "1"))
                    self.assertEqual((extra["scope_row"], extra["findings"], extra["assets"]),
                                     ("additional", "", ""))
                    if include_ecr:
                        self.assertEqual(primary["protected_kev_findings_in_action"], "1")
                        self.assertEqual(extra["protected_kev_findings_in_action"], "")
                    else:
                        self.assertNotIn("protected_kev_findings_in_action", primary)
