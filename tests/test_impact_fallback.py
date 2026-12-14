"""Check the private summary and deployment-evidence boundary through the CLI."""

import csv
from datetime import timedelta
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, AS_OF, ECR, REGION, STALE, T, cve, finding, target
from test_brief import cli
from test_digest_map import AMD, AMD64, INDEX, OCI, REPO
from test_gate import GATE


class ImpactFallbackTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.scan = self.write("scan.json", {"findings": []})
        self.inventory = self.write("inventory.json", {"workloads": []})
        self.mapping = self.write("map.json", {"format": "patch-raccoon/digest-map/v1", "images": [{
            "account": ACCOUNT, "region": REGION, "repository": REPO, "index_digest": INDEX,
            "observed_at": T, "manifests": [{"digest": AMD, "platform": AMD64, "mediaType": OCI}],
        }]})
        self.image = f"{REPO}@{AMD}"
        self.inferred = dict(target(f"{REPO}@{INDEX}", "possible", kind=ECR, owner="team-a",
                                    change_target="team-a/build"), platform=AMD64)
        self.args = ("--findings", self.scan, "--workloads", self.inventory,
                     "--digest-map", self.mapping, "--as-of", AS_OF.isoformat(), "--top", 1)

    def write(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def export(self, fmt, *options):
        path = self.root / "handoff"
        result = cli(*self.args, "--format", fmt, "--output", path, *options)
        self.assertEqual(result.stdout, "")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        return path.read_text(encoding="utf-8")

    def data(self, findings, workloads):
        self.write(self.scan.name, {"findings": findings})
        self.write(self.inventory.name, {"workloads": workloads})

    def summary(self, *options):
        return [row for row in csv.DictReader(StringIO(self.export("summary-csv", *options)))
                if row["row_type"] not in {"work", "work_closing"}]

    def test_inferred_fallback_groups_distinct_findings_and_does_not_satisfy_gate(self):
        findings = [finding(i, self.image, kind=ECR, severity="CRITICAL", path="/var/lib/dpkg/status")
                    for i in (1, 2, 3)]
        self.data(findings, [self.inferred, dict(self.inferred, workload="second-possible")])
        scope, patch = self.summary()
        self.assertEqual((scope["assets"], scope["observed_workloads"], scope["inferred_only_workloads"]),
                         ("1", "0", "2"))
        self.assertEqual((patch["row_type"], patch["findings"], patch["assets"],
                          patch["observed_workloads"], patch["inferred_only_workloads"]),
                         ("platform_inferred_patch", "3", "1", "", "2"))
        report = json.loads(self.export("json"))
        self.assertEqual(report["queue"][int(patch["queue_position"]) - 1]["id"], patch["action_id"])
        for fmt in ("brief", "text", "markdown"):
            body = self.export(fmt)
            self.assertIn("Largest grouped patches on platform-inferred workloads", body)
            self.assertIn("Verify the running digest", body)
            self.assertIn("3 findings across 1 asset", body)
            self.assertNotIn("findings removed", body.lower())
        receipt = cli(*self.args, *GATE, check=False)
        self.assertEqual(receipt.returncode, 3)
        self.assertIn("observed_live_findings=0; inferred_only_live_findings=3", receipt.stdout)
        for workload in (dict(self.inferred, deployed=False), dict(self.inferred, observed_at=STALE),
                         dict(self.inferred, observed_at=(AS_OF + timedelta(hours=1)).isoformat())):
            with self.subTest(workload=workload):
                self.data(findings, [workload])
                self.assertEqual([row["row_type"] for row in self.summary()], ["scope"])

    def test_observed_preference_and_private_markdown_owner_target_filters(self):
        other_image = f"second-example@sha256:{'b' * 64}"
        direct = target(other_image, "running", kind=ECR, owner="team-b", change_target="team-b/build")
        self.data([finding(i, self.image, kind=ECR, package="likely-patch") for i in (1, 2, 3)] + [
            finding(i, other_image, kind=ECR, package="observed-patch") for i in (4, 5)
        ], [self.inferred, direct])
        observed = [r for r in self.summary() if r["row_type"] != "scope"]
        self.assertEqual([(r["row_type"], r["package"], r["findings"]) for r in observed],
                         [("observed_patch", "observed-patch", "2")])
        self.assertEqual(cli(*self.args, "--format", "markdown", check=False).returncode, 2)
        for option in (("--handoff-owner", "team-a"), ("--handoff-target", "team-a/build")):
            md = self.export("markdown", *option)
            summary, detail = md.split("\n## ", 1)
            self.assertIn("| Scope | Assets |", summary)
            self.assertIn(f"| ECR / {REGION} / {REPO} | 1 | 0 / 1 | 0 | ? |", summary)
            self.assertIn("| likely-patch | 1.2.4 | 3 findings across 1 asset | 1 |", summary)
            self.assertIn("Platform-inferred workload: possible", detail)
            for exclusive in ("second-example", "observed-patch", "team-b", ACCOUNT):
                self.assertNotIn(exclusive, md)
            fallback = [r for r in self.summary(*option) if r["row_type"] != "scope"]
            self.assertEqual([(r["row_type"], r["package"]) for r in fallback],
                             [("platform_inferred_patch", "likely-patch")])
        empty = self.export("markdown", "--handoff-owner", "missing")
        self.assertNotIn("Impact in ranked inputs", empty)
        self.assertIn("No proposed changes match this handoff filter", empty)

    def test_markdown_package_labels_remain_literal(self):
        untrusted = "[test](https://example.invalid)|<b>&" + chr(96) + "\n## extra"
        direct = dict(self.inferred, running_digest=AMD)
        self.data([finding(i, self.image, kind=ECR, package=untrusted) for i in (1, 2)], [direct])
        md = self.export("markdown")
        summary, detail = md.split("\n## ", 1)
        row, = [line for line in summary.splitlines() if "example.invalid" in line]
        self.assertNotIn("[test](", row)
        self.assertNotIn("<b>", row)
        self.assertIn("&#124;", row)
        self.assertEqual(row.count("|"), 5)
        self.assertIn("example.invalid", detail)
        self.assertNotIn("\n## extra", md)
