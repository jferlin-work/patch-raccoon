"""Private handoffs for fictional services sharing an image with positive usage."""

import csv
from datetime import timedelta
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, AS_OF, ECR, REGION, STALE, T, WEB, cve, finding, target


ROOT = Path(__file__).resolve().parents[1]
ASSET = {"kind": ECR, "id": WEB, "account": ACCOUNT, "region": REGION}


def handoffs(workloads, digest_map=None):
    with TemporaryDirectory() as directory:
        root = Path(directory)

        def write(name, value):
            path = root / name
            path.write_text(json.dumps(value), encoding="utf-8")
            return str(path)

        scan = finding(1, WEB, kind=ECR, fixed=None, image_count=2)
        args = [sys.executable, "-S", "-m", "patchqueue", "--as-of", AS_OF.isoformat(),
                "--findings", write("findings.json", {"findings": [scan]}),
                "--kev", write("kev.json", {"dateReleased": T, "vulnerabilities": [{"cveID": cve(1)}]})]
        if workloads is not None:
            args.extend(["--workloads", write("workloads.json", {"workloads": workloads})])
        if digest_map is not None:
            args.extend(["--digest-map", write("digest-map.json", digest_map)])

        def render(format_):
            output = root / format_
            subprocess.run([*args, "--format", format_, "--output", str(output)], cwd=ROOT,
                           check=True, capture_output=True, text=True, timeout=10)
            return output.read_text(encoding="utf-8")

        return (json.loads(render("json"))["queue"], list(csv.DictReader(StringIO(render("csv-detail")))),
                render("markdown").split("\n## ")[1:])


class WorkloadHandoffTests(unittest.TestCase):
    def test_two_services_share_image_and_owner_but_have_distinct_mitigations(self):
        services = {"fictional-amber", "fictional-blue"}
        groups, rows, sections = handoffs([
            target(WEB, service, kind=ECR, exposure="public") for service in sorted(services)
        ])
        self.assertEqual(len(groups), 2)
        self.assertEqual({g["evidence"][0]["workload"] for g in groups}, services)
        self.assertEqual(len({g["id"] for g in groups}), 2)
        for group, row, section in zip(groups, rows, sections, strict=True):
            evidence, = group["evidence"]
            service = evidence["workload"]
            self.assertTrue(evidence["workload_live_confirmed"])
            self.assertEqual((row["priority"], row["action"], row["owner"], row["action_id"]),
                             ("P0_NOW", "MITIGATE", "platform", group["id"]))
            self.assertEqual(json.loads(row["workload_scope"]), [
                {"asset": ASSET, "workload": service, "status": "confirmed", "verification": None},
            ])
            self.assertIn(f"    Action ID: {group['id']}\n", section)
            self.assertIn(f"    Confirmed workload: {service}\n", section)
            self.assertNotIn((services - {service}).pop(), section)
            self.assert_scoped_asset(section)

    def assert_scoped_asset(self, section):
        asset, = [line.removeprefix("    Asset: ") for line in section.splitlines()
                  if line.startswith("    Asset: ")]
        self.assertEqual(asset, f"{REGION} / {WEB[:-52]}")

    def test_image_usage_cannot_confirm_a_service(self):
        name = "fictional-unconfirmed"
        service = target(WEB, name, kind=ECR, exposure="public")
        future = (AS_OF + timedelta(hours=2)).isoformat()
        cases = [
            ("inventory_missing", None), ("inventory_missing", [dict(service, region="us-west-2")]),
            ("inventory_missing", [dict(service, account="222222222222")]),
            ("inventory_stale", [dict(service, observed_at=STALE)]),
            ("inventory_future", [dict(service, observed_at=future)]),
            ("deployment_inactive", [dict(service, deployed=False)]),
            ("deployment_unknown", [dict(service, deployed=None)]),
        ]
        guidance = {}
        for status, workloads in cases:
            with self.subTest(status=status, workloads=workloads):
                (group,), (row,), (section,) = handoffs(workloads)
                evidence, = group["evidence"]
                self.assertTrue(evidence["asset_live_positive"])
                self.assertFalse(evidence["workload_live_confirmed"])
                record, = json.loads(row["workload_scope"])
                self.assertEqual((record["status"], record["asset"], record["workload"]),
                                 (status, ASSET, None))
                next_check = record["verification"]
                self.assertTrue(next_check)
                self.assertIn(f"    Workload unconfirmed: {next_check}", section)
                self.assertNotIn("Confirmed workload:", section)
                self.assertNotIn(name, section)
                self.assert_scoped_asset(section)
                guidance[status] = next_check
        self.assertEqual(len(set(guidance.values())), 5)

    def test_platform_match_qualifies_the_inferred_child(self):
        repo, child = WEB.split("@")
        index = "sha256:" + "c" * 64
        platform = {"os": "linux", "architecture": "amd64"}
        workload = dict(target(f"{repo}@{index}", "fictional-mapped", kind=ECR), platform=platform)
        mapping = {"format": "patch-raccoon/digest-map/v1", "images": [{
            "account": ACCOUNT, "region": REGION, "repository": repo, "index_digest": index,
            "observed_at": T, "manifests": [{"digest": child, "platform": platform,
                                            "mediaType": "application/vnd.oci.image.manifest.v1+json"}],
        }]}
        (group,), (row,), (section,) = handoffs([workload], mapping)
        self.assertEqual(group["evidence"][0]["image_identity_basis"], "platform_child")
        record, = json.loads(row["workload_scope"])
        self.assertEqual((record["status"], record["workload"], record["asset"]),
                         ("confirmed", workload["workload"], ASSET))
        self.assertIn("digest", record["verification"].lower())
        self.assertIn(record["verification"], section)
        self.assertIn("    Platform-inferred workload: fictional-mapped", section)
        self.assert_scoped_asset(section)
