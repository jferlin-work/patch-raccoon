"""Exercise Inspector language labels through the offline CLI using fictional findings."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from make_demo import ARCHIVE, ECR, T, WEB, cve, finding, target


ROOT = Path(__file__).resolve().parents[1]
PIN = "/demo/requirements.txt"
METADATA = "site-packages/moon_pin-2.dist-info/METADATA"
MIXED_MANAGERS = (
    ("PYTHON", "PIP", PIN), ("PYTHON", "PYTHONPKG", PIN),
    ("GO", "GOMOD", "/demo/go.mod"), ("GO", "GOBINARY", "/demo/go.mod"),
)


def observation(number, manager, path, image=WEB, *, version="1.2.3", fixed="3.0"):
    return finding(number, image, kind=ECR, manager=manager, path=path, arch=None,
                   package="moon-pin", advisory=cve(81), version=version, fixed=fixed)


def run_cli(findings, format_="json"):
    with TemporaryDirectory() as directory:
        scan = Path(directory) / "findings.json"
        scan.write_text(json.dumps({"findings": findings}), encoding="utf-8")
        inventory = Path(directory) / "inventory.json"
        inventory.write_text(json.dumps({"workloads": [
            target(image, "demo-worker", kind=ECR, change_target="demo/recipe")
            for image in (WEB, ARCHIVE)
        ]}), encoding="utf-8")
        output = subprocess.check_output(
            [sys.executable, "-S", "-m", "patchqueue", "--findings", str(scan),
             "--workloads", str(inventory), "--as-of", T, "--format", format_],
            cwd=ROOT, text=True, timeout=10,
        )
    return json.loads(output)


class InspectorManagerAliasTests(unittest.TestCase):
    def test_python_pins_and_installed_copies(self):
        findings = [observation(1, "PYTHON", PIN), observation(2, "PYTHON", PIN, ARCHIVE),
                    observation(3, "PYTHON", "/demo/first/" + METADATA, version="2"),
                    observation(4, "PYTHON", "/demo/second/" + METADATA, version="2"),
                    observation(5, "PIP", "/demo/third/" + METADATA, version="2")]
        excluded = observation(6, "PYTHON", PIN)
        excluded["type"] = "CODE_VULNERABILITY"
        findings.append(excluded)
        report = run_cli(findings)
        self.assertEqual(report["diagnostics"]["excluded_code_vulnerability"], 1)
        self.assertEqual(report["package_evidence_counts"], {
            "declared_manifest": 2, "installed": 3, "binary": 0, "os_database": 0, "unknown": 0,
        })
        groups = report["queue"]
        self.assertEqual(len(groups), 4)
        pin, = [g for g in groups if g["evidence_kind"] == "declared_manifest"]
        self.assertEqual((pin["assets"], pin["findings"], pin["change_target"]), (2, 2, "demo/recipe"))
        for member in pin["evidence"]:
            self.assertEqual((member["manager"], member["declared_version"], member["installed_version"]),
                             ("PYTHON", "1.2.3", None))
            self.assertFalse(member["package_runtime_observed"])
        copies = [g for g in groups if g["evidence_kind"] == "installed"]
        self.assertEqual(len(copies), 3)
        members = [g["evidence"][0] for g in copies]
        self.assertEqual({(e["path"], e["manager"], e["installed_version"]) for e in members},
                         {("/demo/first/" + METADATA, "PYTHON", "2"), ("/demo/second/" + METADATA, "PYTHON", "2"),
                          ("/demo/third/" + METADATA, "PIP", "2")})
        self.assertTrue(all("declared_installed_versions_differ" in e["diagnostic_codes"] for e in members))
        metrics = run_cli(findings, "metrics-jsonl")
        self.assertEqual((metrics["schema"], metrics["findings_ranked"], metrics["actions_total"]),
                         ("patch-raccoon.metrics.v1", 5, 4))
        for private in ("moon-pin", PIN, cve(81), WEB, "demo/recipe", "PYTHON", findings[0]["findingArn"]):
            self.assertNotIn(private, json.dumps(metrics))

    def test_unproven_python_go_and_generic_copies_stay_local(self):
        for manager, path in (("PYTHON", None), ("PYTHON", "/demo/" + METADATA),
                              ("PYTHON", "/demo/site-packages/other-1.2.3.dist-info/METADATA"),
                              ("GO", "/demo/bin/moon-tool"), ("GO", PIN), ("GO", "/demo/go.mod.backup"),
                              ("GENERIC", "/demo/bin/moon-tool"), ("GENERIC", PIN), ("NEXT_MANAGER", PIN)):
            with self.subTest(manager=manager, path=path):
                groups = run_cli([observation(i, manager, path, image)
                                  for i, image in enumerate((WEB, ARCHIVE), 1)])["queue"]
                self.assertEqual(len(groups), 2)
                for group in groups:
                    member, = group["evidence"]
                    self.assertEqual((member["manager"], member["evidence_kind"], member["installed_version"],
                                      group["change_target"]), (manager, "unknown", None, None))

    def test_go_manifests_and_documented_binary_manager(self):
        for manager, path, expected in (("GO", "/demo/go.mod", "declared_manifest"),
                                        ("GO", "/demo/go.sum", "declared_manifest"),
                                        ("GOMOD", "/demo/go.mod", "declared_manifest"),
                                        ("GOBINARY", "/demo/bin/moon-tool", "binary")):
            with self.subTest(manager=manager, path=path):
                group, = run_cli([observation(i, manager, path, image)
                                  for i, image in enumerate((WEB, ARCHIVE), 1)])["queue"]
                self.assertEqual((group["evidence_kind"], group["assets"], group["change_target"]),
                                 (expected, 2, "demo/recipe"))
                self.assertTrue(all(e["manager"] == manager for e in group["evidence"]))

    def test_unrelated_broad_label_preserves_documented_action_ids(self):
        legacy = [observation(1, "PIP", PIN), observation(2, "PYTHONPKG", PIN, ARCHIVE)]
        standalone = {row["findingArn"]: run_cli([row])["queue"][0]["id"] for row in legacy}
        self.assertEqual(len(set(standalone.values())), 2)
        for rows in (legacy, [*legacy, observation(3, "PYTHON", "/demo/other/requirements.txt")]):
            groups = run_cli(rows)["queue"]
            self.assertEqual({e["finding_ref"]: g["id"] for g in groups for e in g["evidence"]
                              if e["finding_ref"] in standalone}, standalone)

    def test_mixed_manager_labels_share_a_pin(self):
        for broad, specific, path in MIXED_MANAGERS:
            with self.subTest(manager=specific):
                group, = run_cli([observation(1, broad, path), observation(2, specific, path, ARCHIVE)])["queue"]
                self.assertEqual((group["action"], group["assets"], group["evidence_kind"]),
                                 ("PATCH", 2, "declared_manifest"))
                self.assertEqual({e["manager"] for e in group["evidence"]}, {broad, specific})

    def test_aliases_in_one_finding_keep_stable_evidence_order(self):
        row = observation(1, "PYTHON", PIN)
        packages = row["packageVulnerabilityDetails"]["vulnerablePackages"]
        packages.append(dict(packages[0], packageManager="PIP"))
        group, = run_cli([row])["queue"]
        packages.reverse()
        self.assertEqual(run_cli([row])["queue"], [group])
        self.assertEqual([member["manager"] for member in group["evidence"]], ["PIP", "PYTHON"])

    def test_mixed_manager_labels_preserve_disputed_claims(self):
        for broad, specific, path in MIXED_MANAGERS:
            with self.subTest(manager=specific):
                rows = [observation(1, broad, path, fixed="3.0"),
                        observation(2, specific, path, fixed="NotAvailable")]
                groups = run_cli(rows)["queue"]
                self.assertEqual(groups, run_cli(rows[::-1])["queue"])
                group, = groups
                self.assertEqual((group["action"], group["fixed_version"], group["findings"]),
                                 ("VERIFY_FIX", None, 2))
                self.assertEqual({(e["manager"], e["finding_ref"], e["fix_observation"]["reported_fixed_version"])
                                  for e in group["evidence"]},
                                 {(broad, rows[0]["findingArn"], "3.0"), (specific, rows[1]["findingArn"], None)})
