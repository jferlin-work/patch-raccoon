"""Verify base layer evidence without collapsing the ordinary package queue."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, ARCHIVE, ECR, REGION, T, WEB, finding, target
from patchqueue.__main__ import main


LAYER = "sha256:" + "c" * 64
BASE = "sha256:" + "e" * 64


def observed(number, image, **kwargs):
    row = finding(number, image, kind=ECR, **kwargs)
    row["resources"][0]["details"]["awsEcrContainerImage"]["registry"] = ACCOUNT
    row["packageVulnerabilityDetails"]["vulnerablePackages"][0]["sourceLayerHash"] = LAYER
    return row


def binding(image, **kwargs):
    repo, platform = image.split("@")
    return dict({"account": ACCOUNT, "region": REGION, "repository": repo, "platform_digest": platform,
                 "source_layer_hash": LAYER, "base_owner": "build-team", "base_target": "demo/base-linux",
                 "base_manifest_digest": BASE}, **kwargs)


class LayerTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def run_cli(self, findings, bindings=None, workloads=None, format_="json"):
        def write(name, data):
            path = self.root / name
            path.write_text(json.dumps(data), encoding="utf-8")
            return str(path)

        args = ["--findings", write("scan.json", {"findings": findings}), "--as-of", T, "--format", format_]
        if bindings is not None:
            args += ["--base-lineage", write("lineage.json", {
                "format": "patch-raccoon/base-lineage/v1", "bindings": bindings,
            })]
        if workloads is not None:
            args += ["--workloads", write("workloads.json", {"workloads": workloads})]
        with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()):
            self.assertEqual(main(args), 0)
        return json.loads(output.getvalue())

    def test_shared_layer_is_a_diagnostic_until_both_images_are_bound(self):
        findings = [observed(1, WEB), observed(2, ARCHIVE)]
        inventory = [target(WEB, name, kind=ECR) for name in ("service-a", "service-b")]
        raw = self.run_cli(findings, workloads=inventory)
        layer, = raw["base_layers"]["layers"]
        self.assertEqual(layer, {"source_layer_hash": LAYER, "package_observations": 2,
                                 "distinct_findings": 2, "platform_images": 2})
        self.assertFalse(raw["base_layers"]["rebuild_recommendations"])
        bound = self.run_cli(findings, [binding(WEB), binding(ARCHIVE)], inventory)
        self.assertEqual(bound["queue"], raw["queue"])
        action, = bound["base_layers"]["rebuild_recommendations"]
        self.assertEqual((action["action"], action["base_owner"], action["base_target"], action["platform_images"]),
                         ("REBUILD_BASE", "build-team", "demo/base-linux", 2))
        self.assertEqual({c["asset"]["id"] for c in action["components"]}, {WEB, ARCHIVE})
        self.assertEqual(len(action["components"]), 2)
        metrics = self.run_cli(findings, [binding(WEB), binding(ARCHIVE)], inventory, "metrics-jsonl")
        self.assertEqual(metrics, self.run_cli(findings, workloads=inventory, format_="metrics-jsonl"))

    def test_shared_layer_between_independent_builds_stays_separate(self):
        findings = [observed(1, WEB), observed(2, ARCHIVE)]
        for override in ({"base_owner": "other-team"}, {"base_target": "other/build"},
                         {"base_manifest_digest": "sha256:" + "f" * 64}):
            with self.subTest(override=override):
                layers = self.run_cli(findings, [binding(WEB), binding(ARCHIVE, **override)])["base_layers"]
                self.assertEqual([r["platform_images"] for r in layers["rebuild_recommendations"]], [1, 1])

    def test_only_matching_fixable_component_enters_rebuild(self):
        row = observed(1, WEB)
        packages = row["packageVulnerabilityDetails"]["vulnerablePackages"]
        row["fixAvailable"] = "PARTIAL"
        packages.extend([{**packages[0], "name": "no-fix", "fixedInVersion": "NotAvailable"},
                         {**packages[0], "name": "unknown-arch", "arch": "unknown"},
                         {**packages[0], "name": "language", "packageManager": "PIP"}])
        report = self.run_cli([row], [binding(WEB)])
        self.assertEqual({g["package"] for g in report["queue"]}, {"demo-lib", "no-fix", "unknown-arch", "language"})
        layers = report["base_layers"]
        self.assertEqual(layers["os_package_observations"], 3)
        action, = layers["rebuild_recommendations"]
        self.assertEqual([c["package"] for c in action["components"]], ["demo-lib"])

    def test_scope_missing_hash_and_unbound_images(self):
        for wrong in ({"account": "000000000002"}, {"region": "test-west-2"}, {"repository": "alt"},
                      {"platform_digest": "sha256:" + "d" * 64}, {"source_layer_hash": "sha256:" + "a" * 64}):
            with self.subTest(wrong=wrong):
                layers = self.run_cli([observed(1, WEB)], [binding(WEB, **wrong)])["base_layers"]
                self.assertFalse(layers["rebuild_recommendations"])
                self.assertEqual(layers["unmatched_bindings"], 1)
        missing = observed(1, WEB)
        del missing["resources"][0]["details"]["awsEcrContainerImage"]["imageHash"]
        conflict = observed(2, WEB)
        conflict["resources"][0]["details"]["awsEcrContainerImage"]["registry"] = "000000000002"
        malformed = observed(3, WEB)
        malformed["packageVulnerabilityDetails"]["vulnerablePackages"][0]["sourceLayerHash"] = "invalid"
        layers = self.run_cli([missing, conflict, malformed], [binding(WEB)])["base_layers"]
        self.assertFalse(layers["rebuild_recommendations"])
        self.assertEqual(layers["with_layer_but_unbound_image"], 2)
        self.assertEqual(layers["without_valid_source_layer"], 1)

    def test_conflicting_binding_and_unknown_owner_are_input_errors(self):
        for rows in ([binding(WEB), binding(WEB, base_target="other")], [binding(WEB, base_owner="unknown")],
                     [binding(WEB, base_manifest_digest="latest")]):
            with self.subTest(rows=rows), self.assertRaises(SystemExit) as error:
                self.run_cli([observed(1, WEB)], rows)
            self.assertEqual(error.exception.code, 2)
