"""Shared unbound scan evidence is advisory and cannot supply a base build."""

import unittest

from make_demo import ARCHIVE, WEB
import test_layers as layer_fixtures


class UnboundSharedLayerTests(unittest.TestCase):
    def setUp(self):
        self.cli = layer_fixtures.LayerTest()
        self.cli.setUp()
        self.addCleanup(self.cli.doCleanups)

    def test_counts_two_exact_unbound_images_without_collapsing_actions(self):
        observed = layer_fixtures.observed
        third = "demo/unique@sha256:" + "b" * 64
        third_row = observed(3, third)
        third_row["packageVulnerabilityDetails"]["vulnerablePackages"][0]["sourceLayerHash"] = "sha256:" + "d" * 64
        findings = [observed(1, WEB), observed(2, ARCHIVE), third_row]
        raw = self.cli.run_cli(findings)
        advisory, = raw["base_layers"]["unbound_shared_layers"]
        self.assertEqual(advisory["source_layer_hash"], layer_fixtures.LAYER)
        self.assertEqual((advisory["platform_images"], advisory["distinct_findings"]), (2, 2))
        self.assertEqual({image["asset"]["id"] for image in advisory["images"]}, {WEB, ARCHIVE})
        self.assertNotIn("action", advisory)
        self.assertEqual(raw["base_layers"]["rebuild_recommendations"], [])
        with_binding = self.cli.run_cli(findings, [layer_fixtures.binding(WEB)])
        self.assertEqual(with_binding["base_layers"]["unbound_shared_layers"], [])
        self.assertEqual(with_binding["queue"], raw["queue"])

    def test_ambiguous_path_and_duplicate_image_do_not_satisfy_threshold(self):
        observed = layer_fixtures.observed
        findings = [observed(1, WEB), observed(2, WEB), observed(3, ARCHIVE, path="pkg:unknown")]
        result = self.cli.run_cli(findings)["base_layers"]
        self.assertEqual(result["unbound_shared_layers"], [])
        self.assertEqual(result["layers"][0]["platform_images"], 2)
