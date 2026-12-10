"""Verify base layer evidence without collapsing the ordinary package queue."""

from contextlib import redirect_stderr, redirect_stdout
import csv
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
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

    def run_cli(self, findings, bindings=None, workloads=None, format_="json", *, top=None):
        def write(name, data):
            path = self.root / name
            path.write_text(json.dumps(data), encoding="utf-8")
            return str(path)

        args = ["--findings", write("scan.json", {"findings": findings}), "--as-of", T, "--format", format_]
        if top is not None:
            args += ["--top", str(top)]
        if bindings is not None:
            args += ["--base-lineage", write("lineage.json", {
                "format": "patch-raccoon/base-lineage/v1", "bindings": bindings,
            })]
        if workloads is not None:
            args += ["--workloads", write("workloads.json", {"workloads": workloads})]
        if format_ in {"text", "markdown", "csv-detail"}:
            out = self.root / "handoff"
            subprocess.run([sys.executable, "-S", "-m", "patchqueue", *args, "--output", str(out)],
                           cwd=Path(__file__).resolve().parents[1], check=True, capture_output=True)
            return out.read_text(encoding="utf-8")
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

    def test_handoffs_link_one_build_to_existing_package_actions(self):
        findings = [observed(1, WEB), observed(2, ARCHIVE)]
        services = {WEB: "demo-catalog", ARCHIVE: "demo-archive"}
        inventory = [dict(target(image, name, kind=ECR), deployment_source="ecs_describe_tasks")
                     for image, name in services.items()]
        queue = self.run_cli(findings, workloads=inventory)["queue"]
        ids = [group["id"] for group in queue]
        self.assertEqual(len(ids), 2)
        for bound in (False, True):
            bindings = [binding(WEB), binding(ARCHIVE)] if bound else None
            with self.subTest(bound=bound):
                reader = csv.DictReader(StringIO(self.run_cli(findings, bindings, inventory, format_="csv-detail")))
                self.assertEqual(reader.fieldnames[-2:], ["workload_scope", "base_rebuilds"])
                rows = list(reader)
                self.assertEqual([row["action_id"] for row in rows], ids)
                self.assertEqual([row["action"] for row in rows], ["PATCH", "PATCH"])
                for row in rows:
                    part, = json.loads(row["base_rebuilds"])
                    self.assertEqual([part["asset"]], json.loads(row["assets"]))
                    scope, = json.loads(row["workload_scope"])
                    self.assertEqual((scope["asset"], scope["workload"], scope["status"]),
                                     (part["asset"], services[part["asset"]["id"]], "confirmed"))
                    self.assertIn("replacement digest", " ".join(json.loads(row["verification_steps"])))
                    self.assertEqual(part["source_layer_hash"], LAYER)
                    self.assertEqual(part["rebuild"], {
                        "action": "REBUILD_BASE", "base_target": "demo/base-linux",
                        "base_owner": "build-team", "base_manifest_digest": BASE,
                    } if bound else None)
                for fmt in ("text", "markdown"):
                    handoff = self.run_cli(findings, bindings, inventory, format_=fmt)
                    for index, group in enumerate(queue):
                        start = handoff.index(group["id"])
                        next_start = handoff.index(ids[index + 1]) if index + 1 < len(ids) else len(handoff)
                        section = handoff[start:next_start]
                        image = group["evidence"][0]["asset"]["id"]
                        self.assertIn(image[:-52], section)
                        if fmt == "markdown":
                            self.assertIn(f"Confirmed workload: {services[image]}", section)
                        self.assertIn("REBUILD_BASE demo/base-linux" if bound else "No verified base rebuild", section)
                    self.assertEqual("demo/base-linux" in handoff, bound)
                    self.assertEqual("Check its build lineage" in handoff, not bound)
                top = self.run_cli(findings, bindings, inventory, format_="text", top=1)
                self.assertNotIn(queue[1]["evidence"][0]["asset"]["id"], top)
                metrics = self.run_cli(findings, bindings, inventory, format_="metrics-jsonl")
                self.assertEqual(metrics["actions_total"], 2)
                for private in ("demo/base-linux", "build-team", BASE, LAYER, WEB, ARCHIVE, *services.values(), *ids):
                    self.assertNotIn(private, json.dumps(metrics))

    def test_grouped_patch_keeps_uncovered_components_visible(self):
        findings = [observed(1, WEB), observed(2, ARCHIVE)]
        workloads = [target(image, "example-service", kind=ECR, change_target="example/build")
                     for image in (WEB, ARCHIVE)]
        row, = csv.DictReader(StringIO(self.run_cli(findings, [binding(WEB)], workloads, "csv-detail")))
        parts = {part["asset"]["id"]: part for part in json.loads(row["base_rebuilds"])}
        self.assertEqual(parts[WEB]["rebuild"]["base_target"], "demo/base-linux")
        self.assertIsNone(parts[ARCHIVE]["rebuild"])
        self.assertEqual(json.loads(row["workload_scope"])[0]["status"], "confirmed")
        for fmt in ("text", "markdown"):
            lines = self.run_cli(findings, [binding(WEB)], workloads, fmt).splitlines()
            self.assertTrue(any("REBUILD_BASE demo/base-linux" in line and WEB[:-52] in line for line in lines))
            self.assertTrue(any("No verified base rebuild" in line and ARCHIVE[:-52] in line for line in lines))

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
        entries = {r["package"]: json.loads(r["base_rebuilds"])
                   for r in csv.DictReader(StringIO(self.run_cli([row], [binding(WEB)], format_="csv-detail")))}
        self.assertEqual(entries["demo-lib"][0]["rebuild"]["base_target"], "demo/base-linux")
        self.assertIsNone(entries["unknown-arch"][0]["rebuild"])
        self.assertIsNone(entries["no-fix"][0]["rebuild"])
        self.assertEqual(entries["language"], [])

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
