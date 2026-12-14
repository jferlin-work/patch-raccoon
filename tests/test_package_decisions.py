"""Regression cases for package scope and per-package Inspector fix hints."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ARCHIVE, ECR, T, WEB, finding, target
from patchqueue.__main__ import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class PackageDecisionsTest(unittest.TestCase):
    def queue(self, findings, workloads=None, *, source=None):
        if workloads is None:
            workloads = [
                target(image, "service", kind=ECR, env="nonprod", change_target="app/build")
                for image in (WEB, ARCHIVE)
            ]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root / "input.json"
            inventory = root / "work.json"
            output = root / "queue.json"
            document = {"findings": findings}
            if source is not None:
                document.update(format="patch-raccoon/v1", source=source)
            inputs.write_text(json.dumps(document), encoding="utf-8")
            inventory.write_text(json.dumps({"workloads": workloads}), encoding="utf-8")
            self.assertEqual(main([
                "--findings", str(inputs), "--workloads", str(inventory), "--as-of", T,
                "--kev", str(EXAMPLES / "kev.json"), "--output", str(output),
            ]), 0)
            return json.loads(output.read_text(encoding="utf-8"))["queue"]

    def test_shared_artifact_fix_can_span_images_without_package_arch(self):
        for manager, path in (("PYTHONPKG", "/app/lib.dist-info/METADATA"),
                              ("PIP", r"C:\app\requirements.txt"), ("PIP", "./app/requirements.txt"),
                              ("GOMOD", "/app/go.mod"), ("GOBINARY", "/bin/sample")):
            with self.subTest(manager=manager):
                rows = [finding(i, image, kind=ECR, manager=manager, arch=None, path=path)
                        for i, image in enumerate((WEB, ARCHIVE), 1)]
                group, = self.queue(rows)
                self.assertEqual((group["action"], group["assets"], group["findings"]),
                                 ("PATCH", 2, 2))
                self.assertEqual({e["arch"] for e in group["evidence"]}, {None})

    def test_architecture_never_merges_independent_language_manifests(self):
        for arch in (None, "X86_64"):
            with self.subTest(arch=arch):
                rows = [
                    finding(i, image, kind=ECR, manager="PIP", arch=arch,
                            path=f"/app/{i}/requirements.txt")
                    for i, image in enumerate((WEB, ARCHIVE), 1)
                ]
                self.assertEqual(len(self.queue(rows)), 2)

    def test_locator_preserves_significant_path_bytes(self):
        rows = [
            finding(i, image, kind=ECR, manager="GOBINARY", arch=None, path=path)
            for i, (image, path) in enumerate(((WEB, "/bin/app"), (ARCHIVE, "/bin/app ")), 1)
        ]
        self.assertEqual(len(self.queue(rows)), 2)

    def test_only_identified_packages_share_an_owner_target(self):
        for manager, arch, path in (
            ("OS", None, "/var/lib/dpkg/status"), ("OS", "UNKNOWN", "/var/lib/dpkg/status"),
            ("PIP", None, None),
            ("GOMOD", "X86_64", None), ("PIP", None, "/"), ("PIP", None, "unknown"),
            ("PIP", None, "https://registry.invalid/app/requirements.txt"),
            ("GOBINARY", "X86_64", "/build/../bin/tool"),
            ("GOMOD", None, r"app\..\go.mod"),
            (None, None, "/app/component"), ("GENERIC", "X86_64", "/app/component"),
        ):
            with self.subTest(manager=manager, arch=arch, path=path):
                rows = [finding(i, image, kind=ECR, manager=manager, arch=arch, path=path)
                        for i, image in enumerate((WEB, ARCHIVE), 1)]
                groups = self.queue(rows)
                self.assertEqual(len(groups), 2)
                self.assertTrue(all(g["change_target"] is None for g in groups))

    def test_generic_grouping_requires_an_explicit_portable_namespace_and_location(self):
        assets = [{"resource_type": "APPLICATION", "resource_id": name}
                  for name in ("sample-a", "sample-b")]
        workloads = [{**asset, "workload": "demo", "observed_at": T,
                      "owner": "sample", "change_target": "sample/build"} for asset in assets]
        for manager, path, expected in (("generic", "/app/library", 1), ("generic", None, 2),
                                        ("generic", "pkg:generic/library@1", 2),
                                        ("generic", "/src/../bin/library", 2),
                                        ("another-manager", "/app/library", 2)):
            with self.subTest(manager=manager, path=path):
                rows = [
                    {"id": "sample-advisory", "asset": asset, "advisory": "example",
                     "severity": "HIGH", "package": {"name": "library", "installed_version": "1",
                                                     "fixed_version": "2", "manager": manager,
                                                     "path": path}}
                    for asset in assets
                ]
                groups = self.queue(rows, workloads, source="sample")
                self.assertEqual(len(groups), expected)
                if expected == 1:
                    self.assertEqual(groups[0]["assets"], 2)
                    other, = self.queue(rows, workloads, source="another-sample")
                    self.assertNotEqual(groups[0]["id"], other["id"])
                    local_one, = self.queue(rows[:1], [], source="sample")
                    local_two, = self.queue(rows[:1], [], source="another-sample")
                    self.assertNotEqual(local_one["id"], local_two["id"])

    def test_portable_shared_target_requires_known_manager_and_architecture(self):
        assets = [{"resource_type": "HOST", "resource_id": name} for name in ("node-a", "node-b")]
        workloads = [{**asset, "workload": "demo", "observed_at": T,
                      "owner": "sample", "change_target": "sample/build"} for asset in assets]
        for manager, arch, expected in (("deb", "amd64", 1), ("deb", "unknown", 2), ("N/A", "amd64", 2)):
            with self.subTest(manager=manager, arch=arch):
                package = {"name": "sample", "reported_version": "1", "fixed_version": "2",
                           "manager": manager, "arch": arch}
                rows = [{"id": asset["resource_id"], "asset": asset, "advisory": "example",
                         "severity": "HIGH", "package": package} for asset in assets]
                groups = self.queue(rows, workloads, source="sample")
                self.assertEqual(len(groups), expected)
                self.assertEqual({g["change_target"] for g in groups}, {"sample/build" if expected == 1 else None})

    def test_partial_siblings_distinguish_unavailable_from_unreported(self):
        for severity, tier in (("HIGH", "P2_VERIFY"), ("LOW", "P3_PLAN")):
            for sentinel in ("NotAvailable", "NOT_AVAILABLE", "not available"):
                with self.subTest(severity=severity, sentinel=sentinel):
                    row = finding(1, WEB, kind=ECR, severity=severity,
                                  package="patchable", fixed="1.2.4+BUILD_01")
                    row["fixAvailable"] = "PARTIAL"
                    row["epss"] = {"score": 0.01}
                    packages = row["packageVulnerabilityDetails"]["vulnerablePackages"]
                    packages.extend([
                        {"name": "unavailable", "version": "1", "fixedInVersion": sentinel},
                        {"name": "unreported", "version": "1"},
                    ])
                    groups = {g["package"]: g for g in self.queue([row])}
                    self.assertEqual({name: (g["action"], g["fixed_version"], g["priority"])
                                      for name, g in groups.items()}, {
                        "patchable": ("PATCH", "1.2.4+BUILD_01", tier),
                        "unavailable": ("MITIGATE", None, tier),
                        "unreported": ("VERIFY_FIX", None, tier),
                    })
                    self.assertIn("package_fix_reported_unavailable",
                                  groups["unavailable"]["evidence"][0]["reasons"])
