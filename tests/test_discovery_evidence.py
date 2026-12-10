"""Exercise discovery and runtime evidence through the public CLI with synthetic inputs."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ECR, HOST_1, STALE, T, WEB, cve, finding, target
from patchqueue.__main__ import main


class DiscoveryEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return str(path)

    def run_cli(self, document, *args):
        path = self.write("findings.json", document)
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--as-of", T, "--findings", path, *args]), 0)
        return output.getvalue()

    def test_copied_declaration_and_installed_version_on_same_live_image(self):
        kwargs = dict(kind=ECR, severity="CRITICAL", image_count=2, manager="PIP", arch=None,
                      advisory=cve(1), fixed="3.0")
        declared = finding(1, WEB, version="1.0", path="/srv/requirements.txt", **kwargs)
        installed = finding(2, WEB, version="2.0", path="/opt/lib/python3.12/site-packages/demo_lib-2.0.dist-info/METADATA",
                            **kwargs)
        document = {"findings": [declared, installed]}
        inventory = self.write("workloads.json", {"workloads": [
            target(WEB, name, kind=ECR, exposure="public", change_target="demo/build")
            for name in ("synthetic-worker", "synthetic-web")
        ]})
        report = json.loads(self.run_cli(document, "--workloads", inventory))
        self.assertEqual(report["package_evidence_counts"], {
            "declared_manifest": 1, "installed": 1, "unknown": 0, "os_database": 0, "binary": 0,
        })
        self.assertEqual(report["diagnostics"]["evidence_rows"], 4)
        code = "declared_installed_versions_differ"
        self.assertEqual(report["package_diagnostics"][code]["package_observations"], 2)
        self.assertTrue(all(code in e["diagnostic_codes"] for g in report["queue"] for e in g["evidence"]))
        summary = self.run_cli(document, "--workloads", inventory, "--format", "text")
        self.assertIn("declared_manifest=1", summary)
        self.assertIn("installed=1", summary)
        groups = {g["evidence_kind"]: g for g in report["queue"]}
        self.assertEqual(len(report["queue"]), 2)
        for kind, expected in (("declared_manifest", ("1.0", None, "1.0", "P2_VERIFY")),
                               ("installed", ("2.0", "2.0", None, "P1_NEXT"))):
            group = groups[kind]
            self.assertEqual(group["action"], "PATCH")
            for row in group["evidence"]:
                self.assertEqual(row["evidence_kind"], kind)
                self.assertEqual((row["reported_version"], row["installed_version"],
                                  row["declared_version"], row["priority"]), expected)
                self.assertTrue(row["workload_live_confirmed"])
                self.assertFalse(row["package_runtime_observed"])
                if kind == "declared_manifest":
                    self.assertIn("declaration_needs_verification", row["reasons"])

        kev = self.write("kev.json", {"dateReleased": T, "vulnerabilities": [{"cveID": cve(1)}]})
        report = json.loads(self.run_cli(document, "--workloads", inventory, "--kev", kev))
        self.assertEqual({g["evidence_kind"]: g["priority"] for g in report["queue"]},
                         {"declared_manifest": "P1_NEXT", "installed": "P0_NOW"})

    def test_declared_installed_comparison_requires_same_scoped_asset(self):
        opts = {"kind": ECR, "manager": "PIP", "arch": None}
        declared = finding(1, WEB, version="1", path="/app/requirements.txt", **opts)
        installed = finding(2, WEB, version="2", path="/lib/site-packages/demo_lib-2.dist-info/METADATA", **opts)
        installed["awsAccountId"] = "222222222222"
        installed["findingArn"] = installed["findingArn"].replace("111111111111", "222222222222")
        report = json.loads(self.run_cli({"findings": [declared, installed]}))
        self.assertEqual(report["package_diagnostics"], {})

    def test_package_location_changes_next_check_without_suppressing_findings(self):
        rows = [finding(i, WEB, kind=ECR, manager="NPM", arch=None, package="tar", path=path)
                for i, path in enumerate((
                    "/usr/lib/node_modules/npm/node_modules/tar/package.json",
                    "/app/node_modules/tar/package.json",
                    "/app/node_modules/npm/node_modules/another/package.json",
                ), start=1)]
        rows.extend([finding(4, WEB, kind=ECR, package="linux-libc-dev", path="/var/lib/dpkg/status"),
                     finding(5, HOST_1, package="linux-libc-dev", path="/var/lib/dpkg/status")])
        result = json.loads(self.run_cli({"findings": rows}))
        self.assertEqual(result["diagnostics"]["distinct_findings_ranked"], 5)
        codes = {row["advisory"]: row.get("diagnostic_codes", []) for group in result["queue"]
                 for row in group["evidence"]}
        self.assertEqual(codes, {cve(1): ["dependency_bundled_in_npm"], cve(2): [], cve(3): [],
                                 cve(4): ["image_kernel_package_scope"], cve(5): []})

    def test_ec2_requires_fresh_package_process_evidence(self):
        common = dict(manager="OS", path="/var/lib/dpkg/status", reachable="REACHABLE",
                      reason="PROCESS_OBSERVED_IN_EC2_RUNTIME")
        observed = finding(1, HOST_1, **common)
        stale = finding(2, HOST_1, **common)
        stale["lastObservedAt"] = STALE
        declaration = finding(3, HOST_1, manager="PIP", path="/app/requirements.txt",
                              reachable="REACHABLE", reason="PROCESS_OBSERVED_IN_EC2_RUNTIME")
        unknown = finding(4, HOST_1, manager="OTHER", path="/opt/tools/helm")
        report = json.loads(self.run_cli({"findings": [observed, stale, declaration, unknown]}))
        rows = {row["advisory"]: row for group in report["queue"] for row in group["evidence"]}
        self.assertEqual([(rows[cve(i)]["evidence_kind"], rows[cve(i)]["package_runtime_observed"])
                          for i in range(1, 5)],
                         [("os_database", True), ("os_database", False),
                          ("declared_manifest", False), ("unknown", False)])
        self.assertIsNone(rows[cve(4)]["installed_version"])

    def test_portable_explicit_kind_separates_otherwise_identical_groups(self):
        pkg = {"name": "example-tool", "manager": "generic", "path": "/srv/sample",
               "fixed_version": "2"}
        row = {"asset": {"resource_type": "APPLICATION", "resource_id": "sample-app"},
               "severity": "HIGH", "advisory": cve(1)}
        packages = [
            {**pkg, "reported_version": "1", "evidence_kind": "declared_manifest"},
            {**pkg, "reported_version": "1", "evidence_kind": "binary"},
            {**pkg, "installed_version": "1"},
        ]
        doc = {"format": "patch-raccoon/v1", "source": "sample", "findings": [
            {**row, "id": str(i), "package": p} for i, p in enumerate(packages)
        ]}
        report = json.loads(self.run_cli(doc))
        self.assertCountEqual([g["evidence_kind"] for g in report["queue"]],
                              ["declared_manifest", "binary", "unknown"])
        for group in report["queue"]:
            member, = group["evidence"]
            self.assertEqual(member["reported_version"], "1")
            self.assertIsNone(member["installed_version"])

        for extra in ({"installed_version": "9"}, {"evidence_kind": "probably installed"}):
            with self.subTest(extra=extra), self.assertRaises(SystemExit) as error:
                self.run_cli({**doc, "findings": [
                    {**doc["findings"][0], "package": {**packages[0], **extra}}
                ]})
            self.assertEqual(error.exception.code, 2)

    def test_trivy_kind_follows_the_artifact_that_supplied_the_version(self):
        cases = [
            ("gobinary", "usr/local/bin/sample", None, "binary"),
            ("pip", "srv/requirements.txt", None, "declared_manifest"),
            ("pip", "srv/requirements.txt", "lib/site-packages/sample-1.dist-info/METADATA", "installed"),
            ("pip", "srv/requirements.txt", "lib/site-packages/other-1.dist-info/METADATA", "unknown"),
            ("pip", "srv/requirements.txt", "lib/site-packages/sample-2.dist-info/METADATA", "unknown"),
            ("pip", "srv/requirements.txt", "unpacked/sample-1.dist-info/METADATA", "unknown"),
            ("node-pkg", "Node.js", "app/node_modules/sample/package.json", "installed"),
            ("node-pkg", "Node.js", "app/node_modules/other/package.json", "unknown"),
            ("node-pkg", "Node.js", "app/node_modules/@group/sample/package.json", "unknown"),
            ("other", "opt/tools/helm", None, "unknown"),
        ]
        results = []
        for i, (manager, name, pkg_path, _) in enumerate(cases):
            vuln = {"VulnerabilityID": cve(i), "Severity": "HIGH", "PkgName": "sample",
                    "InstalledVersion": "1", "FixedVersion": "2"}
            if pkg_path:
                vuln["PkgPath"] = pkg_path
            results.append({"Target": name, "Type": manager, "Vulnerabilities": [vuln]})
        doc = {"SchemaVersion": 2, "ArtifactType": "filesystem", "Results": results}
        report = json.loads(self.run_cli(doc))
        kinds = {r["advisory"]: r["evidence_kind"] for g in report["queue"] for r in g["evidence"]}
        self.assertEqual(kinds, {cve(i): case[-1] for i, case in enumerate(cases)})

        sbom = json.loads(self.run_cli({**doc, "ArtifactType": "cyclonedx"}))
        self.assertEqual(sbom["package_evidence_counts"]["unknown"], len(cases))

    def test_metrics_v1_never_exports_discovery_details(self):
        row = finding(1, WEB, kind=ECR, package="sample-private-marker", path="/srv/requirements.txt",
                      manager="PIP", version="sample-private-version")
        metrics = json.loads(self.run_cli({"findings": [row]}, "--format", "metrics-jsonl"))
        self.assertEqual(metrics["schema"], "patch-raccoon.metrics.v1")
        self.assertEqual(set(metrics), {
            "schema", "as_of", "findings_ranked", "actions_total", "actions_by_priority",
            "actions_by_type", "urgent_findings_outside_severity_top", "comparison_size",
            "evidence_without_fresh_context", "evidence_without_owner", "evidence_without_epss",
        })
        serialized = json.dumps(metrics)
        for value in ("sample-private", "requirements.txt", "declared_manifest", WEB):
            self.assertNotIn(value, serialized)
