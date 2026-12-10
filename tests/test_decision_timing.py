"""CLI regressions for omission of decision-changing evidence."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import HOST_1, T, cve, finding
from patchqueue.__main__ import main


class DecisionTimingTests(unittest.TestCase):
    def run_case(self, *, package=None, workload=None, score=0.20, severity="MEDIUM", kev=False):
        asset = {"resource_type": "APPLICATION", "resource_id": "sample-app"}
        inventory = {**asset, "workload": "synthetic", "owner": "test", "observed_at": T,
                     "deployed": True, "environment": "nonprod", "exposure": "private",
                     "privileged": False, "criticality": "standard", **(workload or {})}
        pkg = {"name": "sample", "reported_version": "1", "fixed_version": "2",
               "manager": "pypi", **(package or {})}
        finding = {"id": "sample", "asset": asset, "advisory": cve(1),
                   "severity": severity, "package": pkg}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for key, data in {
                "findings": {"format": "patch-raccoon/v1", "source": "test", "findings": [finding]},
                "workloads": {"workloads": [inventory]},
                "kev": {"vulnerabilities": [{"cveID": cve(1 if kev else 2)}]},
            }.items():
                (root / key).write_text(json.dumps(data), encoding="utf-8")
            (root / "epss.csv").write_text(
                f"#model_version:test,score_date:{T[:10]}\ncve,epss,percentile\n{cve(1)},{score},0.9\n",
                encoding="utf-8",
            )
            self.assertEqual(main(["--as-of", T, "--findings", str(root / "findings"),
                                   "--workloads", str(root / "workloads"), "--kev", str(root / "kev"),
                                   "--epss", str(root / "epss.csv"), "--output", str(root / "queue")]), 0)
            group, = json.loads((root / "queue").read_text(encoding="utf-8"))["queue"]
        return group

    def test_missing_provenance_cannot_promote_a_manifest(self):
        for manager, path in (("pypi", "requirements.txt"), ("pypi", "ci/constraints-3.12.txt"),
                              ("npm", "app/package-lock.json"), ("yarn", "app/yarn.lock")):
            action_ids = []
            for fields, kind, reason in (
                ({"evidence_kind": "declared_manifest"}, "declared_manifest", "declaration_needs_verification"),
                ({}, "unknown", "manifest_provenance_unknown"),
                ({"evidence_kind": "unknown"}, "unknown", "manifest_provenance_unknown"),
            ):
                with self.subTest(manager=manager, fields=fields):
                    g = self.run_case(package={"manager": manager, "path": path, **fields},
                                      workload={"exposure": "public"}, kev=True)
                    e, = g["evidence"]
                    self.assertEqual((g["priority"], g["evidence_kind"]), ("P1_NEXT", kind))
                    self.assertIn(reason, e["reasons"])
                    self.assertIsNone(e["installed_version"])
                    self.assertEqual(e["declared_version"], "1" if kind == "declared_manifest" else None)
                    self.assertFalse(e["package_runtime_observed"])
                    action_ids.append(g["id"])
            self.assertEqual(action_ids[1], action_ids[2])
            self.assertNotEqual(action_ids[0], action_ids[1])

    def test_inspector_constraint_files_are_scoped_to_python(self):
        cases = [("PIP", "/app/constraints.txt", "declared_manifest"),
                 ("PYTHONPKG", "/app/constraints-3.12.txt", "declared_manifest"),
                 ("PIP", "/app/test-results.txt", "unknown"),
                 ("NPM", "/app/constraints.txt", "unknown")]
        rows = [finding(i, HOST_1, manager=manager, path=path)
                for i, (manager, path, _) in enumerate(cases)]
        with TemporaryDirectory() as tmp:
            f, q = Path(tmp) / "findings.json", Path(tmp) / "queue.json"
            f.write_text(json.dumps({"findings": rows}), encoding="utf-8")
            self.assertEqual(main(["--findings", str(f), "--as-of", T, "--output", str(q)]), 0)
            evidence = [r for g in json.loads(q.read_text(encoding="utf-8"))["queue"] for r in g["evidence"]]
        self.assertEqual({r["advisory"]: r["evidence_kind"] for r in evidence},
                         {cve(i): kind for i, (_, _, kind) in enumerate(cases)})
        self.assertTrue(all(r["installed_version"] is None for r in evidence))

    def test_other_portable_provenance_keeps_existing_policy(self):
        path = "lib/site-packages/sample-1.dist-info/METADATA"
        for fields, kind in (({"evidence_kind": "installed"}, "installed"), ({}, "unknown")):
            with self.subTest(kind=kind):
                g = self.run_case(package={"path": path, **fields}, workload={"exposure": "public"}, kev=True)
                e, = g["evidence"]
                self.assertEqual((g["priority"], g["evidence_kind"]), ("P0_NOW", kind))
                self.assertNotIn("manifest_provenance_unknown", e["reasons"])
                self.assertEqual(e["installed_version"], "1" if kind == "installed" else None)

    def test_unknowns_that_can_change_urgency_go_to_verify(self):
        for workload, reasons in (
            ({"environment": "unknown"}, {"environment_unknown"}),
            ({"privileged": None}, {"privilege_unknown"}),
            ({"environment": "unknown", "privileged": None}, {"environment_unknown", "privilege_unknown"}),
        ):
            for severity, score in (("MEDIUM", 0.10), ("CRITICAL", 0.01)):
                with self.subTest(workload=workload, severity=severity, score=score):
                    g = self.run_case(package={"evidence_kind": "installed"}, workload=workload,
                                      severity=severity, score=score)
                    self.assertEqual(g["priority"], "P2_VERIFY")
                    self.assertEqual(set(g["evidence"][0]["reasons"][1:]), reasons)

    def test_confirmed_impact_or_low_threat_resolves_timing(self):
        for workload, score, expected in (
            ({"environment": "prod", "privileged": None}, 0.20, "P1_NEXT"),
            ({"environment": "unknown", "privileged": True}, 0.20, "P1_NEXT"),
            ({"environment": "unknown", "privileged": None, "exposure": "public"}, 0.20, "P1_NEXT"),
            ({"environment": "unknown", "privileged": None}, 0.09, "P3_PLAN"),
            ({"environment": "nonprod", "privileged": False}, 0.20, "P3_PLAN"),
        ):
            with self.subTest(workload=workload, score=score):
                g = self.run_case(package={"evidence_kind": "installed"}, workload=workload, score=score)
                self.assertEqual(g["priority"], expected)
                self.assertEqual(len(g["evidence"][0]["reasons"]), 1)
