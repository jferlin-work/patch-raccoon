import copy
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from contrib.gcp_occurrences import convert, main
from patchqueue.inputs import InputError

IMAGE = "us-docker.pkg.dev/sample-project/example/web@sha256:" + "a" * 64
ROOT = Path(__file__).resolve().parents[1]


def sample():
    return {
        "kind": "VULNERABILITY", "name": "projects/sample-project/occurrences/synthetic-1",
        "resourceUri": "https://" + IMAGE, "noteName": "projects/example/notes/CVE-2099-1000",
        "createTime": "2026-01-01T00:00:00Z",
        "vulnerability": {"severity": "CRITICAL", "packageIssue": [
            {"affectedPackage": "sample-lib", "affectedVersion": {"name": "1.2", "revision": "3", "epoch": 2},
             "fixedVersion": {"name": "1.3", "revision": "1", "epoch": 2}, "packageType": "OS",
             "effectiveSeverity": "HIGH", "fileLocation": [{"filePath": "/example/lib"}]},
            {"affectedPackage": "other-lib", "affectedVersion": {"name": "4.2"},
             "fixedVersion": {"kind": "MAXIMUM"}, "fixAvailable": False, "effectiveSeverity": "LOW"},
        ]},
    }


class GCPOccurrencesTest(unittest.TestCase):
    def test_raw_shapes_and_source_provenance(self):
        item = sample()
        base, counts = convert({"occurrences": [item]}, IMAGE)
        for variant in ([item], {"occurrences": [item], "unreachable": []}, {"vulnerabilities": {"CRITICAL": [item]}},
                        [{"vulnerabilities": {"CRITICAL": [item]}}]):
            self.assertEqual(convert(variant, IMAGE), (base, counts))
        report, counts = convert([{"kind": "DISCOVERY"}, item], IMAGE)
        self.assertEqual(counts, {"vulnerability_occurrences": 1, "other_occurrences_skipped": 1,
                                  "package_records": 2})
        records = {x["package"]["name"]: x for x in report["findings"]}
        fixed = records["sample-lib"]
        self.assertEqual((fixed["severity"], fixed["package"]["reported_version"],
                          fixed["package"]["fixed_version"]), ("HIGH", "2:1.2-3", "2:1.3-1"))
        self.assertEqual(fixed["asset"]["resource_id"], IMAGE)
        self.assertEqual(fixed["package"]["evidence_kind"], "unknown")
        self.assertEqual(fixed["package"]["path"], "/example/lib")
        self.assertNotIn("first_observed_at", fixed)
        self.assertTrue(fixed["id"].startswith(item["name"] + ":"))
        self.assertEqual(records["other-lib"]["package"]["fixed_version"], "no fix")
        item["vulnerability"]["packageIssue"].reverse()
        self.assertEqual(convert([item], IMAGE)[0]["findings"], base["findings"])

    def test_fails_closed_for_incomplete_wrong_or_unrecognized_input(self):
        item = sample()
        wrong = copy.deepcopy(item)
        wrong["resourceUri"] = "https://" + IMAGE[:-1] + "b"
        missing = copy.deepcopy(item)
        missing["vulnerability"]["packageIssue"] = []
        vex = copy.deepcopy(item)
        vex["vulnerability"]["vexAssessment"] = {"state": "NOT_AFFECTED"}
        for variant in ({}, {"Results": []}, [vex], {"occurrences": [item], "nextPageToken": "more"},
                        {"occurrences": [item], "unreachable": ["test-location"]}, [item, item],
                        [wrong], [missing], [{"kind": "DISCOVERY"}]):
            with self.subTest(variant=variant):
                with self.assertRaises(InputError):
                    convert(variant, IMAGE)
        with self.assertRaises(InputError):
            convert([], IMAGE.split("@")[0] + ":latest")
        self.assertEqual(convert({"occurrences": []}, IMAGE)[1]["package_records"], 0)

    def test_withholds_different_package_targets_and_conflicting_records(self):
        item = sample()
        issue = item["vulnerability"]["packageIssue"][0]
        issue["fixedPackage"] = "different-package"
        record = next(x for x in convert([item], IMAGE)[0]["findings"] if x["severity"] == "HIGH")
        self.assertNotIn("fixed_version", record["package"])
        conflict = copy.deepcopy(issue)
        conflict["effectiveSeverity"] = "CRITICAL"
        item["vulnerability"]["packageIssue"].append(conflict)
        with self.assertRaisesRegex(InputError, "Conflicting package"):
            convert([item], IMAGE)

    def test_minimal_is_informational_and_oversize_output_is_not_published(self):
        item = sample()
        item["vulnerability"]["packageIssue"][0]["effectiveSeverity"] = "MINIMAL"
        report, _ = convert([item], IMAGE)
        self.assertIn("INFORMATIONAL", {x["severity"] for x in report["findings"]})
        with TemporaryDirectory() as temp:
            work = Path(temp)
            raw = work / "raw.json"
            raw.write_text(json.dumps([item]))
            previous = Path.cwd()
            try:
                os.chdir(work)
                with patch("contrib.gcp_occurrences.MAX_JSON_BYTES", 30):
                    self.assertEqual(main([str(raw), "--image", IMAGE]), 2)
                self.assertEqual(list((work / "private").iterdir()), [])
                self.assertTrue(raw.is_file())
            finally:
                os.chdir(previous)

    def test_cli_runs_offline_and_ranks_result_without_overwriting(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            export = work / "capture.json"
            export.write_text(json.dumps({"occurrences": [sample()]}))
            # An empty PATH eliminates any external cloud CLI, proving this is a local workflow.
            env = {**os.environ, "PATH": "", "PYTHONPATH": str(ROOT)}
            command = [sys.executable, "-S", "-m", "contrib.gcp_occurrences", str(export), "--image", IMAGE]
            run = lambda args: subprocess.run(args, cwd=work, env=env, text=True, capture_output=True)
            converted = run(command)
            self.assertEqual(converted.returncode, 0, converted.stderr)
            self.assertIn("Coverage has not been verified", converted.stdout)
            dest = work / "private/gcp-portable.json"
            original = dest.read_bytes()
            self.assertEqual(run(command).returncode, 2)
            self.assertEqual(dest.read_bytes(), original)
            result = run([sys.executable, "-S", str(ROOT / "start.py"), "local", str(dest)])
            self.assertEqual(result.returncode, 0, result.stderr)
            brief, = (work / "private").glob("run-*/brief.txt")
            self.assertIn("sample-lib", brief.read_text())
            self.assertIn("other-lib", brief.read_text())
            self.assertNotIn(IMAGE, brief.read_text())

    def test_layer_details_are_path_bound_order_independent_and_decision_neutral(self):
        from datetime import UTC, datetime
        from patchqueue import Policy, diagnose
        from patchqueue.output import render
        import io

        diff_1 = "sha256:" + "1" * 64
        chain_1 = "sha256:" + "2" * 64
        diff_4 = "sha256:" + "4" * 64
        chain_4 = "sha256:" + "5" * 64
        layer_1 = {
            "index": 1,
            "diffId": diff_1,
            "chainId": chain_1,
            "command": "RUN apt-get install -y sample-lib",
            "baseImages": [
                {"name": "debian:12-slim", "repository": "library/debian", "registry": "docker.io", "layerCount": 1}
            ],
        }
        layer_4 = {
            "index": 4,
            "diffId": diff_4,
            "chainId": chain_4,
            "command": "COPY vendor/liba.so /opt/app/liba.so",
        }

        base_occ = sample()
        base_occ["vulnerability"]["packageIssue"] = [{
            "affectedPackage": "sample-lib",
            "affectedVersion": {"name": "1.2"},
            "fixedVersion": {"name": "1.3"},
            "packageType": "OS",
            "effectiveSeverity": "HIGH",
            "fileLocation": [
                {"filePath": "/usr/lib/liba.so"},
                {"filePath": "/opt/app/liba.so"},
                {"filePath": "/etc/liba.conf"},
            ],
        }]
        rich_occ = copy.deepcopy(base_occ)
        rich_occ["vulnerability"]["packageIssue"][0]["fileLocation"] = [
            {"filePath": "/opt/app/liba.so", "layerDetails": layer_4},
            {"filePath": "/usr/lib/liba.so", "layerDetails": layer_1},
            {"filePath": "/usr/lib/liba.so", "layerDetails": layer_1},  # duplicate
            {"filePath": "/usr/lib/liba.so"},  # unattributed on same path -> incomplete
            {"filePath": "/etc/liba.conf"},
        ]
        reordered = copy.deepcopy(rich_occ)
        reordered["vulnerability"]["packageIssue"][0]["fileLocation"].reverse()

        base_doc, _ = convert([base_occ], IMAGE)
        rich_doc, _ = convert([rich_occ], IMAGE)
        reordered_doc, _ = convert([reordered], IMAGE)
        self.assertEqual(rich_doc, reordered_doc)
        self.assertEqual([f["id"] for f in base_doc["findings"]], [f["id"] for f in rich_doc["findings"]])

        by_path = {f["package"]["path"]: f["package"] for f in rich_doc["findings"]}
        self.assertEqual(by_path["/usr/lib/liba.so"]["layer_details"], [{
            "index": 1,
            "diff_id": diff_1,
            "chain_id": chain_1,
            "command": "RUN apt-get install -y sample-lib",
            "base_images": [
                {"name": "debian:12-slim", "repository": "library/debian", "registry": "docker.io", "layer_count": 1}
            ],
        }])
        self.assertIs(by_path["/usr/lib/liba.so"]["layer_details_incomplete"], True)
        self.assertEqual(by_path["/opt/app/liba.so"]["layer_details"], [{
            "index": 4,
            "diff_id": diff_4,
            "chain_id": chain_4,
            "command": "COPY vendor/liba.so /opt/app/liba.so",
        }])
        self.assertNotIn("layer_details_incomplete", by_path["/opt/app/liba.so"])
        self.assertNotIn("layer_details", by_path["/etc/liba.conf"])

        policy = Policy(datetime(2026, 6, 16, 12, 0, tzinfo=UTC))
        with TemporaryDirectory() as temp:
            work = Path(temp)
            base_path = work / "base.json"
            rich_path = work / "rich.json"
            base_path.write_text(json.dumps(base_doc), encoding="utf-8")
            rich_path.write_text(json.dumps(rich_doc), encoding="utf-8")

            base_report = diagnose(base_path, policy=policy)
            rich_report = diagnose(rich_path, policy=policy)
            self.assertEqual([g["id"] for g in base_report["queue"]], [g["id"] for g in rich_report["queue"]])
            self.assertEqual(
                [(g["priority"], g["action"], g["fixed_version"]) for g in base_report["queue"]],
                [(g["priority"], g["action"], g["fixed_version"]) for g in rich_report["queue"]],
            )
            self.assertNotIn("base_layers", rich_report)

            cli_json = subprocess.check_output(
                [sys.executable, "-S", "-m", "patchqueue", "--findings", str(rich_path),
                 "--as-of", "2026-06-16T12:00:00Z", "--format", "json"],
                cwd=ROOT, text=True,
            )
            self.assertEqual(json.loads(cli_json)["queue"], json.loads(json.dumps(rich_report["queue"])))

            ev_by_path = {g["evidence"][0]["path"]: g["evidence"][0] for g in rich_report["queue"]}
            self.assertIsNone(ev_by_path["/usr/lib/liba.so"].get("source_layer_hash"))
            self.assertEqual(ev_by_path["/usr/lib/liba.so"]["package_context"]["gcp_layer_details"],
                             by_path["/usr/lib/liba.so"]["layer_details"])
            self.assertIs(ev_by_path["/usr/lib/liba.so"]["package_context"]["gcp_layer_details_incomplete"], True)
            self.assertEqual(ev_by_path["/opt/app/liba.so"]["package_context"]["gcp_layer_details"],
                             by_path["/opt/app/liba.so"]["layer_details"])
            self.assertIsNone(ev_by_path["/etc/liba.conf"].get("package_context"))

            # Duplicate portable inputs with disagreeing layer_details withhold both coupled fields.
            alt_doc = copy.deepcopy(rich_doc)
            for item in alt_doc["findings"]:
                if item["package"]["path"] == "/opt/app/liba.so":
                    item["package"]["layer_details"][0]["diff_id"] = "sha256:" + "9" * 64
                if item["package"]["path"] == "/usr/lib/liba.so":
                    item["package"]["layer_details"][0]["diff_id"] = "sha256:" + "8" * 64
            alt_path = work / "alt.json"
            alt_path.write_text(json.dumps(alt_doc), encoding="utf-8")
            merged = diagnose([rich_path, alt_path], policy=policy)
            merged_ev = {g["evidence"][0]["path"]: g["evidence"][0] for g in merged["queue"]}
            self.assertIsNone(merged_ev["/opt/app/liba.so"].get("package_context"))
            self.assertIsNone(merged_ev["/usr/lib/liba.so"].get("package_context"))

            # Duplicate portable inputs with agreeing layers but disagreeing incompleteness withhold both.
            comp_doc = copy.deepcopy(rich_doc)
            for item in comp_doc["findings"]:
                if item["package"]["path"] == "/usr/lib/liba.so":
                    del item["package"]["layer_details_incomplete"]
            comp_path = work / "comp.json"
            comp_path.write_text(json.dumps(comp_doc), encoding="utf-8")
            for pair in ([rich_path, comp_path], [comp_path, rich_path]):
                merged_inc = diagnose(pair, policy=policy)
                ev_inc = {g["evidence"][0]["path"]: g["evidence"][0] for g in merged_inc["queue"]}
                self.assertIsNone(ev_inc["/usr/lib/liba.so"].get("package_context"))

            # Aggregate metrics stay unchanged and leak zero layer provenance fields.
            base_m, rich_m = io.StringIO(), io.StringIO()
            render(base_report, "metrics-jsonl", base_m)
            render(rich_report, "metrics-jsonl", rich_m)
            self.assertEqual(base_m.getvalue(), rich_m.getvalue())
            for secret in (diff_1, chain_1, diff_4, "apt-get", "debian:12-slim", "library/debian"):
                self.assertNotIn(secret, rich_m.getvalue())

        # Untrimmed paths stay isolated, 65 identical raw rows deduplicate, and empty defaults drop cleanly.
        edge_occ = sample()
        edge_occ["vulnerability"]["packageIssue"] = [{
            "affectedPackage": "sample-lib",
            "affectedVersion": {"name": "1.2"},
            "fixedVersion": {"name": "1.3"},
            "packageType": "OS",
            "effectiveSeverity": "HIGH",
            "fileLocation": [
                *([{"filePath": "/a", "layerDetails": {"index": 0, "diffId": diff_1}}] * 65),
                {"filePath": "/a", "layerDetails": {}},
                {"filePath": "/a ", "layerDetails": {"baseImages": []}},
            ],
        }]
        edge_by_path = {f["package"]["path"]: f["package"] for f in convert([edge_occ], IMAGE)[0]["findings"]}
        self.assertEqual(edge_by_path["/a"]["layer_details"], [{"index": 0, "diff_id": diff_1}])
        self.assertIs(edge_by_path["/a"]["layer_details_incomplete"], True)
        self.assertNotIn("layer_details", edge_by_path["/a "])

    def test_layer_details_conflicts_and_malformed_inputs_fail_closed(self):
        from datetime import UTC, datetime
        from patchqueue import Policy, diagnose

        def make_occ(locations):
            occ = sample()
            occ["vulnerability"]["packageIssue"] = [{
                "affectedPackage": "sample-lib",
                "affectedVersion": {"name": "1.2"},
                "fixedVersion": {"name": "1.3"},
                "packageType": "OS",
                "effectiveSeverity": "HIGH",
                "fileLocation": locations,
            }]
            return occ

        bad_raw_cases = [
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"index": 1, "diffId": "sha256:" + "1" * 64}},
             {"filePath": "/usr/lib/liba.so", "layerDetails": {"index": 1, "diffId": "sha256:" + "2" * 64}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"diff_id": "wrong-case"}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"diffId": "sha256:\x00bad"}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"diffId": "x" * 1025}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"index": -1}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"index": True}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"command": "x" * 4097}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"command": "echo\x00bad"}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"baseImages": [{"unknown": "x"}]}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"baseImages": [{"name": "a\x00b"}]}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"baseImages": [{"layerCount": -1}]}}],
            [{"filePath": "/usr/lib/liba.so", "layerDetails": {"baseImages": [{"layerCount": False}]}}],
        ]
        for locs in bad_raw_cases:
            with self.subTest(locs=locs), self.assertRaises(InputError):
                convert([make_occ(locs)], IMAGE)

        # Conflicting layerDetails across duplicate packageIssue entries in one occurrence.
        dup = make_occ([{"filePath": "/usr/lib/liba.so", "layerDetails": {"index": 0, "diffId": "sha256:" + "1" * 64}}])
        dup["vulnerability"]["packageIssue"].append({
            **dup["vulnerability"]["packageIssue"][0],
            "fileLocation": [{"filePath": "/usr/lib/liba.so", "layerDetails": {"index": 2, "diffId": "sha256:" + "2" * 64}}],
        })
        with self.assertRaisesRegex(InputError, "Conflicting package"):
            convert([dup], IMAGE)

        # Portable reader rejects wrong key style, NUL tokens, and dangling layer_details_incomplete.
        base_doc, _ = convert([make_occ([{"filePath": "/usr/lib/liba.so"}])], IMAGE)
        policy = Policy(datetime(2026, 6, 16, 12, 0, tzinfo=UTC))
        with TemporaryDirectory() as temp:
            path = Path(temp) / "portable.json"
            for patch_pkg in (
                {"layer_details": [{"diffId": "camel-case"}]},
                {"layer_details": [{"diff_id": "sha256:\x00bad"}]},
                {"layer_details": []},
                {"layer_details_incomplete": True},
                {"layer_details_incomplete": False},
            ):
                with self.subTest(patch_pkg=patch_pkg), self.assertRaises(InputError):
                    doc = copy.deepcopy(base_doc)
                    doc["findings"][0]["package"].update(patch_pkg)
                    path.write_text(json.dumps(doc), encoding="utf-8")
                    diagnose(path, policy=policy)

    def test_package_occurrence_architecture_grouping_and_counterexamples(self):
        from datetime import UTC, datetime
        import io
        from patchqueue import Policy, diagnose
        from patchqueue.output import render

        img_b = "us-docker.pkg.dev/sample-project/example/web@sha256:" + "b" * 64
        img_c = "us-docker.pkg.dev/sample-project/example/web@sha256:" + "c" * 64
        cpe = "cpe:/o:example:linux:1"
        fresh = "2026-06-16T11:00:00Z"
        policy = Policy(datetime(2026, 6, 16, 12, 0, tzinfo=UTC))

        def vuln_occ(img, occ_id, pkg="alpha-os", ver="1.0.0", path="/lib/alpha-os", manager="OS", occ_cpe=cpe):
            issue = {
                "affectedPackage": pkg,
                "affectedVersion": {"name": ver},
                "fixedVersion": {"name": "1.0.1"},
                "packageType": manager,
                "effectiveSeverity": "HIGH",
                "affectedCpeUri": occ_cpe,
                "fixedCpeUri": occ_cpe,
                "fixedPackage": pkg,
            }
            if path is not None:
                issue["fileLocation"] = [{"filePath": path}]
            return {
                "kind": "VULNERABILITY",
                "name": f"projects/sample-project/occurrences/{occ_id}",
                "resourceUri": "https://" + img,
                "noteName": "projects/example/notes/CVE-2099-2000",
                "vulnerability": {"severity": "HIGH", "packageIssue": [issue]},
            }

        def pkg_occ(img, occ_id, arch, pkg="alpha-os", ver="1.0.0", path="/lib/alpha-os", manager="OS",
                    occ_cpe=cpe, loc_ver=None, loc_cpe=None):
            entry = {"name": pkg, "packageType": manager, "architecture": arch}
            if occ_cpe is not None:
                entry["cpeUri"] = occ_cpe
            if ver is not None:
                entry["version"] = {"name": ver}
            if path is not None or loc_ver is not None or loc_cpe is not None:
                loc = {}
                if path is not None:
                    loc["path"] = path
                if loc_ver is not None:
                    loc["version"] = {"name": loc_ver}
                if loc_cpe is not None:
                    loc["cpeUri"] = loc_cpe
                entry["location"] = [loc]
            return {
                "kind": "PACKAGE",
                "name": f"projects/sample-project/occurrences/{occ_id}",
                "resourceUri": "https://" + img,
                "package": entry,
            }

        # Order independence + matching X64 across two digests groups 2 actions -> 1 shared PATCH.
        a_v = vuln_occ(IMAGE, "va")
        a_p = pkg_occ(IMAGE, "pa", "X64")
        b_v = vuln_occ(img_b, "vb")
        b_p = pkg_occ(img_b, "pb", "X64")
        doc_a1, counts_a = convert([a_v, a_p], IMAGE)
        doc_a2, _ = convert([a_p, a_v], IMAGE)
        self.assertEqual(doc_a1, doc_a2)
        self.assertEqual(counts_a["package_occurrences"], 1)
        self.assertEqual(doc_a1["findings"][0]["package"]["arch"], "X64")
        doc_b, _ = convert([b_v, b_p], img_b)

        # Without PACKAGE occurrence, existing ID omits arch and stays separate.
        doc_a_raw, _ = convert([a_v], IMAGE)
        doc_b_raw, _ = convert([b_v], img_b)
        self.assertNotIn("arch", doc_a_raw["findings"][0]["package"])
        self.assertNotEqual(doc_a_raw["findings"][0]["id"], doc_a1["findings"][0]["id"])

        # Counterexamples: X86/ARM64, ARCHITECTURE_UNSPECIFIED, conflict, pathed non-leakage, ALL vs NOARCH.
        doc_c_arm, _ = convert([vuln_occ(img_c, "vc"), pkg_occ(img_c, "pc", "ARM64")], img_c)
        doc_unspec, _ = convert([vuln_occ(img_b, "vu"), pkg_occ(img_b, "pu", "ARCHITECTURE_UNSPECIFIED")], img_b)
        doc_conflict, _ = convert([
            vuln_occ(IMAGE, "vcf"),
            pkg_occ(IMAGE, "pcf1", "X64"),
            pkg_occ(IMAGE, "pcf2", "X86"),
        ], IMAGE)
        self.assertNotIn("arch", doc_unspec["findings"][0]["package"])
        self.assertNotIn("arch", doc_conflict["findings"][0]["package"])

        # Pathed PACKAGE does not leak to a different path or pathless vulnerability.
        doc_other_path, _ = convert([
            vuln_occ(IMAGE, "vo1", path="/opt/vendored/alpha-os"),
            vuln_occ(IMAGE, "vo2", path=None),
            pkg_occ(IMAGE, "po", "X64", path="/lib/x86_64/alpha-os"),
        ], IMAGE)
        for f in doc_other_path["findings"]:
            self.assertNotIn("arch", f["package"])

        # Pathless PACKAGE resolves only when CPE is present and all PACKAGE entries agree.
        doc_pathless_ok, _ = convert([vuln_occ(IMAGE, "vp1", path="/lib/alpha-os"), pkg_occ(IMAGE, "pp1", "X64", path=None)], IMAGE)
        self.assertEqual(doc_pathless_ok["findings"][0]["package"]["arch"], "X64")
        doc_pathless_nocpe, _ = convert([
            vuln_occ(IMAGE, "vp2", path="/lib/alpha-os", occ_cpe=None),
            pkg_occ(IMAGE, "pp2", "X64", path=None, occ_cpe=None),
        ], IMAGE)
        self.assertNotIn("arch", doc_pathless_nocpe["findings"][0]["package"])
        # Pathless vulnerability does not pick unpathed X64 when a pathed X86 disagrees on the same image.
        doc_pathless_vs_pathed, _ = convert([
            vuln_occ(IMAGE, "vp3", path=None),
            pkg_occ(IMAGE, "pp3a", "X64", path=None),
            pkg_occ(IMAGE, "pp3b", "X86", path="/lib/i386/alpha-os"),
        ], IMAGE)
        self.assertNotIn("arch", doc_pathless_vs_pathed["findings"][0]["package"])
        # Multi-arch image with distinct paths resolves each path cleanly.
        doc_multi_arch_paths, _ = convert([
            vuln_occ(IMAGE, "vm1", path="/lib/x86_64/alpha-os"),
            vuln_occ(IMAGE, "vm2", path="/lib/i386/alpha-os"),
            pkg_occ(IMAGE, "pm1", "X64", path="/lib/x86_64/alpha-os"),
            pkg_occ(IMAGE, "pm2", "X86", path="/lib/i386/alpha-os"),
        ], IMAGE)
        self.assertEqual({f["package"]["path"]: f["package"]["arch"] for f in doc_multi_arch_paths["findings"]}, {
            "/lib/x86_64/alpha-os": "X64",
            "/lib/i386/alpha-os": "X86",
        })
        # Deprecated location-level version/cpeUri work cleanly.
        doc_loc_fields, _ = convert([
            vuln_occ(IMAGE, "vl"),
            pkg_occ(IMAGE, "pl", "X64", ver=None, occ_cpe=None, loc_ver="1.0.0", loc_cpe=cpe),
        ], IMAGE)
        self.assertEqual(doc_loc_fields["findings"][0]["package"]["arch"], "X64")

        # Missing-CPE PACKAGE entries overlap concrete-CPE lookups at the same scope and fail closed.
        doc_cpe_conflict, _ = convert([
            vuln_occ(IMAGE, "vcc", path="/lib/alpha-os", occ_cpe=cpe),
            pkg_occ(IMAGE, "pcc1", "X64", path="/lib/alpha-os", occ_cpe=cpe),
            pkg_occ(IMAGE, "pcc2", "X86", path="/lib/alpha-os", occ_cpe=None),
        ], IMAGE)
        self.assertNotIn("arch", doc_cpe_conflict["findings"][0]["package"])
        doc_nocpe_vuln_conflict, _ = convert([
            vuln_occ(IMAGE, "vncv", path=None, occ_cpe=None),
            pkg_occ(IMAGE, "pncv1", "X64", path=None, occ_cpe=None),
            pkg_occ(IMAGE, "pncv2", "X86", path=None, occ_cpe=cpe),
        ], IMAGE)
        self.assertNotIn("arch", doc_nocpe_vuln_conflict["findings"][0]["package"])

        # Case-sensitive arch conflicts, UNSPECIFIED+X64, and "n/a" withhold arch safely.
        for label, extra in (
            ("case", [pkg_occ(IMAGE, "p1", "X64"), pkg_occ(IMAGE, "p2", "x64")]),
            ("unspec", [pkg_occ(IMAGE, "p1", "X64"), pkg_occ(IMAGE, "p2", "ARCHITECTURE_UNSPECIFIED")]),
            ("na", [pkg_occ(IMAGE, "p1", "n/a")]),
            ("not_avail", [pkg_occ(IMAGE, "p1", "not available")]),
        ):
            with self.subTest(label=label):
                out_doc, _ = convert([vuln_occ(IMAGE, f"v-{label}"), *extra], IMAGE)
                self.assertNotIn("arch", out_doc["findings"][0]["package"])

        # GCP manager case-aliasing joins PYTHON/python while keeping original manager spelling.
        doc_py, _ = convert([
            vuln_occ(IMAGE, "vpy", manager="PYTHON", occ_cpe=None),
            pkg_occ(IMAGE, "ppy", "X64", manager="python", occ_cpe=None),
        ], IMAGE)
        self.assertEqual((doc_py["findings"][0]["package"]["manager"], doc_py["findings"][0]["package"]["arch"]),
                         ("PYTHON", "X64"))

        # ALL matches ALL across images; ALL vs NOARCH stays separate.
        doc_all_a, _ = convert([vuln_occ(IMAGE, "vaa"), pkg_occ(IMAGE, "paa", "ALL")], IMAGE)
        doc_all_b, _ = convert([vuln_occ(img_b, "vab"), pkg_occ(img_b, "pab", "ALL")], img_b)
        doc_noarch_c, _ = convert([vuln_occ(img_c, "vnc"), pkg_occ(img_c, "pnc", "NOARCH")], img_c)

        with TemporaryDirectory() as temp:
            work = Path(temp)
            wl = work / "wl.json"
            wl.write_text(json.dumps({"workloads": [
                {"resource_type": "CONTAINER_IMAGE", "resource_id": img, "workload": wname,
                 "owner": "platform", "change_target": "sample/web", "observed_at": fresh,
                 "deployed": True, "environment": "nonprod", "exposure": "private",
                 "criticality": "standard", "privileged": False}
                for img, wname in ((IMAGE, "web-a"), (img_b, "web-b"), (img_c, "web-c"))
            ]}), encoding="utf-8")

            def run_docs(label, docs):
                paths = []
                for idx, doc in enumerate(docs):
                    p = work / f"{label}-{idx}.json"
                    p.write_text(json.dumps(doc), encoding="utf-8")
                    paths.append(p)
                return diagnose(paths, policy=policy, workloads=wl), paths

            rep_raw, _ = run_docs("raw", [doc_a_raw, doc_b_raw])
            rep_x64, x64_paths = run_docs("x64", [doc_a1, doc_b])
            rep_mixed, _ = run_docs("mixed", [doc_a1, doc_c_arm])
            rep_unspec, _ = run_docs("unspec", [doc_a1, doc_unspec])
            rep_all_noarch, _ = run_docs("allnoarch", [doc_all_a, doc_all_b, doc_noarch_c])

            self.assertEqual(len(rep_raw["queue"]), 2)
            self.assertEqual(len(rep_x64["queue"]), 1)
            self.assertEqual((rep_x64["queue"][0]["findings"], rep_x64["queue"][0]["assets"]), (2, 2))
            self.assertEqual(len(rep_mixed["queue"]), 2)
            self.assertEqual(len(rep_unspec["queue"]), 2)
            self.assertEqual(sorted(g["assets"] for g in rep_all_noarch["queue"]), [1, 2])

            cli_x64 = subprocess.check_output(
                [sys.executable, "-S", "-m", "patchqueue", "--findings", str(x64_paths[0]),
                 "--findings", str(x64_paths[1]), "--workloads", str(wl),
                 "--as-of", "2026-06-16T12:00:00Z", "--format", "json"],
                cwd=ROOT, text=True,
            )
            self.assertEqual(json.loads(cli_x64)["queue"], json.loads(json.dumps(rep_x64["queue"])))

            m_buf = io.StringIO()
            render(rep_x64, "metrics-jsonl", m_buf)
            self.assertEqual(json.loads(m_buf.getvalue())["actions_total"], 1)
            for secret in ("X64", "alpha-os", "sample/web", IMAGE, img_b):
                self.assertNotIn(secret, m_buf.getvalue())

    def test_package_occurrence_validation_fails_closed(self):
        def base_pkg(**overrides):
            pkg = {"name": "alpha-os", "packageType": "OS", "cpeUri": "cpe:/o:example:linux:1",
                   "version": {"name": "1.0.0"}, "architecture": "X64"}
            pkg.update(overrides)
            return {
                "kind": "PACKAGE",
                "name": "projects/sample-project/occurrences/pkg-1",
                "resourceUri": "https://" + IMAGE,
                "package": pkg,
            }

        bad_cases = [
            [base_pkg(architecture="linux/amd64")],
            [base_pkg(architecture="X64,ARM64")],
            [base_pkg(architecture=False)],
            [base_pkg(version=None)],
            [base_pkg(location=[{"path": "/lib/a", "version": {"name": "2.0.0"}}])],
            [base_pkg(location=[{"path": "/lib/a", "cpeUri": "cpe:/o:other:linux:2"}])],
            [base_pkg()],  # PACKAGE-only with zero VULNERABILITY occurrences
            [{**base_pkg(), "resourceUri": "https://" + IMAGE[:-1] + "b"}],
            [{**base_pkg(), "vulnerability": {}}],
            [{"kind": "DISCOVERY", "package": {}}],
            [{**sample(), "package": {}}],
            [base_pkg(), {**sample(), "name": "projects/sample-project/occurrences/pkg-1"}],
        ]
        for docs in bad_cases:
            with self.subTest(docs=docs), self.assertRaises(InputError):
                convert(docs, IMAGE)

    def test_vulnerability_package_type_empty_string_and_invalid_types(self):
        base = sample()
        base["vulnerability"]["packageIssue"] = [base["vulnerability"]["packageIssue"][0]]
        base["vulnerability"]["packageIssue"][0].pop("packageType")

        empty_vuln = copy.deepcopy(base)
        empty_vuln["vulnerability"]["packageIssue"][0]["packageType"] = ""
        base_doc, _ = convert([base], IMAGE)
        empty_doc, _ = convert([empty_vuln], IMAGE)
        self.assertEqual(empty_doc, base_doc)
        self.assertNotIn("manager", empty_doc["findings"][0]["package"])

        # Empty packageType on both VULNERABILITY and PACKAGE joins architecture consistently.
        pkg_empty = {
            "kind": "PACKAGE",
            "name": "projects/sample-project/occurrences/pkg-empty",
            "resourceUri": "https://" + IMAGE,
            "package": {
                "name": "sample-lib",
                "packageType": "",
                "version": {"name": "1.2", "revision": "3", "epoch": 2},
                "architecture": "X64",
                "location": [{"path": "/example/lib"}],
            },
        }
        joined_doc, _ = convert([empty_vuln, pkg_empty], IMAGE)
        self.assertEqual(joined_doc["findings"][0]["package"]["arch"], "X64")
        self.assertNotIn("manager", joined_doc["findings"][0]["package"])

        for bad_type in (False, 0, [], {}, "   "):
            with self.subTest(packageType=bad_type):
                bad_vuln = copy.deepcopy(base)
                bad_vuln["vulnerability"]["packageIssue"][0]["packageType"] = bad_type
                with self.assertRaisesRegex(InputError, "package\\.packageType"):
                    convert([bad_vuln], IMAGE)
