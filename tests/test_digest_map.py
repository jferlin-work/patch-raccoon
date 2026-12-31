"""Synthetic ECR platform selection through the normal CLI."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from make_demo import ECR, HOST_1, HOST_2, STALE, T, cve, finding, target
from patchqueue import Policy, diagnose
from patchqueue.__main__ import main
from patchqueue.inputs import InputError, time
from patchqueue.inventory import DigestMap

INDEX, AMD, ARM, ATTEST, NEXT = ["sha256:" + letter * 64 for letter in "abcde"]
REPO = "example-image"
LATER = "2026-12-10T12:00:00Z"
OCI = "application/vnd.oci.image.manifest.v1+json"
AMD64 = {"os": "linux", "architecture": "amd64"}
ARM64 = {"os": "linux", "architecture": "arm64", "variant": "v8"}


class DigestMapTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.workload = target(f"{REPO}@{INDEX}", "synthetic-workload", kind=ECR, exposure="public")
        self.images = [{
            "account": self.workload["account"], "region": self.workload["region"],
            "repository": REPO, "index_digest": INDEX, "tag": "release", "observed_at": T,
            "manifests": [
                {"digest": AMD, "mediaType": OCI, "platform": AMD64},
                {"digest": ARM, "mediaType": OCI, "platform": ARM64},
                {"digest": ATTEST, "mediaType": OCI, "platform": {"os": "unknown", "architecture": "unknown"},
                 "annotations": {"vnd.docker.reference.type": "attestation-manifest"}},
            ],
        }]
        self.findings = [finding(i, f"{REPO}@{digest}", kind=ECR, severity="CRITICAL")
                         for i, digest in enumerate((AMD, ARM), 1)]

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def run_cli(self, rows, *, fmt="json", at=T, with_map=True, output=None):
        source = self.write("findings.json", {"findings": self.findings})
        mapping = self.write("map.json", {"format": "patch-raccoon/digest-map/v1", "images": self.images})
        workloads = self.write("work.json", {"workloads": rows})
        stream = StringIO()
        args = ["--findings", str(source), "--workloads", str(workloads), "--as-of", at, "--format", fmt]
        if with_map:
            args.extend(["--digest-map", str(mapping)])
        if output is not None:
            args.extend(["--output", str(output)])
        with redirect_stdout(stream):
            main(args)
        return json.loads(output.read_text(encoding="utf-8") if output is not None else stream.getvalue())

    def tag_row(self, **extra):
        row = dict(self.workload, repository=REPO, tag="release", **extra)
        del row["resource_id"]
        return row
    def test_image_record_limit_counts_empty_and_future(self):
        empty = dict(self.images[0], manifests=[])
        future = dict(empty, observed_at=LATER)
        mapping = self.write("map.json", {"format": "patch-raccoon/digest-map/v1", "images": [empty, future]})
        with patch("patchqueue.inventory.MAX_IMAGE_RECORDS", 2):
            DigestMap.load(mapping, time(T, "as_of"))
        with patch("patchqueue.inventory.MAX_IMAGE_RECORDS", 1):
            with self.assertRaisesRegex(InputError, "image record limit"):
                DigestMap.load(mapping, time(T, "as_of"))
                
    def test_manifest_and_ambiguous_child_budgets_are_shared(self):
        rows = [dict(self.workload, workload=name) for name in ("one", "two")]
        with patch("patchqueue.inventory.MAX_MANIFEST_ENTRIES", 2):
            with self.assertRaisesRegex(SystemExit, "2"):
                self.run_cli(rows)
        with patch("patchqueue.inventory.MAX_WORKLOADS", 1):
            with self.assertRaisesRegex(SystemExit, "2"):
                self.run_cli(rows)
        # Both workloads refer to the same two platform manifests.
        with patch("patchqueue.inventory.MAX_CHILD_REFERENCES", 4):
            self.run_cli(rows)
        with patch("patchqueue.inventory.MAX_CHILD_REFERENCES", 3):
            with self.assertRaisesRegex(SystemExit, "2"):
                self.run_cli(rows)

    def test_extended_selectors_require_map_and_preserve_previous_output(self):
        exact = dict(self.workload, resource_id=f"{REPO}@{AMD}")
        destination = self.root / "last-good.json"
        good = self.run_cli([exact], with_map=False, output=destination)
        self.assertEqual(good["queue"][0]["owner"], exact["owner"])
        for selector in ({"running_digest": ARM}, {"platform": AMD64},
                         {"tag": "release"}, {"repository": REPO}, {"image_resolved_at": T}):
            with self.subTest(selector=selector):
                error = StringIO()
                with redirect_stderr(error), self.assertRaises(SystemExit) as raised:
                    self.run_cli([{**exact, **selector}], with_map=False, output=destination)
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("require --digest-map", error.getvalue())
                self.assertEqual(json.loads(destination.read_text(encoding="utf-8")), good)

    def test_digest_roles_are_disjoint_across_map_entries(self):
        original = self.images[0]
        for index, children in (
            (AMD, [original["manifests"][1]]),  # runnable child is also an index
            (ATTEST, [original["manifests"][1]]),  # artifact is also an index
            (NEXT, [dict(original["manifests"][2], digest=AMD)]),  # child is also an artifact
        ):
            with self.subTest(index=index):
                self.images = [original, dict(original, index_digest=index, tag="other", manifests=children)]
                error = StringIO()
                with redirect_stderr(error), self.assertRaises(SystemExit) as raised:
                    self.run_cli([dict(self.workload, platform=AMD64)])
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("contradictory", error.getvalue())

    def test_resolved_child_uses_workload_freshness_and_deployment(self):
        for fields, expected_state in (({"observed_at": STALE}, "stale"), ({"deployed": None}, "fresh")):
            with self.subTest(fields=fields):
                row = dict(self.workload, platform=AMD64, **fields)
                result = self.run_cli([row])
                evidence = next(e for group in result["queue"] for e in group["evidence"]
                                if e["asset"]["id"] == f"{REPO}@{AMD}")
                self.assertEqual(evidence["context_state"], expected_state)
                self.assertEqual(evidence["priority"], "P2_VERIFY")
                self.assertFalse(evidence["workload_live_confirmed"])
                if expected_state == "stale":
                    self.assertIsNone(evidence["owner"])

    def test_index_selects_compatible_child_and_preserves_sibling(self):
        result = self.run_cli([dict(self.workload, platform=AMD64)])
        urgent, verify = result["queue"]
        selected = urgent["evidence"][0]
        self.assertEqual(selected["asset"]["id"], f"{REPO}@{AMD}")
        self.assertEqual(selected["image_identity_basis"], "platform_child")
        self.assertEqual(selected["requested_image_reference"], f"{REPO}@{INDEX}")
        self.assertEqual((urgent["priority"], verify["priority"]), ("P1_NEXT", "P2_VERIFY"))
        self.assertIsNone(verify["owner"])
        self.assertEqual(result["diagnostics"]["finding_assets_without_workload_match"], 1)
        unresolved = result["inventory_matching"]
        self.assertEqual(unresolved["unmatched_workloads"], [])
        self.assertEqual(unresolved["unmatched_finding_assets"][0]["asset"]["id"], f"{REPO}@{ARM}")

    def test_unknown_platform_possible_only_and_attestation_excluded(self):
        result = self.run_cli([self.workload])
        self.assertEqual(result["diagnostics"]["workload_inventory_assets_matched"], 0)
        self.assertEqual(result["diagnostics"]["workload_inventory_assets_unmatched"], 1)
        self.assertTrue(all(group["owner"] is None for group in result["queue"]))
        report = result["inventory_matching"]
        row, = report["unmatched_workloads"]
        self.assertEqual(row["reason"], "workload_platform_unresolved")
        self.assertEqual(set(row["possible_children"]), {f"{REPO}@{AMD}", f"{REPO}@{ARM}"})
        self.assertEqual({i["reason"] for i in report["unmatched_finding_assets"]}, {"possible_index_child"})

    def test_incomplete_platform_and_ambiguous_variants_do_not_elevate(self):
        row = dict(self.workload, platform={"os": "linux", "architecture": "arm64"})
        result = self.run_cli([row])
        self.assertEqual(result["inventory_matching"]["unmatched_workloads"][0]["reason"], "platform_child_ambiguous")
        self.images[0]["manifests"].append({"digest": NEXT, "mediaType": OCI})
        result = self.run_cli([dict(self.workload, platform=AMD64)])
        self.assertTrue(all(group["owner"] is None for group in result["queue"]))

    def test_tag_uses_resolution_at_pull_and_never_uses_other_scopes(self):
        self.images.append(dict(self.images[0], index_digest=NEXT, tag="release", observed_at=LATER,
                                manifests=[self.images[0]["manifests"][1]]))
        row = self.tag_row(platform=AMD64, image_resolved_at=T)
        row["observed_at"] = LATER
        result = self.run_cli([row], at=LATER)
        self.assertEqual(result["queue"][0]["evidence"][0]["asset"]["id"], f"{REPO}@{AMD}")
        for patch, reason in [
            ({"account": "222222222222"}, "tag_observation_not_in_map"),
            ({"region": "us-west-1"}, "tag_observation_not_in_map"),
            ({"image_resolved_at": None}, "tag_resolution_time_missing"),
            ({"image_resolved_at": LATER}, "no_compatible_child"),
        ]:
            with self.subTest(patch=patch):
                result = self.run_cli([{**row, **patch}], at=LATER)
                self.assertEqual(result["inventory_matching"]["unmatched_workloads"][0]["reason"], reason)
                self.assertTrue(all(group["owner"] is None for group in result["queue"]))

    def test_observed_child_overrides_tag_and_stale_platform_hint(self):
        result = self.run_cli([self.tag_row(running_digest=ARM, platform=AMD64)])
        self.assertEqual(result["queue"][0]["evidence"][0]["image_identity_basis"], "observed_child")
        self.assertEqual(result["queue"][0]["evidence"][0]["asset"]["id"], f"{REPO}@{ARM}")
        index_conflict = self.run_cli([dict(self.workload, running_digest=NEXT)])
        self.assertEqual(index_conflict["inventory_matching"]["unmatched_workloads"][0]["reason"],
                         "running_digest_outside_index")
        artifact = self.run_cli([self.tag_row(running_digest=ATTEST)])
        self.assertEqual(artifact["inventory_matching"]["unmatched_workloads"][0]["reason"], "running_digest_is_artifact")

    def test_two_owners_are_separate_and_reports_do_not_leak_to_metrics(self):
        first = dict(self.workload, platform=AMD64)
        second = dict(self.workload, platform=AMD64, workload="second-workload", owner="second-team")
        result = self.run_cli([first, second])
        self.assertEqual({g["owner"] for g in result["queue"] if g["priority"] == "P1_NEXT"},
                         {first["owner"], second["owner"]})
        metric = self.run_cli([self.workload], fmt="metrics-jsonl")
        self.assertNotIn("inventory_matching", metric)
        self.assertNotIn(REPO, json.dumps(metric))

    def test_counters_count_requested_references_before_resolving_children(self):
        rows = [
            dict(self.workload, platform=AMD64),
            self.tag_row(running_digest=AMD, workload="another-workload"),
        ]
        # The same requested index can have an unresolved workload and a matched one.
        rows.append(dict(self.workload, workload="unknown-platform-workload"))
        result = self.run_cli(rows)
        diagnostics = result["diagnostics"]
        self.assertEqual(diagnostics["workload_inventory_assets_matched"], 2)
        self.assertEqual(diagnostics["workload_inventory_assets_unmatched"], 0)
        self.assertEqual(diagnostics["finding_assets_without_workload_match"], 1)
        pending, = result["inventory_matching"]["unmatched_workloads"]
        self.assertEqual(pending["workload"], "unknown-platform-workload")

    def test_inconsistent_map_rejected_and_future_tag_not_used(self):
        self.images.append(deepcopy(self.images[0]))
        self.images[-1]["index_digest"] = NEXT
        path = self.write("map.json", {"format": "patch-raccoon/digest-map/v1", "images": self.images})
        with self.assertRaisesRegex(InputError, "two targets"):
            DigestMap.load(path, time(LATER, "as_of"))
        self.images = [dict(self.images[0], observed_at=LATER)]
        result = self.run_cli([self.tag_row(image_resolved_at=T, platform=AMD64)])
        self.assertEqual(result["inventory_matching"]["unmatched_workloads"][0]["reason"], "tag_observation_not_in_map")

    def test_exact_target_without_ranked_finding_has_specific_reason(self):
        result = self.run_cli([dict(self.workload, resource_id=f"{REPO}@{NEXT}")])
        self.assertEqual(result["inventory_matching"]["unmatched_workloads"][0]["reason"],
                         "no_ranked_finding_for_asset")

    def test_future_unmatched_row_reports_time_without_masking_a_selector_failure(self):
        self.findings = self.findings[1:]  # ARM is ranked, AMD is not.
        resolved = dict(self.workload, platform=AMD64)
        rows = [
            dict(resolved, workload="later", observed_at=LATER),
            dict(resolved, workload="equal", observed_at="2026-12-09T12:00:00-07:00"),
            dict(resolved, workload="old", observed_at=STALE),
            dict(self.workload, workload="ambiguous", observed_at=LATER),
            dict(self.workload, workload="joined", running_digest=ARM, observed_at=LATER),
        ]
        result = self.run_cli(rows)
        pending = result["inventory_matching"]["unmatched_workloads"]
        self.assertEqual({row["workload"]: row["reason"] for row in pending}, {
            "later": "inventory_observed_after_evaluation_time",
            "equal": "no_ranked_finding_for_asset",
            "old": "no_ranked_finding_for_asset",
            "ambiguous": "workload_platform_unresolved",
        })
        self.assertEqual({row["workload"]: row["context_state"] for row in pending}, {
            "later": "future", "equal": "fresh", "old": "stale", "ambiguous": "future",
        })
        # One requested index counted once; only the identity joined, not live evidence.
        diagnostics = result["diagnostics"]
        self.assertEqual(diagnostics["workload_inventory_assets_matched"], 1)
        self.assertEqual(diagnostics["workload_inventory_assets_unmatched"], 0)
        evidence, = result["queue"][0]["evidence"]
        self.assertEqual(evidence["context_state"], "future")
        self.assertFalse(evidence["workload_live_confirmed"])
        self.assertIsNone(evidence["owner"])

    def test_plain_inventory_diagnoses_future_images_and_hosts_without_changing_queue(self):
        self.findings.append(finding(3, HOST_1, advisory=cve(1)))
        current = [target(HOST_1, "running-host")]
        baseline = self.run_cli(current, with_map=False)
        rows = current + [target(HOST_2, "later-host", observed_at=LATER),
                          target(f"{REPO}@{NEXT}", "later-image", kind=ECR, observed_at=LATER)]
        result = self.run_cli(rows, with_map=False)
        self.assertEqual(result["queue"], baseline["queue"])
        self.assertEqual(result["diagnostics"]["workload_inventory_assets_unmatched"], 2)
        self.assertEqual({r["workload"]: r["reason"] for r in result["inventory_matching"]["unmatched_workloads"]},
                         {key: "inventory_observed_after_evaluation_time" for key in ("later-host", "later-image")})
        api = diagnose(self.root / "findings.json", workloads=self.root / "work.json",
                       policy=Policy(time(T, "as_of")))
        self.assertEqual(api["inventory_matching"], result["inventory_matching"])
        metrics = self.run_cli(rows, fmt="metrics-jsonl", with_map=False)
        self.assertNotIn("inventory_matching", metrics)
        self.assertNotIn("later-host", json.dumps(metrics))
