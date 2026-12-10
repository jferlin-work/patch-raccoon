"""Content-addressed fictional build records, tested through the normal offline entry points."""

import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from make_demo import ACCOUNT, ECR, REGION, T, finding


ROOT = Path(__file__).resolve().parents[1]
REPO = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/example/app"
BASE_URI = "pkg:docker/example/base@stable"
BUILD_TYPE = "https://build.example.invalid/container/v1"
BUILDER = "https://build.example.invalid/worker"
OCI = "application/vnd.oci.image."


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class BuildLineageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.blobs = self.root / "blobs"
        self.blobs.mkdir()
        self.output = self.root / "lineage.json"
        self.route_file = self.root / "routes.json"
        self.receipt_file = self.root / "receipts.json"
        self.base_layer, self.app_layer = [self.layer(name) for name in (b"base", b"app")]
        self.base = self.image([self.base_layer])
        self.final = self.image([self.base_layer, self.app_layer], annotation=self.base)
        self.route = dict(image_repository=REPO, base_uri=BASE_URI, base_digest=self.base,
                          builder_id=BUILDER, build_type=BUILD_TYPE, base_owner="example-team", base_target="base/stable")
        self.stmt = {"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
                     "subject": [{"name": REPO, "digest": {"sha256": self.final[7:]}}],
                     "predicate": {"buildDefinition": {"buildType": BUILD_TYPE, "resolvedDependencies": [
                         {"uri": BASE_URI, "digest": {"sha256": self.base[7:]}}]}, "runDetails": {"builder": {"id": BUILDER}}}}
        self.receipt = dict(image=REPO + "@" + self.final, subject_name=REPO,
                            final_base_digest=self.base, final_base_uri=BASE_URI, statement_digest=self.store(self.stmt))

    def store(self, obj):
        raw = json.dumps(obj, sort_keys=True).encode()
        value = sha(raw)
        (self.blobs / value[7:]).write_bytes(raw)
        return value

    def layer(self, text):
        compressed = gzip.compress(text, mtime=0)
        return ({"mediaType": OCI + "layer.v1.tar+gzip", "digest": sha(compressed), "size": len(compressed)}, sha(text))

    def image(self, layers, *, arch="amd64", annotation=None, label=None):
        config = {"os": "linux", "architecture": arch, "rootfs": {"type": "layers", "diff_ids": [v for _, v in layers]}}
        if label:
            config["config"] = {"Labels": {"example": label}}
        cid = self.store(config)
        doc = {"schemaVersion": 2, "mediaType": OCI + "manifest.v1+json",
               "config": {"mediaType": OCI + "config.v1+json", "digest": cid,
                          "size": (self.blobs / cid[7:]).stat().st_size}, "layers": [d for d, _ in layers]}
        if annotation:
            doc["annotations"] = {"org.opencontainers.image.base.digest": annotation}
        return self.store(doc)

    def use_image(self, identifier):
        self.receipt["image"] = REPO + "@" + identifier
        self.stmt["subject"][0]["digest"]["sha256"] = identifier[7:]
        self.receipt["statement_digest"] = self.store(self.stmt)

    def cli(self, *args, rc=0):
        env = {"HOME": str(self.root), "PATH": "", "PYTHONPATH": str(ROOT)}
        p = subprocess.run([sys.executable, "-B", "-S", *args], cwd=self.root, env=env, capture_output=True,
                           text=True, timeout=10)
        self.assertEqual(p.returncode, rc, p.stdout + p.stderr)
        return p.stdout + p.stderr

    def convert(self, *, rc=0, receipts=None, routes=None):
        self.receipt_file.write_text(json.dumps({"format": "patch-raccoon/build-receipts/v1",
                                                "receipts": receipts if receipts is not None else [self.receipt]}))
        self.route_file.write_text(json.dumps({"format": "patch-raccoon/build-routes/v1",
                                              "routes": routes if routes is not None else [self.route]}))
        msg = self.cli("-m", "contrib.build_lineage", "--receipts", self.receipt_file, "--routes", self.route_file,
                       "--blobs", self.blobs, "--output", self.output, rc=rc)
        self.assertNotIn(REPO, msg)
        if rc:
            self.assertEqual(self.output.read_text(), "last good")
        return msg

    def test_converts_only_inherited_hashes_and_routes_real_cli_and_saved_run(self):
        self.convert(receipts=[self.receipt, self.receipt])
        bindings = json.loads(self.output.read_text())["bindings"]
        self.assertEqual({b["source_layer_hash"] for b in bindings}, {self.base_layer[0]["digest"], self.base_layer[1]})
        self.assertEqual(len(bindings), 2)
        if os.name == "posix":
            self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        findings = []
        for i, layer in enumerate((self.base_layer[1], self.app_layer[1]), 1):
            row = finding(i, "example/app@" + self.final, kind=ECR, package=f"sample-{i}")
            row["packageVulnerabilityDetails"]["vulnerablePackages"][0]["sourceLayerHash"] = layer
            findings.append(row)
        scan = self.root / "scan.json"
        scan.write_text(json.dumps({"findings": findings}))
        args = ("-m", "patchqueue", "--findings", scan, "--as-of", T)
        before = json.loads(self.cli(*args))
        after = json.loads(self.cli(*args, "--base-lineage", self.output))
        self.assertEqual(before["base_layers"]["rebuild_recommendations"], [])
        build, = after["base_layers"]["rebuild_recommendations"]
        self.assertEqual([p["package"] for p in build["components"]], ["sample-1"])
        self.assertEqual(build["base_target"], "base/stable")
        self.assertEqual(before["queue"], after["queue"])
        self.assertEqual(self.cli(*args, "--format", "metrics-jsonl"),
                         self.cli(*args, "--base-lineage", self.output, "--format", "metrics-jsonl"))
        self.cli(ROOT / "start.py", "connect", "--source", "file", "--file", scan, "--destination", "none",
                 "--base-lineage", self.output, "--save", "team")
        self.cli(ROOT / "start.py", "run", "team")
        saved, = self.root.glob("private/run-*/queue.json")
        self.assertEqual(json.loads(saved.read_text())["base_layers"], after["base_layers"])

    def test_compiler_only_or_sibling_and_wrong_prefix_leave_last_good_output(self):
        self.output.write_text("last good")
        for image in (self.image([self.app_layer]), self.image([self.base_layer], arch="arm64"),
                      self.image([self.app_layer, self.base_layer]),
                      self.image([(self.base_layer[0], self.app_layer[1])])):
            self.use_image(image)
            self.convert(rc=2)

    def test_config_only_variant_and_ancestor_are_not_proof_of_final_base(self):
        self.output.write_text("last good")
        other = self.image([self.base_layer], label="compiler-only")
        self.stmt["predicate"]["buildDefinition"]["resolvedDependencies"].append(
            {"uri": "pkg:docker/example/compiler", "digest": {"sha256": other[7:]}})
        self.use_image(self.image([self.base_layer, self.app_layer], annotation=other))
        self.convert(rc=2)
        # The same subject cannot be attributed to two bases even if both are inputs
        # with identical layer chains and both routes are configured.
        self.use_image(self.image([self.base_layer, self.app_layer]))
        second = dict(self.receipt, final_base_uri="pkg:docker/example/compiler", final_base_digest=other)
        other_route = dict(self.route, base_uri=second["final_base_uri"], base_digest=other, base_target="other")
        for receipts in ([self.receipt, second], [second, self.receipt]):
            self.convert(rc=2, receipts=receipts, routes=[self.route, other_route])
        self.use_image(self.image([self.base_layer], label="config-only-child"))
        self.convert()  # Equal layer counts are valid for a distinct config-only child.

    def test_hash_in_app_and_base_is_ambiguous_in_either_representation(self):
        for app in (self.base_layer, (self.app_layer[0], self.base_layer[0]["digest"])):
            self.use_image(self.image([self.base_layer, app], annotation=self.base))
            self.convert()
            hashes = {b["source_layer_hash"] for b in json.loads(self.output.read_text())["bindings"]}
            app_hashes = {app[0]["digest"], app[1]}
            self.assertEqual(hashes, {self.base_layer[0]["digest"], self.base_layer[1]} - app_hashes)

    def test_unapproved_scope_wrong_subject_builder_or_material_rejected(self):
        self.output.write_text("last good")
        self.convert(rc=2, receipts=[dict(self.receipt, image=self.receipt["image"].replace("example/app", "other/app"))])
        self.convert(rc=2, routes=[dict(self.route, builder_id="different")])
        self.convert(rc=2, routes=[dict(self.route, build_type="different")])
        self.convert(rc=2, receipts=[dict(self.receipt, subject_name="different")])
        original = copy.deepcopy(self.stmt)
        for materials in ([], [{"uri": BASE_URI, "digest": {"sha256": self.final[7:]}}],
                          [*original["predicate"]["buildDefinition"]["resolvedDependencies"],
                           {"uri": BASE_URI, "digest": {"sha256": self.final[7:]}}]):
            self.stmt["predicate"]["buildDefinition"]["resolvedDependencies"] = materials
            self.receipt["statement_digest"] = self.store(self.stmt)
            self.convert(rc=2)

    def test_modified_statement_manifest_or_config_preserves_output(self):
        self.output.write_text("last good")
        cfg = json.loads((self.blobs / self.final[7:]).read_text())["config"]["digest"]
        for identifier in (self.receipt["statement_digest"], self.final, self.base, cfg):
            path = self.blobs / identifier[7:]
            raw = path.read_bytes()
            path.write_bytes(raw + b" ")
            self.convert(rc=2)
            path.write_bytes(raw)

    def test_mixed_batch_index_and_named_base_conflicts_fail_atomically(self):
        self.output.write_text("last good")
        self.convert(rc=2, receipts=[])
        self.convert(rc=2, receipts=[self.receipt, dict(self.receipt, statement_digest=sha(b"missing"))])
        self.use_image(self.store({"schemaVersion": 2, "mediaType": OCI + "index.v1+json", "manifests": []}))
        self.convert(rc=2)
        manifest = json.loads((self.blobs / self.final[7:]).read_text())
        manifest["annotations"]["org.opencontainers.image.base.name"] = "example/base:stable"
        self.use_image(self.store(manifest))
        self.convert(rc=2)
        self.convert(rc=2, routes=[dict(self.route, base_name="example/compiler:stable")])
        self.convert(routes=[dict(self.route, base_name="example/base:stable")])

    def test_wrong_or_multiple_subjects_and_unsupported_statements_are_rejected(self):
        self.output.write_text("last good")
        original = copy.deepcopy(self.stmt)
        for change in ({"subject": []}, {"subject": original["subject"] * 2},
                       {"subject": [{"name": REPO, "digest": {"sha256": self.base[7:]}}]},
                       {"predicateType": "https://slsa.dev/provenance/v0.2"},
                       {"_type": "unverified", "verified": True}):
            self.receipt["statement_digest"] = self.store({**original, **change})
            self.convert(rc=2)

    def test_explicit_pins_in_names_must_match_structured_digests(self):
        self.output.write_text("last good")
        pinned = "oci://registry.example.invalid/example/base@" + self.final
        self.receipt["final_base_uri"] = self.route["base_uri"] = pinned
        self.stmt["predicate"]["buildDefinition"]["resolvedDependencies"][0]["uri"] = pinned
        self.receipt["statement_digest"] = self.store(self.stmt)
        self.convert(rc=2)
        correct = pinned.replace(self.final, self.base)
        self.receipt["final_base_uri"] = self.route["base_uri"] = correct
        self.stmt["predicate"]["buildDefinition"]["resolvedDependencies"][0]["uri"] = correct
        for pin in (self.base, self.base.replace(":", "%3A") + "?platform=linux%2Famd64", "sha256:short"):
            self.receipt["subject_name"] = self.stmt["subject"][0]["name"] = REPO + "@" + pin
            self.receipt["statement_digest"] = self.store(self.stmt)
            self.convert(rc=2)
        self.receipt["subject_name"] = self.stmt["subject"][0]["name"] = REPO + "@" + self.final
        self.receipt["statement_digest"] = self.store(self.stmt)
        self.convert(rc=2, routes=[dict(self.route, base_name=pinned)])
        self.convert()

    def test_two_platform_images_share_one_rebuild_and_keep_separate_actions(self):
        second_repo = REPO + "-worker"
        second_final = self.image([self.base_layer, self.layer(b"worker")], annotation=self.base)
        second_statement = dict(self.stmt, subject=[{"name": second_repo, "digest": {"sha256": second_final[7:]}}])
        second = dict(self.receipt, image=second_repo + "@" + second_final, subject_name=second_repo,
                      statement_digest=self.store(second_statement))
        routes = [self.route, dict(self.route, image_repository=second_repo)]
        self.convert(receipts=[self.receipt, second], routes=routes)
        first = self.output.read_bytes()
        self.convert(receipts=[second, self.receipt, second], routes=list(reversed(routes)))
        self.assertEqual(self.output.read_bytes(), first)
        findings = []
        for n, ref in enumerate((self.receipt["image"], second["image"]), 1):
            row = finding(n, ref.split("/", 1)[1], kind=ECR)
            row["packageVulnerabilityDetails"]["vulnerablePackages"][0]["sourceLayerHash"] = self.base_layer[0]["digest"]
            findings.append(row)
        scan = self.root / "scan.json"
        scan.write_text(json.dumps({"findings": findings}))
        args = ("-m", "patchqueue", "--findings", scan, "--as-of", T)
        before = json.loads(self.cli(*args))
        after = json.loads(self.cli(*args, "--base-lineage", self.output))
        rebuild, = after["base_layers"]["rebuild_recommendations"]
        self.assertEqual(rebuild["platform_images"], 2)
        self.assertEqual(len(before["queue"]), 2)
        self.assertEqual(before["queue"], after["queue"])

    def test_signed_builder_and_build_type_match_policy_exactly(self):
        self.output.write_text("last good")
        original = copy.deepcopy(self.stmt)
        for suffix in (" ", "\n"):
            for key in ("builder", "buildType"):
                stmt = copy.deepcopy(original)
                if key == "builder":
                    stmt["predicate"]["runDetails"]["builder"]["id"] += suffix
                else:
                    stmt["predicate"]["buildDefinition"]["buildType"] += suffix
                self.receipt["statement_digest"] = self.store(stmt)
                self.convert(rc=2)
