"""Offline routing preview regression tests with fictional scanner, config and tag receipts."""
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, AS_OF, EC2, ECR, HOST_1, HOST_2, REGION, STALE, WEB, finding, target
from patchqueue.routing import ECR_REPOSITORY, MANIFEST, POLICY, PREVIEW, RESOURCES
from test_brief import cli

DARK = "example-worker@sha256:" + "b" * 64
DARK2 = "example-worker@sha256:" + "c" * 64
BASE = "example-base@sha256:" + "d" * 64
LAYER = "sha256:" + "e" * 64
SCOPE_PIN = "7" * 64
TAG_KEYS = ["App", "Environment", "Impact", "OnCall", "Owner", "Team"]


def app(i, resource=WEB, **kwargs):
    fields = {"kind": ECR, "package": "fictional-wheel", "manager": "PYTHON", "fixed": "3.0.0",
              "path": "/app/site-packages/fictional_wheel-1.2.3.dist-info/METADATA"}
    return finding(i, resource, **(fields | kwargs))


def rule(kind, owner="fallback", **fields):
    return {"id": kind, "fix_kind": kind, "owner": owner, "destination": "jira:DEMO",
            "issue_type": "Task", "labels": ["patch"], **fields}


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.tags = self.root / "snapshot"
        self.tags.mkdir()
        self.rules = self.root / "rules.json"
        self.scan = self.root / "scan.json"
        self.output = self.root / "preview.json"
        self.config = {
            "schema": POLICY, "default_owner": "triage",
            "tags": {"default": {"owner": {"Owner": {"owner_code": "app-team", "other_code": "other-team"}},
                                 "team": {"Team": {"team_code": "app-team", "alternate_code": "other-team"}},
                                 "app": {"App": {"app_code": "app-team"}},
                                 "environment": {"Environment": {"prod_code": "prod"}},
                                 "criticality": {"Impact": {"tier_code": "crown_jewel"}}},
                     "host_patch": {"owner": {"OnCall": {"host_code": "platform"}}}},
            "rules": [rule("app_dependency"), rule("host_patch"), rule("bundled_binary"),
                      rule("base_rebuild"), rule("retirement")],
        }

    def write(self, path, data):
        path.write_text(json.dumps(data))
        return path

    def receipt(self, *, repos=None, hosts=None, complete=True, keys=TAG_KEYS, stamp=None, **manifest_fields):
        resources = [{"kind": kind, "id": identity, "tags": tags}
                     for kind, scopes in [(ECR_REPOSITORY, repos), (EC2, hosts)]
                     for identity, tags in (scopes or {}).items()]
        raw = self.write(self.tags / "resources.json", {"schema": RESOURCES, "resources": resources}).read_bytes()
        coverage = {ECR_REPOSITORY: "not_requested" if repos is None else "complete" if complete else "partial",
                    EC2: "not_requested" if hosts is None else "complete", ECR: "not_requested"}
        manifest = {"schema": MANIFEST, "account": ACCOUNT, "region": REGION,
                    "observed_at": stamp or AS_OF.isoformat(), "resources_sha256": sha256(raw).hexdigest(),
                    "resource_count": len(resources), "complete": complete, "coverage": coverage,
                    "scope_sha256": SCOPE_PIN, **manifest_fields}
        if keys is not None:
            manifest["tag_keys"] = keys
        self.write(self.tags / "manifest.json", manifest)

    def preview(self, findings, *, options=(), tags=True, ok=True, raw=False, pin=SCOPE_PIN):
        self.write(self.scan, {"findings": findings})
        self.write(self.rules, self.config)
        args = ["--findings", self.scan, "--as-of", AS_OF.isoformat(), *options]
        if raw:
            return json.loads(cli(*args).stdout)
        args.extend(["--format", "routing-json", "--routing-policy", self.rules, "--output", self.output])
        if tags:
            args.extend(["--resource-tags-dir", self.tags])
            if pin is not None:
                args.extend(["--resource-tag-scope-sha256", pin])
        result = cli(*args, check=ok)
        if ok:
            self.assertEqual((result.stdout, result.stderr), ("", ""))
            return json.loads(self.output.read_bytes())
        return result

    def test_generic_executable_is_review_only_and_does_not_recommend_a_component_patch(self):
        generic = [app(i, manager="GENERIC", package="go/stdlib",
                       path=path, fixed="1.99") for i, path in enumerate((
            "/usr/local/bin/helm", "/demo/bin/moon-tool", "/app/bin/go.mod",
            "/app/bin/Gemfile", "/app/bin/Brewfile", "/app/bin/PKG-INFO", "/app/bin/Packages",
            "/var/lib/dpkg/status", "/app/component",
            "/usr/bin/../bin/helm", "https://sample.invalid/usr/bin/helm",
        ), 1)]
        no_fix = app(13, manager="GENERIC", package="go/stdlib", path="/usr/bin/docker", fixed="NotAvailable")
        result = self.preview([*generic, no_fix], tags=False)
        bundled = [row for row in result["items"] if row["fix_kind"] == "bundled_binary"]
        self.assertEqual(len(bundled), 3)
        for row in bundled:
            self.assertIs(row["binary_verified"], False)
            self.assertEqual((row["status"], row["owner"]), ("review_required", "fallback"))
            self.assertIn("generic_executable_unverified", row["review_reasons"])
            self.assertIn("update the upstream tool release", row["review_next_step"])
        raw = self.preview([*generic, no_fix], raw=True)
        self.assertEqual({row["id"] for row in bundled},
                         {row["id"] for row in raw["queue"] if row["evidence"][0]["path"]
                          in {"/usr/local/bin/helm", "/demo/bin/moon-tool", "/usr/bin/docker"}})
        self.assertTrue(all(row["evidence_kind"] == "unknown" for row in raw["queue"]))
        self.write(self.scan, {"findings": [generic[0]]})
        for fmt in ("brief", "text", "markdown"):
            cli("--findings", self.scan, "--as-of", AS_OF.isoformat(), "--format", fmt, "--output", self.output)
            rendered = self.output.read_text()
            self.assertIn("update the upstream tool release", rendered)
            self.assertNotIn("Review the update to 1.99", rendered)
            if fmt == "brief":
                self.assertIn("unverified clue", rendered)

    def test_tag_rule_default_provenance_and_inventory_overlay_do_not_change_queue(self):
        self.receipt(repos={"web": {"Owner": "owner_code", "Team": "team_code", "App": "app_code",
                                    "Environment": "prod_code", "Impact": "tier_code"},
                            "example-worker": {}}, hosts={HOST_1: {"OnCall": "host_code"}})
        scan = [app(1), app(2, DARK), app(3, DARK2, fixed=None), finding(4, HOST_1)]
        inventory = self.write(self.root / "inventory.json", {"workloads": [
            target(WEB, "fictional-service", kind=ECR, owner=None, env="nonprod", criticality="unknown")
        ]})
        args = ("--workloads", inventory)
        baseline = self.preview(scan, tags=False, raw=True, options=args)
        report = self.preview(scan, options=args)
        self.assertEqual(report["schema"], PREVIEW)
        self.assertEqual(report["queue_sha256"],
                         sha256(json.dumps(baseline["queue"], ensure_ascii=False, separators=(",", ":"),
                                           sort_keys=True).encode()).hexdigest())
        self.assertEqual(self.preview(scan, tags=False, raw=True, options=args), baseline)
        routes = {r["scopes"][0]["asset"]["id"]: r for r in report["items"]}
        tagged = routes[WEB]
        self.assertEqual((tagged["owner"], tagged["owner_source"], tagged["route"]["destination"]),
                         ("app-team", "tag", "jira:DEMO"))
        scope, = tagged["scopes"]
        self.assertEqual(scope["tag_resource"], {"kind": ECR_REPOSITORY, "account": ACCOUNT, "region": REGION, "id": "web"})
        self.assertEqual(scope["environment"], {"value": "nonprod", "source": "inventory", "state": "conflict"})
        self.assertEqual(scope["criticality"], {"value": "crown_jewel", "source": "tag", "keys": ["Impact"]})
        self.assertEqual((routes[DARK]["owner"], routes[DARK]["owner_source"]), ("fallback", "rule"))
        self.assertEqual((routes[DARK2]["owner"], routes[DARK2]["owner_source"], routes[DARK2]["route"]),
                         ("triage", "default", None))
        self.assertEqual((routes[HOST_1]["owner"], routes[HOST_1]["fix_kind"]), ("platform", "host_patch"))
        self.assertEqual(report["counts"]["owner_review_by_reason"], {"owner_tags_missing": 2})
        self.assertNotIn("owner_code", self.output.read_text())
        self.assertNotIn("tier_code", self.output.read_text())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)

    def test_conflicts_prevent_a_route_without_discarding_explicit_inventory(self):
        self.config["rules"].append(rule("host_patch", "second-fallback", id="alternate", destination="gh:other/repo"))
        self.receipt(repos={"web": {"Owner": "owner_code", "Team": "alternate_code"}},
                     hosts={HOST_1: {}, HOST_2: {"OnCall": "host_code", "Team": "alternate_code"}})
        inventory = self.write(self.root / "inventory.json", {"workloads": [
            target(WEB, "fictional-service", kind=ECR, owner="inventory-owner"),
        ]})
        # Distinct actions on the same asset must report the ownership gap only once.
        report = self.preview([app(1), app(2, package="other-wheel",
                            path="/app/site-packages/other_wheel-1.2.3.dist-info/METADATA"),
                           finding(3, HOST_1), finding(4, HOST_2)], options=("--workloads", inventory))
        self.assertTrue(all(r["status"] == "conflict" and r["route"] is None for r in report["items"]))
        self.assertEqual({r["owner"] for r in report["items"] if r["fix_kind"] == "app_dependency"},
                         {"inventory-owner"})
        self.assertEqual(report["counts"]["owner_review_assets"], 3)
        self.assertEqual(report["counts"]["owner_review_by_reason"]["owner_tags_conflicting"], 2)
        self.assertEqual(report["counts"]["owner_review_by_reason"]["owner_tags_missing"], 1)
        self.assertIn("routing_rule_owners_conflict", self.output.read_text())

    def test_partial_stale_future_out_of_scope_or_uncollected_tags_do_not_prove_absence(self):
        for kwargs in (
            {"complete": False}, {"stamp": STALE}, {"account": "222222222222"},
            {"stamp": (AS_OF + timedelta(hours=1)).isoformat()},
            {"keys": ["Owner"]}, {"keys": None}, {"repos": {"another-repo": {}}},
        ):
            with self.subTest(kwargs=kwargs):
                self.receipt(**({"repos": {"web": {}}} | kwargs))
                result = self.preview([app(1)])
                item, = result["items"]
                self.assertEqual(item["owner_source"], "rule")
                self.assertEqual(result["counts"]["owner_review_by_reason"], {"owner_tags_unavailable": 1})

    def test_validation_and_atomicity_fail_closed(self):
        self.receipt(repos={"web": {}})
        fixtures = [app(1)]
        self.preview(fixtures)
        baseline = self.output.read_bytes()
        self.tags.joinpath("resources.json").write_text("{}")
        result = self.preview(fixtures, ok=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("SHA-256 differs", result.stderr)
        self.assertEqual(self.output.read_bytes(), baseline)
        self.receipt(repos={"web": {}})
        metadata = json.loads((self.tags / "manifest.json").read_text())
        self.write(self.tags / "manifest.json", metadata | {"resource_count": 18})
        self.assertIn("count differs", self.preview(fixtures, ok=False).stderr)
        self.receipt(repos={"web": {}})
        for args in (
            ["--routing-policy", self.rules, "--format", "metrics-jsonl"],
            ["--format", "routing-json", "--routing-policy", self.rules],
            ["--format", "routing-json", "--routing-policy", self.rules, "--output", self.rules],
            ["--format", "routing-json", "--routing-policy", self.rules, "--resource-tags-dir", self.tags,
             "--output", self.tags / "resources.json"],
            ["--format", "routing-json", "--routing-policy", self.rules, "--output", self.output,
             "--handoff-target", "unapproved"],
        ):
            with self.subTest(args=args):
                result = cli("--findings", self.scan, *args, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
        self.assertEqual(self.output.read_bytes(), baseline)

    def test_exact_rule_uses_reported_digest_not_a_mutable_image_label(self):
        self.config["rules"] = [rule("app_dependency", match={"kind": ECR, "id": WEB})]
        result = self.preview([app(1), app(2, DARK)], tags=False)
        targeted = {row["scopes"][0]["asset"]["id"]: row for row in result["items"]}
        self.assertEqual(targeted[WEB]["owner_source"], "rule")
        self.assertEqual(targeted[DARK]["owner_source"], "default")

    def test_unverified_inspector_image_does_not_route_on_digest_shaped_identity(self):
        self.receipt(repos={"web": {"Owner": "owner_code", "Environment": "prod_code", "Impact": "tier_code"}})
        self.config["rules"] = [rule("app_dependency", match={"kind": ECR, "id": WEB})]
        for contradiction in ("registry", "arn_repository"):
            with self.subTest(contradiction=contradiction):
                row = app(1)
                resource, = row["resources"]
                if contradiction == "registry":
                    resource["details"]["awsEcrContainerImage"]["registry"] = "222222222222"
                else:
                    resource["id"] = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/other/{WEB.split('@')[1]}"
                ranked, = self.preview([row], raw=True)["queue"]
                evidence, = ranked["evidence"]
                self.assertEqual(evidence["asset"]["id"], WEB)
                self.assertEqual(evidence["remediation_surface"], "ecr_image_build")
                self.assertIn("unverified_resource", evidence)
                route, = self.preview([row])["items"]
                self.assertEqual((route["id"], route["fix_kind"], route["owner_source"], route["route"]),
                                 (ranked["id"], "unclassified", "default", None))
                scoped, = route["scopes"]
                self.assertEqual(scoped["tag_capture_state"], "resource_identity_unavailable")
                self.assertIsNone(scoped["tag_resource"])
                self.assertEqual(scoped["environment"]["value"], "unknown")
                self.assertEqual(scoped["criticality"]["value"], "unknown")

    def test_scope_pin_is_independent_before_using_tags_or_asserting_absence(self):
        self.receipt(repos={"web": {"Owner": "owner_code"}, "example-worker": {}})
        scan = [app(1), app(2, DARK)]
        report = self.preview(scan, pin=None)
        self.assertEqual(report["resource_tags"]["scope_pin_state"], "unpinned")
        self.assertEqual({row["owner_source"] for row in report["items"]}, {"rule"})
        self.assertEqual(report["counts"]["owner_review_by_reason"], {"owner_tags_unavailable": 2})
        baseline = self.output.read_bytes()
        result = self.preview(scan, pin="a" * 64, ok=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("differs from the reviewed roster pin", result.stderr)
        self.assertEqual(self.output.read_bytes(), baseline)
        manifest = self.tags / "manifest.json"
        data = json.loads(manifest.read_text())
        del data["scope_sha256"]
        self.write(manifest, data)
        self.assertEqual(self.preview(scan, ok=False).returncode, 2)
        self.assertEqual(self.output.read_bytes(), baseline)

    def test_tag_precedence_preserves_conflict_detail_and_blocks_unmapped_winner(self):
        self.receipt(repos={"web": {"Owner": "owner_code", "Team": "alternate_code"}})
        strict = self.preview([app(1)])["items"][0]
        self.assertEqual(strict["status"], "conflict")
        self.assertEqual(strict["scopes"][0]["owner_tag_resolution"]["conflicting_values"], [
            {"role": "owner", "key": "Owner", "value": "owner_code", "mapped_owner": "app-team"},
            {"role": "team", "key": "Team", "value": "alternate_code", "mapped_owner": "other-team"},
        ])
        self.config["owner_precedence"] = ["owner", "team", "app"]
        chosen = self.preview([app(1)])["items"][0]
        self.assertEqual((chosen["status"], chosen["owner"]), ("resolved", "app-team"))
        self.assertEqual(chosen["scopes"][0]["owner_tag_resolution"]["selected_role"], "owner")
        self.receipt(repos={"web": {"Owner": "unexpected-value", "Team": "team_code"}})
        blocked = self.preview([app(1)])["items"][0]
        self.assertEqual(blocked["status"], "conflict")
        self.assertEqual(blocked["scopes"][0]["owner_tag_resolution"]["unmapped_keys"], ["Owner"])
        self.assertNotIn("unexpected-value", self.output.read_text())
        self.config["owner_precedence"] = ["owner", "owner", "app"]
        self.assertIn("owner_precedence", self.preview([app(1)], ok=False).stderr)

    def test_likely_base_review_routes_without_becoming_delivery_candidate(self):
        from contrib.ticket_plan import select_route

        self.config["rules"].append(rule("likely_base_image"))
        self.receipt(repos={"example-base": {"Owner": "owner_code"}})
        image = finding(1, BASE, kind=ECR, manager="OS", package="sample-os")
        host = finding(2, HOST_1, kind=EC2, manager="OS", package="sample-os")
        baseline = self.preview([image, host], raw=True)
        preview = self.preview([image, host])
        items = {item["fix_kind"]: item for item in preview["items"]}
        self.assertEqual(preview["queue_sha256"], self.preview([image, host], tags=False)["queue_sha256"])
        self.assertFalse(baseline["base_layers"]["rebuild_recommendations"])
        self.assertIn("host_patch", items)
        item = items["likely_base_image"]
        self.assertEqual((item["status"], item["owner"]), ("review_required", "app-team"))
        self.assertFalse(item["lineage_verified"])
        self.assertEqual(item["route"]["destination"], "jira:DEMO")
        held = {}
        self.assertIsNone(select_route({item["id"]: item}, None, item["id"], set(), held))
        self.assertEqual(held[item["id"]], "route_not_resolved")

    def test_same_owner_key_disagrees_across_grouped_scopes(self):
        from patchqueue.routing import preview

        self.config["owner_precedence"] = ["owner", "team", "app"]
        self.receipt(repos={"web": {"Owner": "owner_code"}, "example-worker": {"Owner": "other_code"}})
        report = self.preview([app(1), app(2, DARK)], raw=True)
        first, second = report["queue"]
        first["evidence"].extend(second["evidence"])
        report["queue"] = [first]
        self.write(self.rules, self.config)
        item, = preview(report, self.rules, self.tags, SCOPE_PIN)["items"]
        self.assertEqual(item["status"], "conflict")
        self.assertIsNone(item["route"])
        self.assertIn("scope_owner_conflict", item["review_reasons"])
        self.assertEqual([entry["scope_number"] for entry in item["owner_conflicts"]], [1, 2])
        self.assertEqual({v["value"] for entry in item["owner_conflicts"] for v in entry["mapped_values"]},
                         {"owner_code", "other_code"})
        values = [tag for scope in item["scopes"]
                  for tag in scope["owner_tag_resolution"]["scope_owner_values"]]
        self.assertEqual({(tag["key"], tag["value"], tag["mapped_owner"]) for tag in values},
                         {("Owner", "owner_code", "app-team"), ("Owner", "other_code", "other-team")})

    def test_alternate_image_formats_require_os_evidence_and_exact_identity(self):
        from patchqueue.routing import preview

        image = "example.org/demo@sha256:" + "a" * 64
        vulns = [{"VulnerabilityID": "CVE-2099-9910", "Severity": "HIGH", "PkgName": "fiction-openssl",
                  "InstalledVersion": "1.0", "FixedVersion": "1.1"}]
        trivy = {"SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": image,
                 "Metadata": {"RepoDigests": [image]}, "Results": [
                     {"Class": "os-pkgs", "Type": "debian", "Vulnerabilities": vulns},
                     {"Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
                         dict(vulns[0], PkgName="fiction-npm", VulnerabilityID="CVE-2099-9911")]},
                 ]}
        self.config["rules"].append(rule("likely_base_image"))
        self.write(self.rules, self.config)
        def route_file(path):
            report = json.loads(cli("--findings", path, "--as-of", AS_OF.isoformat()).stdout)
            return preview(report, self.rules)["items"]
        trivy_path = self.write(self.root / "trivy.json", trivy)
        items = route_file(trivy_path)
        candidate, = [item for item in items if item["fix_kind"] == "likely_base_image"]
        self.assertEqual(candidate["status"], "review_required")
        self.assertFalse(candidate["lineage_verified"])
        self.assertEqual(candidate["owner"], "fallback")
        unbound = route_file(self.write(trivy_path, dict(trivy, Metadata={})))
        self.assertTrue(all(item["fix_kind"] == "unclassified" and
                            item["unclassified_reasons"] == ["artifact_identity_unverified"] for item in unbound))
        portable = Path(__file__).resolve().parents[1] / "examples" / "portable.json"
        candidate, = route_file(portable)
        self.assertEqual(candidate["fix_kind"], "likely_base_image")
        source = json.loads(portable.read_bytes())
        pkg = source["findings"][0]["package"]
        for manager in ("RPM", "deb", "dpkg", "APK", "unknown", "NPM"):
            with self.subTest(manager=manager):
                pkg.update(manager=manager, evidence_kind="unknown")
                item, = route_file(self.write(self.root / "portable.json", source))
                if manager in {"RPM", "deb", "dpkg"}:
                    self.assertEqual(item["fix_kind"], "likely_base_image")
                    self.assertEqual(item["status"], "review_required")
                else:
                    self.assertEqual(item["fix_kind"], "unclassified")
                    self.assertEqual(item["unclassified_reasons"], [
                        "language_package_evidence_not_confirmed" if manager == "NPM"
                        else "os_package_origin_not_established",
                    ])

    def test_base_build_retirement_and_bundle_are_distinct_existing_decisions(self):
        base = finding(1, BASE, kind=ECR, manager="OS", package="sample-os")
        base["packageVulnerabilityDetails"]["vulnerablePackages"][0]["sourceLayerHash"] = LAYER
        retire = finding(2, DARK, kind=ECR, manager="OS")
        binary = finding(3, WEB, kind=ECR, manager="NPM", package="nested-tool",
                         path="/usr/lib/node_modules/npm/node_modules/nested-tool/package.json")
        repo, digest = BASE.split("@")
        base_lineage = self.write(self.root / "lineage.json", {"format": "patch-raccoon/base-lineage/v1", "bindings": [{
            "account": ACCOUNT, "region": REGION, "repository": repo, "platform_digest": digest,
            "source_layer_hash": LAYER, "base_owner": "base-team", "base_target": "fiction/base",
            "base_manifest_digest": "sha256:" + "f" * 64,
        }]})
        inventory = self.write(self.root / "inventory.json", {"workloads": []})
        repo, digest = DARK.split("@")
        retirement = self.write(self.root / "retirement.json", {"format": "patch-raccoon/retirement-scope/v1",
            "observed_at": AS_OF.isoformat(), "workloads_sha256": sha256(inventory.read_bytes()).hexdigest(),
            "all_consumers_checked": True, "retention_checked": True, "images": [{
                "account": ACCOUNT, "region": REGION, "repository": repo, "platform_digest": digest,
            }]})
        self.receipt(repos={"example-worker": {"Owner": "owner_code"}, "example-base": {"Owner": "other_code"}})
        result = self.preview([base, retire, binary], options=("--base-lineage", base_lineage,
                          "--workloads", inventory, "--retirement-scope", retirement))
        by_kind = {row["fix_kind"]: row for row in result["items"]}
        self.assertEqual(by_kind["base_rebuild"]["owner_source"], "base_lineage")
        self.assertEqual(by_kind["base_rebuild"]["owner"], "base-team")
        self.assertTrue(by_kind["base_rebuild"]["id"].startswith("base:"))
        self.assertEqual(by_kind["retirement"]["owner"], "app-team")
        self.assertTrue(by_kind["retirement"]["id"].startswith("retire:"))
        self.assertEqual(by_kind["bundled_binary"]["owner"], "fallback")
        self.assertIn("unclassified", by_kind, "A layer without mapped base ownership is not a base rebuild")

    def test_owner_and_rule_assignees_validation_and_compatibility(self):
        from patchqueue.inputs import InputError
        from patchqueue.routing import read_rules

        self.config["owner_assignees"] = {"app-team": ["alice"], "platform": ["bob"]}
        self.config["rules"] = [
            rule("app_dependency", owner="app-team"),
            rule("host_patch", owner="platform", assignees=["carol", "dave"]),
        ]
        self.receipt(repos={"example-web": {"Owner": "owner_code"}}, hosts={HOST_1: {"OnCall": "host_code"}})
        result = self.preview([app(1), finding(2, HOST_1)])
        by_kind = {row["fix_kind"]: row for row in result["items"]}
        self.assertEqual(by_kind["app_dependency"]["route"]["assignees"], ["alice"])
        self.assertEqual(by_kind["host_patch"]["route"]["assignees"], ["carol", "dave"])
        self.assertEqual(len(read_rules(self.rules)), 4)

        # No assignees configured keeps exact legacy 3-key route object.
        self.config.pop("owner_assignees")
        self.config["rules"] = [rule("host_patch", owner="platform")]
        legacy = self.preview([finding(2, HOST_1)])
        self.assertEqual(set(legacy["items"][0]["route"]), {"destination", "issue_type", "labels"})

        # Conflicting rule assignees on the same scope hold the proposal.
        self.config["rules"] = [
            rule("host_patch", owner="platform", id="h1", assignees=["alice"]),
            rule("host_patch", owner="platform", id="h2", assignees=["bob"]),
        ]
        held = self.preview([finding(2, HOST_1)])
        self.assertIsNone(held["items"][0]["route"])
        self.assertEqual(held["items"][0]["status"], "conflict")
        self.assertIn("routing_rule_destinations_or_fields_conflict", held["items"][0]["scopes"][0]["resolution_reasons"])

        # Token-like and invalid assignees are rejected before producing preview output.
        for bad in ({"owner_assignees": {"platform": ["ghp_" + "a" * 30]}},
                    {"owner_assignees": {"platform": []}},
                    {"rules": [rule("host_patch", assignees=["bad assignee"])]}):
            self.write(self.rules, {**self.config, **bad})
            with self.assertRaises(InputError):
                read_rules(self.rules)

    def test_destination_accepts_connections_length_bounds_and_rejects_unsafe_values(self):
        from patchqueue.inputs import InputError
        from patchqueue.routing import MAX_DESTINATION_LENGTH, read_rules

        nested_gitlab = (
            "gitlab-host:gitlab.internal.example.com/"
            "org/sub0/sub1/sub2/sub3/sub4/sub5/very-long-application-service-name-repository"
        )
        max_host = ".".join(["a" * 60] * 4) + ".org.tools"  # 253 chars
        max_repo = "org/" + "/".join(["s" * 50] * 9) + "/" + "r" * 49  # 512 chars
        max_gitlab = f"gitlab-host:{max_host}/{max_repo}"
        long_jira = f"jira-server:{max_host}/DEMO"
        self.assertEqual(len(nested_gitlab), 119)
        self.assertEqual(len(max_host), 253)
        self.assertEqual(len(max_repo), 512)
        self.assertEqual(len(max_gitlab), MAX_DESTINATION_LENGTH)
        for valid in (nested_gitlab, max_gitlab, long_jira, "jira:DEMO", "gh:other/repo"):
            with self.subTest(valid_len=len(valid)):
                self.write(self.rules, {**self.config, "rules": [rule("host_patch", destination=valid)]})
                self.assertEqual(read_rules(self.rules)[2][0]["destination"], valid)

        for invalid in (
            max_gitlab + "x",
            ":org/repo",
            "-github:org/repo",
            ".github:org/repo",
            "github:org/repo ",
            "github:org/repo\n",
            "github:org/my repo",
            "github:org/repo\tname",
            "https://gitlab.example/org/repo",
            "github:org/repo/",
            "github:",
            "github:org/repo;visibility=confidential",
            "unknown",
            "unassigned",
            "github:org/atatt3abcdef123456",
            "github:org/aiza1234567890abcdef",
            "github:org/ghp_" + "a" * 20,
            "github:org/GLPAT-secret",
        ):
            with self.subTest(invalid=invalid[:40]):
                self.write(self.rules, {**self.config, "rules": [rule("host_patch", destination=invalid)]})
                with self.assertRaises(InputError):
                    read_rules(self.rules)
