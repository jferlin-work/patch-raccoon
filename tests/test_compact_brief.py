"""Exercise a many-workload card and shared checks using only fictional inputs."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, ARCHIVE, AS_OF, ECR, REGION, STALE, T, WEB, cve, finding, target
from test_brief import cli
from test_layers import binding, observed


class CompactBriefTests(unittest.TestCase):
    def run_files(self, files, suffix=()):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = ["--as-of", AS_OF.isoformat()]
            for flag, data in files.items():
                path = root / flag
                path.write_text(json.dumps(data))
                args.extend(("--" + flag, path))
            path = root / "result"
            cli(*args, *suffix, "--format", "brief", "--output", path)
            report = json.loads(cli(*args, *suffix, "--format", "json").stdout)
            return path.read_text(), report

    def test_sixty_workloads_one_image_one_card_and_each_warning_once(self):
        repo, child = WEB.split("@")
        index = "sha256:" + "c" * 64
        platform = {"os": "linux", "architecture": "amd64"}
        inventory = [dict(target(f"{repo}@{index}", f"example-{i:02}", kind=ECR, env="nonprod",
                                 change_target="example/base"), platform=platform)
                     for i in range(60)]
        mapping = {"format": "patch-raccoon/digest-map/v1", "images": [{
            "account": ACCOUNT, "region": REGION, "repository": repo, "index_digest": index,
            "observed_at": T, "manifests": [{"digest": child, "platform": platform,
                                              "mediaType": "application/vnd.oci.image.manifest.v1+json"}],
        }]}
        brief, report = self.run_files({"findings": {"findings": [finding(1, WEB, kind=ECR)]},
                                        "workloads": {"workloads": inventory}, "digest-map": mapping})
        group, = report["queue"]
        self.assertEqual(len(group["evidence"]), 60)
        self.assertTrue(all(row["workload_live_confirmed"] and row["image_identity_basis"] == "platform_child"
                            for row in group["evidence"]))
        intro, card = brief.strip().split("\n\n")
        self.assertIn("Showing 1 of 1", intro)
        self.assertIn("Possible child-digest match on 60 workloads: example-00, example-01, example-02 (+57 more)", card)
        self.assertNotIn("Deployed on ", card)
        self.assertNotIn("Inventory confirms image deployment.", card)
        self.assertNotIn("example-03", card)
        self.assertEqual(card.count("Where:"), 1)
        self.assertEqual(card.count("The child digest was inferred"), 1)
        self.assertEqual(card.count("Package execution is unconfirmed."), 1)
        self.assertLessEqual(len(card.splitlines()), 14)
        self.assertIn(group["id"], card)

        direct = target(WEB, "example-direct", kind=ECR, env="nonprod", change_target="example/base")
        mixed, _ = self.run_files({"findings": {"findings": [finding(1, WEB, kind=ECR)]},
                                   "workloads": {"workloads": [direct, *inventory]},
                                   "digest-map": mapping})
        self.assertIn("Deployed on 1 workload: example-direct", mixed)
        self.assertIn("Possible child-digest match on 60 workloads", mixed)
        self.assertEqual(mixed.count("Package execution is unconfirmed."), 1)
        self.assertEqual(mixed.count("The child digest was inferred"), 1)

    def test_usage_only_and_pathless_lineage_pool_without_claiming_a_workload(self):
        rows = [observed(i, WEB if i == 1 else ARCHIVE, package=f"sample-{i}", path=" ", image_count=5)
                for i in (1, 2)]
        brief, report = self.run_files({"findings": {"findings": rows}})
        self.assertFalse(any(row["workload_live_confirmed"] for g in report["queue"] for row in g["evidence"]))
        self.assertEqual(brief.count("Image usage alone cannot identify the running workload."), 1)
        self.assertEqual(brief.count("Check build lineage for copies without a verified base build."), 1)
        self.assertIn("base lineage (2 changes)", brief)
        self.assertNotIn("Base build for ", brief)
        self.assertNotIn("Deployed on ", brief)
        self.assertEqual(brief.count("Workload unconfirmed"), 2)


    def test_verified_rebuild_only_names_covered_assets(self):
        inventory = [target(image, "example-service", kind=ECR, env="nonprod", change_target="example/base")
                     for image in (WEB, ARCHIVE)]
        brief, report = self.run_files({
            "findings": {"findings": [observed(1, WEB), observed(2, ARCHIVE)]},
            "workloads": {"workloads": inventory},
            "base-lineage": {"format": "patch-raccoon/base-lineage/v1", "bindings": [binding(WEB)]},
        })
        self.assertEqual(len(report["queue"]), 1)
        confirmed, = [line for line in brief.splitlines() if "Base build for" in line]
        self.assertIn(WEB[:-52], confirmed)
        self.assertNotIn(ARCHIVE[:-52], confirmed)
        uncertain, = [line for line in brief.splitlines() if "Unconfirmed base copies" in line]
        self.assertIn(ARCHIVE[:-52], uncertain)
        self.assertNotIn(WEB[:-52], uncertain)

    def test_no_fix_shared_target_groups_only_same_advisory_and_package(self):
        inventory = [target(image, f"example-{i}", kind=ECR, env="nonprod", change_target="example/control")
                     for i, image in enumerate((WEB, ARCHIVE))]
        for unavailable in (True, False):
            with self.subTest(unavailable=unavailable):
                rows = [
                    finding(i, image, kind=ECR, fixed=None, advisory=cve(advisory), package=package)
                    for i, image, advisory, package in (
                        (1, WEB, 1, "sample"), (2, ARCHIVE, 1, "sample"),
                        (3, ARCHIVE, 3, "sample"), (4, ARCHIVE, 1, "other"),
                    )
                ]
                for row in rows:
                    if unavailable:
                        row["packageVulnerabilityDetails"]["vulnerablePackages"][0]["fixedInVersion"] = "NotAvailable"
                    else:
                        del row["fixAvailable"]
                brief, report = self.run_files({"findings": {"findings": rows},
                                                "workloads": {"workloads": inventory}})
                self.assertEqual(len(report["queue"]), 3)
                shared, = [g for g in report["queue"] if g["assets"] == 2]
                self.assertEqual(shared["action"], "MITIGATE" if unavailable else "VERIFY_FIX")
                self.assertEqual(shared["change_target"], "example/control")
                self.assertEqual(shared["advisories"], [cve(1)])
                self.assertEqual(shared["findings"], 2)
                self.assertIn("2 findings across 2 assets", brief)

    def test_duplicate_no_fix_checks_do_not_spend_the_brief_cutoff(self):
        def image(i):
            return f"repo-{i}@sha256:" + f"{i:064x}"

        rows = [finding(i, image(i), kind=ECR, fixed=None, advisory=cve(1), package="sample")
                for i in range(1, 13)]
        rows += [finding(13, image(13), kind=ECR, fixed=None, advisory=cve(2), package="sample"),
                 finding(14, image(14), kind=ECR, fixed=None, advisory=cve(1), package="other")]
        brief, report = self.run_files({"findings": {"findings": rows}}, ("--top", "3"))
        self.assertEqual(len(report["queue"]), 14)
        self.assertEqual(len({g["id"] for g in report["queue"]}), 14)
        self.assertEqual(brief.count("Action ID:"), 3)
        self.assertIn("11 more scopes in private JSON; 12 separate action IDs", brief)
        self.assertIn(cve(2), brief)
        self.assertIn("| other ", brief)

    def test_same_no_fix_advisory_separate_targets_do_not_collapse(self):
        inventory = [target(image, f"example-{i}", kind=ECR, change_target=f"example/control-{i}")
                     for i, image in enumerate((WEB, ARCHIVE))]
        rows = [finding(i, image, kind=ECR, fixed=None, advisory=cve(1))
                for i, image in enumerate((WEB, ARCHIVE), 1)]
        brief, report = self.run_files({"findings": {"findings": rows}, "workloads": {"workloads": inventory}})
        self.assertEqual(len(report["queue"]), 2)
        self.assertEqual(brief.count("Action ID:"), 2)
        self.assertNotIn("separate action IDs", brief)

    def test_inferred_and_execution_checks_are_pooled_across_cards(self):
        repo, child = WEB.split("@")
        index = "sha256:" + "c" * 64
        platform = {"os": "linux", "architecture": "amd64"}
        inventory = [dict(target(f"{repo}@{index}", "example-inferred", kind=ECR, env="nonprod"), platform=platform)]
        mapping = {"format": "patch-raccoon/digest-map/v1", "images": [{
            "account": ACCOUNT, "region": REGION, "repository": repo, "index_digest": index,
            "observed_at": T, "manifests": [{"digest": child, "platform": platform,
                                              "mediaType": "application/vnd.oci.image.manifest.v1+json"}],
        }]}
        brief, report = self.run_files({
            "findings": {"findings": [finding(i, WEB, kind=ECR, package=f"sample-{i}") for i in (1, 2)]},
            "workloads": {"workloads": inventory}, "digest-map": mapping,
        })
        self.assertEqual(brief.count("The child digest was inferred"), 1)
        self.assertEqual(brief.count("Package execution is unconfirmed."), 1)
        self.assertIn("platform-inferred digest (2 changes)", brief)
        self.assertIn("package execution (2 changes)", brief)
        self.assertEqual(brief.count("Shared scope checks: platform-inferred digest, package execution."), 2)
        self.assertNotIn("Deployed on", brief)
        self.assertTrue(all(row["image_identity_basis"] == "platform_child"
                            for group in report["queue"] for row in group["evidence"]))

    def test_no_fix_duplicate_cards_preserve_sla_and_action_history_differences(self):
        from copy import deepcopy
        from patchqueue.output import brief_card_sets

        rows = [finding(i, image, kind=ECR, fixed=None, advisory=cve(1))
                for i, image in enumerate((WEB, ARCHIVE), 1)]
        _, report = self.run_files({"findings": {"findings": rows}})
        groups = report["queue"]
        self.assertEqual(len(brief_card_sets(groups, {})), 1)
        self.assertEqual(len(brief_card_sets(groups, {groups[1]["id"]: {"state": "new"}})), 2)
        different_sla = deepcopy(groups)
        different_sla[1]["overdue_findings"] = 1
        self.assertEqual(len(brief_card_sets(different_sla, {})), 2)

    def test_unproved_package_or_owner_never_establishes_a_shared_no_fix_target(self):
        for unknown in ("version", "owner", "name"):
            with self.subTest(unknown=unknown):
                inventory = [
                    target(image, f"example-{i}", kind=ECR, owner="unknown" if unknown == "owner" else "demo",
                           change_target="demo/control")
                    for i, image in enumerate((WEB, ARCHIVE), 1)
                ]
                rows = [
                    finding(i, image, kind=ECR, fixed=None, advisory=cve(1),
                            version="unknown" if unknown == "version" else "1.2.3",
                            package="N/A" if unknown == "name" else "sample")
                    for i, image in enumerate((WEB, ARCHIVE), 1)
                ]
                _, report = self.run_files({"findings": {"findings": rows}, "workloads": {"workloads": inventory}})
                self.assertEqual(len(report["queue"]), 2)
                self.assertTrue(all(group["change_target"] is None for group in report["queue"]))

    def test_no_fix_card_dedupe_keeps_different_image_usage_evidence(self):
        rows = [finding(i, image, kind=ECR, fixed=None, advisory=cve(1), image_count=3 if i == 2 else None)
                for i, image in enumerate((WEB, ARCHIVE), 1)]
        brief, report = self.run_files({"findings": {"findings": rows}})
        self.assertEqual(len(report["queue"]), 2)
        self.assertEqual(brief.count("Action ID:"), 2)
        self.assertIn("Image usage alone cannot identify the running workload.", brief)

    def test_no_fix_card_dedupe_keeps_different_high_impact_reasons(self):
        rows = [finding(i, image, kind=ECR, fixed=None, advisory=cve(1))
                for i, image in enumerate((WEB, ARCHIVE), 1)]
        inventory = [target(WEB, "example-public", kind=ECR, exposure="public"),
                     dict(target(ARCHIVE, "example-privileged", kind=ECR), privileged=True)]
        brief, report = self.run_files({
            "findings": {"findings": rows}, "workloads": {"workloads": inventory},
            "kev": {"vulnerabilities": [{"cveID": cve(1)}]},
        })
        self.assertEqual(len(report["queue"]), 2)
        self.assertEqual(brief.count("Act now (P0) |"), 2)
        self.assertIn("This deployed workload is public-facing.", brief)
        self.assertIn("This deployed workload is running with elevated privileges.", brief)

    def test_compacted_stale_workloads_count_the_additional_underlying_scope(self):
        inventory = [target(WEB, name, kind=ECR, observed_at=STALE)
                     for name in ("example-stale-a", "example-stale-b")]
        brief, report = self.run_files({
            "findings": {"findings": [finding(1, WEB, kind=ECR, fixed=None)]},
            "workloads": {"workloads": inventory},
        })
        self.assertEqual(len(report["queue"]), 2)
        self.assertEqual(brief.count("Action ID:"), 1)
        self.assertIn("1 more scope in private JSON; 2 separate action IDs", brief)
        self.assertNotIn("example-stale-a", brief)
        self.assertNotIn("example-stale-b", brief)

    def test_shared_no_fix_card_always_has_advisory_when_choice_scope_is_not_sampled(self):
        images = [f"repo-{i}@sha256:" + f"{i:064x}" for i in range(1, 5)]
        rows = [
            finding(i, image, kind=ECR, advisory=cve(1), fixed="2.2.2, 3.3.3" if i == 4 else None)
            for i, image in enumerate(images, 1)
        ]
        for row in rows:
            del row["fixAvailable"]
        inventory = [target(image, f"example-{i}", kind=ECR, change_target="example/control")
                     for i, image in enumerate(images, 1)]
        brief, report = self.run_files({"findings": {"findings": rows}, "workloads": {"workloads": inventory}})
        action, = report["queue"]
        self.assertEqual(action["assets"], 4)
        self.assertEqual(action["action"], "VERIFY_FIX")
        self.assertIn(f"Advisory: {cve(1)}", brief)
        self.assertNotIn("2.2.2, 3.3.3", brief)
        self.assertIn("1 more scope groups in private JSON", brief)
