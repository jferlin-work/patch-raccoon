"""Exercise a many-workload card and shared checks using only fictional inputs."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, ARCHIVE, AS_OF, ECR, REGION, T, WEB, finding, target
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
