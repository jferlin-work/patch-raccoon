"""Read the same fictional decisions through the quick start and developer CLI."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from make_demo import ARCHIVE, AS_OF, ECR, STALE, WEB, cve, finding, target
from make_reader_rollout import NEW, OLD, generate


ROOT = Path(__file__).resolve().parents[1]


def cli(*args, check=True):
    return subprocess.run([sys.executable, "-S", "-m", "patchqueue", *map(str, args)],
                          cwd=ROOT, capture_output=True, text=True, timeout=10, check=check)


class BriefTests(unittest.TestCase):
    def test_quick_start_uses_ordered_decisions_and_their_checks(self):
        groups = json.loads(cli("--demo", "--format", "json").stdout)["queue"]
        for count in (1, 2):
            intro, *blocks = cli("--demo", "--top", count).stdout.strip().split("\n\n")
            if count == 2:
                self.assertIn("package execution (2 cards): Package execution is unconfirmed.", intro)
            self.assertEqual(len(blocks), count)
            for block, group in zip(blocks, groups[:count], strict=True):
                self.assertIn(f"Act now (P0) | {group['package']} ", block)
                self.assertIn(group["id"], block)
                self.assertIn("web-prod", block)
                self.assertIn("public-facing", block)
                self.assertIn("exploited in the wild", block)
                self.assertIn("Whether an attack occurred on this workload is unknown", block)
                if count == 1:
                    self.assertIn("Package execution is unconfirmed.", block)
                else:
                    self.assertNotIn("Shared scope checks:", block)
                    self.assertNotIn("Package execution is unconfirmed.", block)
                self.assertEqual([s.removeprefix("  Verify: ") for s in block.splitlines() if s.startswith("  Verify: ")],
                                 group["verification_steps"])
                self.assertEqual("replacement" in block, group["action"] == "PATCH")
        self.assertIn("version fix is unavailable", blocks[1])
        self.assertIn("Reported path: /usr/lib/no-patch-lib", blocks[1])
        self.assertNotIn("/usr/lib/demo-lib", blocks[1])

    def test_same_copy_different_advisories_are_identifiable_without_json(self):
        rows = [finding(i, WEB, kind=ECR, fixed="NotAvailable") for i in (1, 2)]
        rows.append(finding(3, WEB, kind=ECR, fixed=None))
        with TemporaryDirectory() as tmp:
            scan, out = Path(tmp) / "scan", Path(tmp) / "brief"
            scan.write_text(json.dumps({"findings": rows}))
            args = ("--findings", scan, "--as-of", AS_OF.isoformat())
            groups = json.loads(cli(*args).stdout)["queue"]
            cli(*args, "--format", "brief", "--output", out)
            cards = out.read_text().strip().split("\n\n")[1:]
        self.assertEqual(len(cards), 3)
        self.assertEqual({g["action"] for g in groups}, {"MITIGATE", "VERIFY_FIX"})
        for group, card in zip(groups, cards, strict=True):
            self.assertIn(group["id"], card)
            self.assertEqual([cve(i) for i in (1, 2, 3) if cve(i) in card], group["advisories"])

    def test_severity_review_and_missing_environment_have_different_explanations(self):
        rows = [finding(1, WEB, kind=ECR, package="sample-pin", severity="HIGH", image_count=1, manager="PYTHON",
                        path="/demo/site-packages/sample_pin-1.2.3.dist-info/METADATA"),
                finding(2, ARCHIVE, kind=ECR, package="sample-host", severity="MEDIUM", advisory=cve(21), image_count=1),
                finding(3, WEB, kind=ECR, package="sample-declaration", manager="PYTHON",
                        path="/app/requirements.txt", advisory=cve(20))]
        workloads = [target(WEB, "demo-one", kind=ECR, env="nonprod"),
                     target(ARCHIVE, "demo-two", kind=ECR, env="unknown")]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan, inventory, out = (root / n for n in ("scan", "inventory", "brief"))
            scan.write_text(json.dumps({"findings": rows}))
            inventory.write_text(json.dumps({"workloads": workloads}))
            inputs = ["--findings", scan, "--workloads", inventory, "--as-of",
                      (ROOT / "examples/as-of.txt").read_text().strip(),
                      "--kev", "examples/kev.json", "--epss", "examples/epss.csv"]
            refused = cli(*inputs, "--format", "brief", check=False)
            self.assertEqual(refused.returncode, 2)
            self.assertEqual(refused.stdout, "")
            self.assertIn("--output", refused.stderr)
            self.assertEqual(cli(*inputs, "--format", "brief", "--output", out).stdout, "")
            if os.name == "posix":
                self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            groups = json.loads(cli(*inputs).stdout)["queue"]
            cards = out.read_text().strip().split("\n\n")[1:]
            details = cli(*inputs, "--format", "text").stdout
            for card, group in zip(cards, groups, strict=True):
                section = details.split(group["id"] + "\n", 1)[1].split("\nP", 1)[0]
                name = group["evidence"][0]["workload"]
                self.assertIn(f"workload={name} | confirmed", section)
                reason = next(line.split("Why: ", 1)[1] for line in card.splitlines() if "Why: " in line)
                self.assertIn(reason, section)
                self.assertIn(group["id"], card)
                if group["package"] == "sample-pin":
                    self.assertIn("Review (P2)", card)
                    self.assertIn("severity warrants review (High)", card)
                    self.assertIn("identified this version as installed", card)
                    self.assertNotIn("Confirm whether this workload is in production", card)
                elif group["package"] == "sample-host":
                    self.assertIn("Review (P2)", card)
                    self.assertIn("Confirm whether this workload is in production", card)
                    self.assertNotIn("severity warrants review", card)
                else:
                    self.assertIn("Next (P1)", card)
                    self.assertIn("installed version is unconfirmed", card)
            workloads[0]["observed_at"] = STALE
            inventory.write_text(json.dumps({"workloads": workloads}))
            cli(*inputs, "--format", "brief", "--output", out)
            self.assertIn("Workload unconfirmed", out.read_text())
            self.assertIn("workload observation is stale", out.read_text())
            self.assertNotIn("demo-one", out.read_text())
            details = cli(*inputs, "--format", "text").stdout
            self.assertIn("workload=unconfirmed | inventory_stale", details)
            self.assertNotIn("demo-one", details)

    def test_shared_urgency_reasons_and_separate_manifest_locations(self):
        # One proposed update is shared. Only the second service lacks production status.
        findings = [finding(1, WEB, kind=ECR, severity="HIGH"),
                    finding(2, ARCHIVE, kind=ECR, severity="MEDIUM", advisory=cve(21))]
        paths = ["/demo/one/requirements.txt", "/demo/two/requirements.txt"]
        findings.extend(finding(i, WEB, kind=ECR, manager="PYTHON", arch=None, path=path,
                                package="sample-declared", advisory=cve(20)) for i, path in enumerate(paths, 3))
        inventory = [target(WEB, "sample-one", kind=ECR, env="nonprod", change_target="sample/build"),
                     target(ARCHIVE, "sample-two", kind=ECR, env="unknown", change_target="sample/build")]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan, workloads, out = (root / name for name in ("scan", "workloads", "brief"))
            scan.write_text(json.dumps({"findings": findings}))
            workloads.write_text(json.dumps({"workloads": inventory}))
            args = ["--findings", scan, "--workloads", workloads, "--kev", "examples/kev.json",
                    "--epss", "examples/epss.csv", "--as-of", (ROOT / "examples/as-of.txt").read_text().strip()]
            groups = json.loads(cli(*args).stdout)["queue"]
            cli(*args, "--format", "brief", "--output", out)
            cards = out.read_text().strip().split("\n\n")[1:]
            self.assertEqual(len(groups), 3)
            for group, card in zip(groups, cards, strict=True):
                self.assertIn(group["id"], card)
                if group["package"] == "sample-declared":
                    observed_path = group["evidence"][0]["path"]
                    self.assertEqual([path for path in paths if path in card], [observed_path])
                else:
                    self.assertIn("Review (P2)", card)
                    reasons = {block.split(" (", 1)[0]: block for block in card.split("  Where: ")[1:]}
                    self.assertIn("severity warrants review (High)", reasons["sample-one"])
                    self.assertNotIn("whether this workload is in production", reasons["sample-one"])
                    self.assertIn("whether this workload is in production", reasons["sample-two"])
                    self.assertNotIn("severity warrants review (High)", reasons["sample-two"])

    def test_developer_text_ties_shared_workload_names_to_each_image(self):
        scan = [finding(1, WEB, kind=ECR, severity="HIGH"),
                finding(2, ARCHIVE, kind=ECR, severity="MEDIUM", advisory=cve(21))]
        inventory = [target(image, "shared-name", kind=ECR, env=env, change_target="sample/build")
                     for image, env in ((WEB, "nonprod"), (ARCHIVE, "unknown"))]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scan").write_text(json.dumps({"findings": scan}))
            (root / "inventory").write_text(json.dumps({"workloads": inventory}))
            args = ["--findings", root / "scan", "--workloads", root / "inventory", "--kev",
                    "examples/kev.json", "--epss", "examples/epss.csv", "--as-of", AS_OF.isoformat()]
            group, = json.loads(cli(*args).stdout)["queue"]
            self.assertEqual(group["assets"], 2)
            lines = [line for line in cli(*args, "--format", "text").stdout.splitlines()
                     if "workload=shared-name | confirmed" in line]
            self.assertEqual(len(lines), 2)
            for image, reason in ((WEB, "severity warrants review (High)"), (ARCHIVE, "whether this workload is in production")):
                line, = [line for line in lines if image[:-52] in line]
                self.assertIn(reason, line)

    def test_lower_priority_location_in_shared_patch_keeps_its_local_reason(self):
        scan = [finding(1, WEB, kind=ECR, advisory=cve(20)), finding(2, ARCHIVE, kind=ECR, advisory=cve(1))]
        inventory = [target(WEB, "urgent-site", kind=ECR, exposure="public", change_target="demo/build"),
                     target(ARCHIVE, "review-site", kind=ECR, env="nonprod", change_target="demo/build")]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scan").write_text(json.dumps({"findings": scan}))
            (root / "inventory").write_text(json.dumps({"workloads": inventory}))
            args = ["--findings", root / "scan", "--workloads", root / "inventory", "--kev", "examples/kev.json",
                    "--epss", "examples/epss.csv", "--as-of", AS_OF.isoformat()]
            group, = json.loads(cli(*args).stdout)["queue"]
            self.assertEqual({row["priority"] for row in group["evidence"]}, {"P0_NOW", "P2_VERIFY"})
            cli(*args, "--format", "brief", "--output", root / "brief")
            locations = (root / "brief").read_text().split("  Where: ")[1:]
            low, = [section for section in locations if section.startswith("review-site")]
            self.assertIn("Another location sets the timing", low)
            self.assertIn("severity warrants review (High)", low)
            self.assertNotIn("exploited in the wild", low)

    def test_explicitly_unavailable_and_unreported_fix_keep_distinct_guidance(self):
        unavailable = finding(1, WEB, kind=ECR, package="sample-closed", fixed="NotAvailable")
        unknown = finding(2, WEB, kind=ECR, package="sample-open", fixed=None)
        del unknown["fixAvailable"]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan, out = root / "findings", root / "brief"
            scan.write_text(json.dumps({"findings": [unavailable, unknown]}))
            args = ["--findings", scan, "--as-of", (ROOT / "examples/as-of.txt").read_text().strip()]
            cli(*args, "--format", "brief", "--output", out)
            groups = json.loads(cli(*args).stdout)["queue"]
            self.assertEqual({g["action"] for g in groups}, {"MITIGATE", "VERIFY_FIX"})
            for group, section in zip(groups, out.read_text().strip().split("\n\n")[1:], strict=True):
                self.assertIn(group["id"], section)
                expected = ("version fix is unavailable" if group["action"] == "MITIGATE"
                            else "no confirmed fixed version")
                self.assertIn(expected, section)
                self.assertNotIn("replacement", section)

    def test_reader_replay_keeps_task_counts_and_rebuilds_with_their_images(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            generate(inputs)
            for phase, expected in (("before", {OLD: 2, NEW: 1}), ("after", {OLD: 1, NEW: 2})):
                capture = inputs / phase
                stamp = (capture / "observed-at.txt").read_text().strip()
                inventory = root / "inventory"
                subprocess.run([sys.executable, "-S", "-m", "contrib.ecs_inventory", *sorted(capture.glob("tasks-*.json")),
                                "--listed-tasks", capture / "listed.json", "--observed-at", stamp,
                                "--output", inventory], cwd=ROOT, capture_output=True, check=True, timeout=10)
                args = ["--findings", inputs / "findings.json", "--workloads", inventory, "--as-of", stamp]
                for bound in (False, True):
                    with self.subTest(phase=phase, bound=bound):
                        options = [*args, "--base-lineage", inputs / "lineage.json"] if bound else args
                        groups = json.loads(cli(*options).stdout)["queue"]
                        cli(*options, "--format", "brief", "--output", root / "brief")
                        intro, *cards = (root / "brief").read_text().strip().split("\n\n")
                        self.assertIn("Showing 2 of 2", intro)
                        self.assertEqual("Verified base rebuild covering package changes in the full queue: 1." in intro, bound)
                        for group, card in zip(groups, cards, strict=True):
                            row, = group["evidence"]
                            digest = row["asset"]["id"].split("@")[1]
                            self.assertIn(group["id"], card)
                            self.assertIn(row["workload"], card)
                            self.assertIn(row["asset"]["id"][:-52], card)
                            self.assertIn(f"Capture: {expected[digest]} running task", card)
                            self.assertEqual("demo/seedling-base" in card, bound)
                            self.assertEqual("Unconfirmed base copies" in card, not bound)
                            self.assertNotIn("see shared base lineage check", card)
            cli("--findings", inputs / "findings.json", "--workloads", inventory, "--as-of",
                AS_OF.replace(year=AS_OF.year + 1).isoformat(), "--format", "brief", "--output", root / "stale")
            stale = (root / "stale").read_text()
            self.assertIn("Workload unconfirmed", stale)
            self.assertIn("This count cannot establish current deployment", stale)
            self.assertNotIn("service/seedling", stale)
