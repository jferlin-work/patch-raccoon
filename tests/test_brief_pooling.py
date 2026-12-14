"""Brief-only presentation checks. All assets, packages and advisories are fictional."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, AS_OF, ECR, HOST_1, HOST_2, STALE, WEB, cve, finding, target
from patchqueue.output import decision_units
from test_brief import cli


def image(mark, repo="example"):
    return f"{repo}@sha256:{mark * 64}"


def python_finding(number, asset, **kwargs):
    fields = dict(kind=ECR, package="fictional-wheel", version="12.2.0", fixed="13.0.0",
                  manager="PYTHON", arch=None,
                  path="/app/site-packages/fictional_wheel-12.2.0.dist-info/METADATA")
    return finding(number, asset, **(fields | kwargs))


class BriefPoolingTests(unittest.TestCase):
    def export(self, findings, inventory, *, top=20):
        root = Path(self.enterContext(TemporaryDirectory()))
        scan, workload, out = (root / name for name in ("scan", "inventory", "brief"))
        scan.write_text(json.dumps({"findings": findings}))
        args = ["--findings", scan, "--as-of", AS_OF.isoformat(), "--top", top, "--kev", "examples/kev.json"]
        if inventory is not None:
            workload.write_text(json.dumps({"workloads": inventory}))
            args.extend(["--workloads", workload])
        cli(*args, "--format", "brief", "--output", out)
        return out.read_text(), json.loads(cli(*args, "--format", "json").stdout)

    def test_installed_python_candidate_collapses_four_unmatched_images_before_cutoff(self):
        rows = [python_finding(i, image(mark), advisory=cve(i), inspector_score=4.0 + i,
                               manager=manager)
                for i, (mark, manager) in enumerate(zip("abcd", ("PYTHON", "PIP", "PYTHONPKG", "PYTHON")), 1)]
        # Different advisory cardinality on the same image should not consume another card.
        rows.append(python_finding(5, image("d"), advisory=cve(5), inspector_score=7.0))
        rows.append(finding(6, WEB, kind=ECR, package="other", severity="LOW"))
        body, report = self.export(rows, [], top=2)
        python = [group for group in report["queue"] if group["package"] == "fictional-wheel"]
        self.assertEqual(len(python), 4)
        self.assertTrue(all(group["evidence_kind"] == "installed" and group["change_target"] is None
                            for group in python))
        self.assertEqual(body.count(" | fictional-wheel ("), 1)
        self.assertIn("5 findings across 4 images. Same candidate, separate changes.", body)
        self.assertIn("No shared change target was established.", body)
        self.assertIn(" | other (", body)
        self.assertIn("Review the update to 13.0.0.", body)
        self.assertIn("Architecture not reported. Check the build for each image.", body)
        self.assertIn("Advisories:", body)
        self.assertIn("1 more scope group", body)
        expected = [group["id"] for group in python]
        self.assertEqual(decision_units(report, "brief")[0]["action_ids"], expected)
        self.assertTrue(all(action in body for action in expected))
        self.assertNotIn(ACCOUNT, body)
        self.assertTrue(all(image(mark).split("@")[1] not in body for mark in "abcd"))

    def test_ambiguous_or_different_copy_scope_stays_separate(self):
        variant_rows = [
            python_finding(1, image("a")),
            python_finding(2, image("b")),
            python_finding(3, image("e", "other-example")),
            python_finding(4, image("c"), arch="ARM64"),
            python_finding(5, image("d"), path="/opt/site-packages/fictional_wheel-12.2.0.dist-info/METADATA"),
            python_finding(6, image("f"), advisory=cve(20)),
            python_finding(7, image("0"), manager="GENERIC"),
            python_finding(8, image("1")),
            python_finding(9, image("2"), image_count=3),
        ]
        body, report = self.export(variant_rows, [target(image("1"), "stale-example", kind=ECR, observed_at=STALE)])
        projected = decision_units(report, "brief")
        combined, = [unit["action_ids"] for unit in projected if len(unit["action_ids"]) > 1]
        expected = {group["id"] for group in report["queue"]
                    if group["evidence"][0]["asset"]["id"] in {image("a"), image("b")}}
        self.assertEqual(set(combined), expected)
        self.assertEqual(len(projected), 8)
        self.assertIn("Next (P1) | fictional-wheel", body.split("\n\n")[1])

    def test_ec2_has_clear_section_while_urgent_host_and_image_stay_at_the_front(self):
        rows = [finding(1, HOST_1, package="host-urgent", advisory=cve(23)),
                finding(2, WEB, kind=ECR, package="image-urgent", advisory=cve(20)),
                finding(3, HOST_2, package="host-review"),
                finding(4, image("a"), kind=ECR, package="image-review")]
        inventory = [target(WEB, "fictional-api", kind=ECR, exposure="public")]
        body, report = self.export(rows, inventory)
        heading = "\nEC2 host changes:\n"
        self.assertIn(heading, body)
        self.assertLess(body.index("Act now (P0) | image-urgent"), body.index("Next (P1) | host-urgent"))
        self.assertLess(body.index("Next (P1) | host-urgent"), body.index(heading))
        self.assertIn("Next (P1) | host-urgent (reported 1.2.3) [EC2 host]", body)
        self.assertLess(body.index(heading), body.index("Review (P2) | host-review"))
        self.assertLess(body.index("Review (P2) | host-review"), body.index("Review (P2) | image-review"))
        capped, limited = self.export(rows, inventory, top=1)
        self.assertNotIn(heading, capped)
        self.assertNotIn("Review (P2) | host-review", capped)
        self.assertIn("Urgent changes beyond the card limit: 0 P0, 1 P1.", capped)
        self.assertEqual(decision_units(limited, "brief")[0]["action_ids"], [report["queue"][0]["id"]])
        self.assertEqual(report["queue"], limited["queue"])
