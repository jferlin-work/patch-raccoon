"""Fictional reader counterexamples. Every input stays local."""
from copy import deepcopy
import csv
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, ARCHIVE, AS_OF, ECR, HOST_1, HOST_2, REGION, STALE, T, WEB, cve, finding, target
from patchqueue import Policy, diagnose
from patchqueue.output import brief_card_sets, render
from test_brief import cli
from test_ecr_evidence import CONFIG, IMAGE


def image(i, repo="sample"):
    return f"{repo}@sha256:{i:064x}"


def output(report, format_, selection=None):
    stream = StringIO()
    render(report, format_, stream, route_filter=selection)
    return stream.getvalue()


def parsed(text):
    return list(csv.DictReader(StringIO(text)))


class PrivateImpactTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def report(self, findings, inventory=None, *, top=1, **options):
        scan = self.write("scan", {"findings": findings})
        workloads = self.write("inventory", {"workloads": inventory}) if inventory is not None else None
        return diagnose(scan, workloads=workloads, policy=Policy(AS_OF, top=top), **options)

    def test_single_candidate_many_images_preserves_original_actions_and_does_not_use_card_budget(self):
        findings = [finding(i, image(i), kind=ECR) for i in range(1, 5)]
        findings.append(finding(5, WEB, kind=ECR, package="other", severity="LOW"))
        report = self.report(findings, [], top=2)
        snapshot = deepcopy(report)
        body = output(report, "brief")
        self.assertIn("Showing 2 of 2 brief cards for 5 proposed changes", body)
        self.assertIn("4 findings across 4 images. Same candidate, separate changes.", body)
        self.assertIn("No shared change target was established.", body)
        self.assertEqual(body.count(" | demo-lib ("), 1)
        self.assertIn(" | other (", body)
        detailed = parsed(output(report, "csv"))
        self.assertEqual(len(detailed), 5)
        for row in detailed:
            self.assertIn(row["action_id"], body)
        self.assertEqual(report, snapshot)
        self.assertEqual(body, output(self.report(findings[::-1], [], top=2), "brief"))
        self.assertFalse(any(row["row_type"] == "observed_patch" for row in parsed(output(report, "summary-csv"))))

    def test_copy_urgency_route_and_history_separate_even_with_same_candidate(self):
        rows = [finding(i, image(i), kind=ECR, **change) for i, change in enumerate((
            {}, {}, {"path": "/different"}, {"arch": "ARM64"}, {"arch": None}, {"version": "2"},
            {"fixed": "9"}, {"image_count": 1}, {"severity": "CRITICAL"}, {"advisory": cve(20)},
            {}, {}, {}, {}, {}, {},
        ), 1)]
        rows.append(finding(17, image(16), kind=ECR, fixed="3"))
        inventory = [target(image(i), f"service-{i}", kind=ECR, **fields) for i, fields in enumerate((
            {"observed_at": STALE}, {"deployed": False}, {}, {"change_target": "one"}, {"change_target": "two"},
        ), 11)]
        report = self.report(rows, inventory, top=20, kev=Path("examples/kev.json"))
        cards = brief_card_sets(report["queue"], {})
        pooled, multi = sorted((g for g in cards if len(g) > 1), key=lambda g: len({a["fixed_version"] for a in g}))
        self.assertEqual(len(pooled), 2)
        self.assertEqual({a["evidence"][0]["asset"]["id"] for a in pooled}, {image(1), image(2)})
        self.assertEqual({a["fixed_version"] for a in multi}, {"1.2.4", "3"})
        self.assertEqual(len(brief_card_sets(pooled, {pooled[0]["id"]: {"state": "new"}})), 2)
        self.assertIn("Next (P1)", output(report, "brief").split("\n\n")[1])

    def test_urgent_overflow_at_one_with_and_without_inventory(self):
        rows = [finding(i, image(i), kind=ECR, package=f"sample-{i}", advisory=cve(20)) for i in range(1, 4)]
        rows.append(finding(4, ARCHIVE, kind=ECR, package="lower"))
        live = [target(image(i), f"live-{i}", kind=ECR, exposure="public") for i in (1, 2)]
        live.append(target(ARCHIVE, "other", kind=ECR))
        for inventory, first, counts in ((None, "Next (P1)", "0 P0, 2 P1"), (live, "Act now (P0)", "1 P0, 1 P1")):
            report = self.report(rows, inventory, kev=Path("examples/kev.json"))
            intro, card = output(report, "brief").strip().split("\n\n")
            self.assertIn(first, card)
            self.assertIn(f"Urgent changes beyond the card limit: {counts}", intro)
            for group in report["queue"][1:3]:
                self.assertIn(group["id"], intro)
            self.assertNotIn(" | lower ", card)

    def test_unique_assets_workloads_and_findings_with_mixed_observed_and_inferred(self):
        index = "sha256:" + "c" * 64
        platform = {"os": "linux", "architecture": "amd64"}
        mapping = self.write("map", {"format": "patch-raccoon/digest-map/v1", "images": [{
            "account": ACCOUNT, "region": REGION, "repository": "sample", "index_digest": index,
            "observed_at": T, "manifests": [{"digest": image(3).split("@")[1], "platform": platform,
                                              "mediaType": "application/vnd.oci.image.manifest.v1+json"}],
        }]})
        rows = [finding(i, image(i), kind=ECR, advisory=cve(20), severity="CRITICAL") for i in (1, 2, 3)]
        packages = rows[0]["packageVulnerabilityDetails"]["vulnerablePackages"]
        packages.append(dict(packages[0], name="other-copy"))
        rows += [finding(5, HOST_1), finding(6, HOST_2, severity="CRITICAL")]
        direct = [target(image(i), name, kind=ECR, change_target="build") for i, name in
                  ((1, "app"), (1, "worker"), (2, "app"))]
        possible = [dict(target(f"sample@{index}", name, kind=ECR, change_target="build"), platform=platform)
                    for name in ("app", "possible")]
        report = self.report(rows, direct + possible, digest_map=mapping, kev=Path("examples/kev.json"))
        scopes = [row for row in parsed(output(report, "summary-csv")) if row["row_type"] not in {"work", "work_closing"}]
        repo, hosts, patch = scopes
        self.assertEqual((repo["repository"], repo["assets"], repo["findings"], repo["critical"],
                          repo["known_exploited"], repo["observed_workloads"], repo["inferred_only_workloads"]),
                         ("sample", "3", "3", "3", "3", "2", "1"))
        self.assertEqual((hosts["assets"], hosts["critical"], hosts["known_exploited"]), ("2", "1", "0"))
        self.assertEqual((patch["row_type"], patch["findings"], patch["assets"]), ("observed_patch", "2", "2"))
        work = [r for r in parsed(output(report, "summary-csv")) if r["row_type"] == "work"]
        self.assertEqual({r["work_category"] for r in work}, {"observed_image_patch", "mixed_image_patch", "host_patch"})
        self.assertEqual(sum(int(r["actions"]) for r in work), len(report["queue"]))
        for fmt in ("brief", "text", "markdown"):
            body = output(report, fmt)
            self.assertLess(body.index("Work to review"), body.index("Impact in ranked inputs"))
            self.assertIn("Host patches", body)
            self.assertIn("distinct scanner findings", body.lower())
            self.assertIn("Largest grouped patch candidate:", body)
            self.assertIn("Closing review:", body)
            self.assertIn("5 distinct scanner findings total.", body)
            self.assertNotIn("0 fix checks", body)
            self.assertNotIn("other changes", body)
            self.assertIn("Host patches: 2 changes, 2 findings.", body)
            lead = body.removeprefix("# Patch queue\n\n") if fmt == "markdown" else body
            self.assertTrue(lead.startswith(("Work to review", "**Work to review**")))
            self.assertIn("Retirement is unknown: no reviewed retirement scope was supplied.", body)
        self.assertEqual(report["queue"][0]["findings"], 3)
        self.assertEqual(report["queue"][int(patch["queue_position"]) - 1]["id"], patch["action_id"])
        for fmt in ("brief", "text"):
            body = output(report, fmt)
            self.assertIn("sample: 3 | 2 / 1 | 3 | 3", body)
            self.assertIn("demo-lib -> 1.2.4: 2 findings across 2 assets", body)
            self.assertNotIn("findings removed", body.lower())
        only_possible = self.report(rows, possible, digest_map=mapping)
        self.assertTrue(all(row["row_type"] in {"scope", "work", "work_closing"} for row in parsed(output(only_possible, "summary-csv"))))

    def test_leading_unmatched_work_calls_for_review_not_deletion(self):
        report = self.report([finding(1, WEB, kind=ECR)], [])
        for fmt in ("brief", "text", "markdown"):
            body = output(report, fmt)
            self.assertIn("Next for unmatched images: supply a reviewed retirement scope", body)
            self.assertIn("fresh evidence for the same image digest", body)
            self.assertIn("A missing workload match is not a reason to delete an image.", body)
        unknown = output(self.report([finding(1, WEB, kind=ECR)]), "brief")
        self.assertNotIn("Next for unmatched images:", unknown)

    def test_scopes_and_top_five_are_independent_of_card_limit_and_formula_safe(self):
        rows, workloads = [], []
        for i in range(1, 8):
            repo = "=example" if i == 7 else f"sample-{i}"
            resource = image(i, repo)
            workloads.append(target(resource, "app", kind=ECR, change_target=f"target-{i}"))
            rows += [finding(10 * i + j, resource, kind=ECR, package=f"+name-{i}", severity="CRITICAL")
                     for j in range(i + 1)]
        report = self.report(rows, workloads)
        body = output(report, "brief")
        self.assertIn("5 of 7 scopes", body)
        self.assertIn("5 of 7, by distinct findings covered", body)
        self.assertIn("2 more scopes", body)
        self.assertIn("Showing 1 of 7 proposed changes", body)
        data = [row for row in parsed(output(report, "summary-csv")) if row["row_type"] not in {"work", "work_closing"}]
        self.assertEqual(len(data), 12)
        self.assertEqual(data[0]["repository"], "'=example")
        self.assertEqual(data[0]["known_exploited"], "")
        self.assertEqual(data[0]["kev_unknown"], "8")
        self.assertEqual([r["findings"] for r in data[7:]], list("87654"))
        self.assertEqual(data[7]["package"], "'+name-7")
        self.assertEqual(len(parsed(output(report, "summary-csv", ("change_target", "target-1")))), 4)
        self.assertEqual(parsed(output(report, "summary-csv", ("owner", "missing"))), [])
        self.assertEqual(parsed(output(self.report([]), "summary-csv")), [])

    def test_unbound_image_unknown_workload_and_colliding_scopes_do_not_invent_facts(self):
        rows = [finding(i, WEB, kind=ECR) for i in range(1, 4)]
        rows[1]["awsAccountId"] = other = "222222222222"
        rows[1]["findingArn"] = rows[1]["findingArn"].replace(ACCOUNT, other)
        del rows[2]["resources"][0]["details"]
        report = self.report(rows)
        body = output(report, "brief")
        self.assertNotIn(ACCOUNT, body)
        self.assertNotIn(other, body)
        self.assertIn("[scope 1 of 2]", body)
        self.assertIn("[scope 2 of 2]", body)
        self.assertIn("ECR (unverified)", body)
        self.assertIn("rerun with --workloads and a fresh inventory of running image digests", body)
        self.assertIn("Retirement is unknown: no reviewed retirement scope was supplied.", body)
        scopes = [row for row in parsed(output(report, "summary-csv")) if row["row_type"] not in {"work", "work_closing"}]
        self.assertEqual(len(scopes), 3)
        self.assertTrue(all(not r["known_exploited"] and not r["observed_workloads"] for r in scopes))
        supplied = output(self.report(rows, []), "brief")
        self.assertIn("refresh the inventory and verify the running image digest", supplied)
        self.assertNotIn("rerun with --workloads", supplied)
        self.assertIn("Retirement is unknown: no reviewed retirement scope was supplied.", supplied)
        unknown, = [r for r in scopes if r["identity"] == "unverified"]
        self.assertEqual((unknown["repository"], unknown["assets"]), ("", ""))

    def test_private_cli_filters_precede_protected_counts_and_summary_export(self):
        rows = [finding(i, name, kind=ECR, advisory=cve(20)) for i, name in enumerate((WEB, ARCHIVE, ARCHIVE), 1)]
        inventory = [target(resource, name, kind=ECR, owner=owner, change_target=owner + "/build")
                     for resource, name, owner in ((WEB, "one", "team-a"), (WEB, "two", "team-a"),
                                                   (ARCHIVE, "three", "team-b"))]
        report = self.report(rows, inventory)
        other_id = next(g["id"] for g in report["queue"] if g["owner"] == "team-b")
        sidecar = self.write("metadata", dict(CONFIG, images=[IMAGE, dict(
            IMAGE, repository="archive", digest=ARCHIVE.split("@")[1], tags=["keep-private"])]))
        args = ("--findings", self.root / "scan", "--workloads", self.root / "inventory",
                "--as-of", AS_OF.isoformat(), "--kev", "examples/kev.json")
        destination = self.root / "export"

        def export(fmt, *options):
            result = cli(*args, "--format", fmt, "--output", destination, *options)
            self.assertEqual(result.stdout, "")
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            body = destination.read_text()
            for hidden in ("keep-prod", "keep-private", "LifecyclePolicyNotFoundException"):
                self.assertNotIn(hidden, body)
            return body

        self.assertEqual(cli(*args, "--format", "summary-csv", check=False).returncode, 2)
        self.assertEqual(parsed(export("summary-csv", "--handoff-owner", "nobody")), [])
        self.assertNotIn("protected_kev_findings", export("csv"))
        evidence = ("--ecr-image-evidence", sidecar)
        for option in (("--handoff-owner", "team-a"), ("--handoff-target", "team-a/build")):
            md = export("markdown", *evidence, *option)
            self.assertIn("1 known-exploited finding on protected images", md)
            csv_body = export("csv", *evidence, *option)
            for body in (md, csv_body, export("summary-csv", *option)):
                self.assertNotIn(other_id, body)
                self.assertNotIn("archive", body)
            primary, additional = parsed(csv_body)
            self.assertEqual(primary["protected_kev_findings_in_action"], "1")
            self.assertEqual(additional["protected_kev_findings_in_action"], "")
            self.assertEqual(primary["protected_kev_findings_in_export"], "1")
        self.assertIn("3 known-exploited findings on protected images", export("markdown", *evidence))
        self.assertNotIn("on protected images", export("markdown", *evidence, "--handoff-owner", "nobody"))
        self.assertEqual(parsed(export("csv", *evidence, "--handoff-owner", "nobody")), [])
        self.write("metadata", dict(CONFIG, observed_at=STALE))
        self.assertNotIn("on protected images", export("markdown", *evidence))
        self.assertTrue(all(not r["protected_kev_findings_in_export"] for r in parsed(export("csv", *evidence))))
