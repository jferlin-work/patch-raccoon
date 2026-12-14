"""Public-safe fixtures for the real reader's eight acceptance findings."""
import csv
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from make_demo import ACCOUNT, ARCHIVE, AS_OF, ECR, HOST_1, STALE, WEB, cve, finding, target
from patchqueue import Policy, diagnose
from test_brief import cli


class ReaderOutputTests(unittest.TestCase):
    def test_focused_exports_keep_group_size_scope_and_exact_identifiers(self):
        findings = [finding(1, WEB, kind=ECR, package="grouped"),
                    finding(2, ARCHIVE, kind=ECR, package="grouped"),
                    finding(3, WEB, kind=ECR, package="outside")]
        workloads = [target(image, f"demo-{i}", kind=ECR, owner="team-a", env="nonprod",
                            change_target="demo/base") for i, image in enumerate((WEB, ARCHIVE))]
        # The separate package is not part of the selected change target: supply an unmatched image.
        findings[2] = finding(3, "outside@sha256:" + "e" * 64, kind=ECR, package="outside")
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, inventory, output = (root / name for name in ("scan", "inventory", "out"))
            scan.write_text(json.dumps({"findings": findings}))
            inventory.write_text(json.dumps({"workloads": workloads}))
            args = ("--findings", scan, "--workloads", inventory, "--as-of", AS_OF.isoformat())

            def export(format_, *filters):
                cli(*args, "--top", 1, "--format", format_, "--output", output, *filters)
                return output.read_text()

            for flag, value in (("--handoff-owner", "team-a"), ("--handoff-target", "demo/base")):
                md = export("markdown", flag, value)
                self.assertIn("1 grouped change of 1 proposed", md)
                self.assertIn("2 findings across 2 assets", md)
                self.assertNotIn("outside", md)
                rows = list(csv.DictReader(StringIO(export("csv", flag, value))))
                self.assertEqual(len(rows), 2)
                self.assertEqual(len({r["action_id"] for r in rows}), 1)
                self.assertEqual({r["asset_id"] for r in rows}, {WEB, ARCHIVE})
                self.assertEqual({r["digest"] for r in rows}, {WEB.split("@")[1], ARCHIVE.split("@")[1]})
                self.assertEqual({r["short_digest"] for r in rows}, {WEB.split("@")[1][:19], ARCHIVE.split("@")[1][:19]})
                self.assertEqual({r["workload"] for r in rows}, {"demo-0", "demo-1"})
                self.assertEqual({(r["findings"], r["assets"], r["grouped_changes_in_export"]) for r in rows},
                                 {("2", "2", "1"), ("", "", "1")})
                self.assertEqual({r["account"] for r in rows}, {ACCOUNT})
                self.assertNotIn("workload_scope", rows[0])
                self.assertFalse(rows[0]["verification_steps"].startswith("["))
            self.assertEqual(list(csv.DictReader(StringIO(export("csv", "--handoff-owner", "missing")))), [])
            self.assertIn("No proposed changes match", export("markdown", "--handoff-owner", "missing"))
            self.assertEqual(cli(*args, "--format", "json", "--handoff-owner", "team-a", check=False).returncode, 2)
            self.assertEqual(cli(*args, "--format", "csv-detail", check=False).returncode, 2)

    def test_brief_pools_only_repeated_checks_and_human_formats_shorten_image_ids(self):
        rows = [finding(i, WEB, kind=ECR, package=f"sample-{i}", path=f"/tmp/pkg-{i}", image_count=4) for i in (1, 2)]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, out = root / "scan", root / "out"
            scan.write_text(json.dumps({"findings": rows}))
            args = ("--findings", scan, "--as-of", AS_OF.isoformat())

            def export(format_):
                cli(*args, "--format", format_, "--output", out)
                return out.read_text()

            brief = export("brief")
            self.assertEqual(brief.count("No matching workload inventory."), 1)
            self.assertIn("image usage without inventory (2 changes)", brief)
            self.assertIn("Image usage alone cannot identify the running workload.", brief)
            self.assertEqual(brief.count("Find the build that supplies this copy"), 1)
            self.assertIn("image rebuild (2 changes)", brief)
            intro, first, second = brief.strip().split("\n\n")
            self.assertIn("/tmp/pkg-1", first)
            self.assertNotIn("/tmp/pkg-2", first)
            self.assertIn("/tmp/pkg-2", second)
            self.assertIn("Grouped changes in the full queue: 0.", intro)
            for format_ in ("brief", "markdown", "text"):
                body = export(format_)
                self.assertIn(WEB[:-52], body)
                self.assertNotIn(WEB, body)
                self.assertNotIn(ACCOUNT, body)
                self.assertNotIn("Owner: unknown", body)
                self.assertNotIn("Change target: unknown", body)
                self.assertNotIn("Base build for unknown", body)
            self.assertIn(WEB, export("json"))
            self.assertIn(WEB, export("csv"))

    def test_colliding_short_labels_and_local_scope_reasons_stay_distinct(self):
        second_account = "222222222222"
        high = finding(1, WEB, kind=ECR, package="shared", severity="CRITICAL")
        other = finding(2, WEB, kind=ECR, package="shared", severity="HIGH")
        other["awsAccountId"] = second_account
        other["findingArn"] = other["findingArn"].replace(ACCOUNT, second_account)
        inventory = [target(WEB, "shared-name", kind=ECR, change_target="demo/build"),
                     dict(target(WEB, "shared-name", kind=ECR, change_target="demo/build", env="nonprod"),
                          account=second_account)]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, workloads, output = (root / name for name in ("scan", "workloads", "out"))
            scan.write_text(json.dumps({"findings": [high, other]}))
            workloads.write_text(json.dumps({"workloads": inventory}))
            args = ("--findings", scan, "--workloads", workloads, "--as-of", AS_OF.isoformat())
            for format_ in ("brief", "text", "markdown", "csv"):
                cli(*args, "--format", format_, "--output", output)
                content = output.read_text()
                self.assertIn("[asset 1 of 2]", content)
                self.assertIn("[asset 2 of 2]", content)
                if format_ != "csv":
                    self.assertNotIn(ACCOUNT, content)
                    self.assertNotIn(second_account, content)
                else:
                    rows = {row["account"]: row for row in csv.DictReader(StringIO(content))}
                    self.assertEqual(len({row["action_id"] for row in rows.values()}), 1)
                    self.assertEqual(rows[ACCOUNT]["scope_priority"], "P1_NEXT")
                    self.assertEqual(rows[second_account]["scope_priority"], "P2_VERIFY")
                    self.assertEqual(rows[second_account]["action_priority"], "P1_NEXT")
                    self.assertNotIn("critical_on_live_priority_workload", rows[second_account]["scope_reasons"])
                    self.assertIn("critical_on_live_priority_workload", rows[second_account]["action_reasons"])

    def test_advisory_follows_the_action_even_when_no_fix_is_known(self):
        # Two otherwise identical mitigation rows and an unverified fix on the same copy.
        findings = [finding(i, WEB, kind=ECR, fixed="NotAvailable") for i in (1, 2)]
        findings.append(finding(3, WEB, kind=ECR, fixed=None))
        findings.append(finding(4, HOST_1, advisory=cve(1), fixed="NotAvailable"))
        workloads = [target(WEB, "web", kind=ECR), target(HOST_1, "stale-host", observed_at=STALE)]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, inventory, output = (root / name for name in ("scan", "inventory", "out"))
            scan.write_text(json.dumps({"findings": findings}))
            inventory.write_text(json.dumps({"workloads": workloads}))
            groups = diagnose(scan, workloads=inventory, policy=Policy(AS_OF))["queue"]
            self.assertEqual(len(groups), 4)
            self.assertEqual({g["action"] for g in groups}, {"MITIGATE", "VERIFY_FIX"})

            def export(format_):
                cli("--findings", scan, "--workloads", inventory, "--as-of", AS_OF.isoformat(),
                    "--format", format_, "--output", output)
                return output.read_text()

            markdown = export("markdown").split("\n## ")[1:]
            text = [line for line in export("text").splitlines() if line.startswith("  workload=")]
            rows = list(csv.DictReader(StringIO(export("csv"))))
            for group, section, line, row in zip(groups, markdown, text, rows, strict=True):
                advisory, = group["advisories"]
                self.assertIn(group["id"], section)
                self.assertEqual(row["action_id"], group["id"])
                self.assertEqual(row["scope_advisories"], advisory)
                for view in (section, line):
                    self.assertEqual([cve(i) for i in (1, 2, 3) if cve(i) in view], [advisory])
                    self.assertNotIn("stale-host", view)
                if row["asset_id"] == HOST_1:
                    self.assertEqual((row["workload_status"], row["workload"]), ("inventory_stale", ""))
            self.assertNotIn("scope_advisories", next(csv.DictReader(StringIO(export("csv-detail")))))
            self.assertNotIn("CVE-", export("metrics-jsonl"))

    def test_shared_patch_keeps_advisories_scoped_and_deduplicated(self):
        findings = [finding(i, WEB, kind=ECR, advisory=cve(n)) for i, n in enumerate((20, 1, 20), 1)]
        findings.append(finding(4, ARCHIVE, kind=ECR))
        workloads = [target(WEB, "front", kind=ECR, exposure="public", change_target="sample/base"),
                     target(ARCHIVE, "back", kind=ECR, env="nonprod", change_target="sample/base")]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan, inventory, output = (root / name for name in ("scan", "inventory", "out"))
            scan.write_text(json.dumps({"findings": findings}))
            inventory.write_text(json.dumps({"workloads": workloads}))
            args = ("--findings", scan, "--workloads", inventory, "--as-of", AS_OF.isoformat(),
                    "--kev", "examples/kev.json", "--output", output)
            cli(*args, "--format", "csv", "--handoff-target", "sample/base")
            rows = list(csv.DictReader(StringIO(output.read_text())))
            self.assertEqual(len({row["action_id"] for row in rows}), 1)
            self.assertEqual({row["action_priority"] for row in rows}, {"P0_NOW"})
            expected = {"front": ("P0_NOW", f"{cve(1)}, {cve(20)}"), "back": ("P2_VERIFY", cve(4))}
            self.assertEqual({r["workload"]: (r["scope_priority"], r["scope_advisories"]) for r in rows}, expected)
            cli(*args, "--format", "markdown", "--handoff-owner", "platform")
            scopes = output.read_text().split("    Asset: ")[1:]
            cli(*args, "--format", "text")
            lines = [line for line in output.read_text().splitlines() if line.startswith("  workload=")]
            for name, (tier, ids) in expected.items():
                section, = [s for s in scopes if f"Confirmed workload: {name}" in s]
                line, = [s for s in lines if f"workload={name}" in s]
                self.assertIn(f"Scope priority: {tier}", section)
                self.assertIn(f"Advisories: {ids}\n", section)
                self.assertTrue(line.endswith(f"advisories={ids}"))

    def test_advisory_values_remain_data_in_the_handoff(self):
        advisory = '=1+1,"SAMPLE"\n## EXTRA\x1b'
        with TemporaryDirectory() as directory:
            scan, out = Path(directory) / "scan", Path(directory) / "out"
            scan.write_text(json.dumps({"findings": [finding(1, WEB, kind=ECR, advisory=advisory)]}))
            args = ("--findings", scan, "--as-of", AS_OF.isoformat(), "--output", out)
            cli(*args, "--format", "csv")
            row, = csv.DictReader(StringIO(out.read_text()))
            self.assertEqual(row["scope_advisories"], "'" + advisory)
            for format_ in ("text", "markdown"):
                cli(*args, "--format", format_)
                content = out.read_text()
                self.assertIn(json.dumps(advisory)[1:-1], content)
                self.assertNotIn("\n## EXTRA", content)
                self.assertNotIn("\x1b", content)
