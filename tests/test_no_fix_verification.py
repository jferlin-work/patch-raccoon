"""Exercise mitigation guidance using only synthetic, offline inputs."""

from contextlib import redirect_stdout
import csv
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from make_demo import AS_OF, EC2, ECR, HOST_1, WEB, cve, finding
from patchqueue import Policy, diagnose
from patchqueue.__main__ import main


class NoFixVerificationTests(unittest.TestCase):
    def demo(self, format_):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--demo", "--format", format_]), 0)
        return output.getvalue()

    def test_same_urgent_tier_gives_patch_and_mitigation_different_checks(self):
        groups = json.loads(self.demo("json"))["queue"]
        urgent = {g["package"]: g for g in groups if g["priority"] == "P0_NOW"}
        patch, mitigation = urgent["demo-lib"], urgent["no-patch-lib"]
        self.assertEqual((patch["priority"], mitigation["priority"]), ("P0_NOW", "P0_NOW"))
        self.assertEqual((patch["action"], patch["fixed_version"]), ("PATCH", "1.2.4"))
        self.assertIn("replacement", " ".join(patch["verification_steps"]))
        self.assertEqual((mitigation["action"], mitigation["fixed_version"]), ("MITIGATE", None))
        steps = mitigation["verification_steps"]
        guidance = " ".join(steps).lower()
        for expected in ("unavailable", "vendor advisory", "approved", "verify", "temporary protection"):
            self.assertIn(expected, guidance)
        for unsupported in ("replacement", "rebuild", "after rollout"):
            self.assertNotIn(unsupported, guidance)
        csv_group = next(row for row in csv.DictReader(io.StringIO(self.demo("csv-detail")))
                         if row["action_id"] == mitigation["id"])
        self.assertEqual(json.loads(csv_group["verification_steps"]), steps)
        markdown = self.demo("markdown")
        for step in steps:
            self.assertIn(step, markdown)

    def test_developer_cli_text_binds_steps_to_each_displayed_action(self):
        groups = json.loads(self.demo("json"))["queue"]
        self.assertEqual([g["action"] for g in groups[:2]], ["PATCH", "MITIGATE"])
        for top in (1, 2):
            with self.subTest(top=top):
                text = subprocess.check_output(
                    [sys.executable, "-S", "-m", "patchqueue", "--demo", "--top", str(top), "--format", "text"],
                    cwd=Path(__file__).resolve().parents[1], text=True, timeout=10,
                )
                # The priority summary uses a colon. Each action row starts with a tier and a space.
                sections = re.split(r"(?m)^(?=P[0-3]_[A-Z]+ )", text)[1:]
                self.assertEqual(len(sections), top)
                for section, group in zip(sections, groups[:top], strict=True):
                    heading, *body = section.splitlines()
                    self.assertTrue(heading.startswith(f"{group['priority']} {group['action']} {group['package']}"))
                    self.assertTrue(heading.endswith(group["id"]))
                    self.assertIn("workload=web-prod | confirmed", body[0])
                    self.assertIn("Package execution is unconfirmed.", body[1])
                    self.assertEqual(body[2:], ["  - " + step for step in group["verification_steps"]])
                    for word in ("replacement", "rollout"):
                        self.assertEqual(word in section.lower(), group["action"] == "PATCH")

    def test_cli_verify_fix_waits_for_an_applicable_version(self):
        row = finding(1, HOST_1, fixed=None)
        del row["fixAvailable"]
        with TemporaryDirectory() as directory:
            src = Path(directory) / "findings.json"
            src.write_text(json.dumps({"findings": [row]}))
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["--findings", str(src), "--as-of", AS_OF.isoformat()]), 0)
        group, = json.loads(output.getvalue())["queue"]
        self.assertEqual((group["action"], group["fixed_version"]), ("VERIFY_FIX", None))
        steps = " ".join(group["verification_steps"])
        self.assertIn("no confirmed fixed version", steps)
        self.assertIn("Schedule a patch only if the advisory identifies a fixed version", steps)

    def test_package_availability_and_urgency_vary_independently(self):
        with TemporaryDirectory() as directory:
            src = Path(directory) / "findings.json"
            kev = Path(directory) / "kev.json"
            kev.write_text(json.dumps({"vulnerabilities": [{"cveID": cve(1)}]}))
            for kind, asset in ((ECR, WEB), (EC2, HOST_1)):
                for version, flag, known_unavailable in (
                    ("NotAvailable", "PARTIAL", True), ("unfixed", None, True), ("no fix", None, True),
                    (None, "NO", True), (None, "YES", False),
                    ("unknown", "PARTIAL", False), (None, None, False),
                ):
                    row = finding(1, asset, kind=kind, fixed=version)
                    row.pop("fixAvailable")
                    if flag is not None:
                        row["fixAvailable"] = flag
                    src.write_text(json.dumps({"findings": [row]}))
                    for feed in (kev, None):
                        with self.subTest(kind=kind, version=version, flag=flag, kev=bool(feed)):
                            group, = diagnose(src, kev=feed, policy=Policy(AS_OF))["queue"]
                            action = "MITIGATE" if feed or version == "NotAvailable" else "VERIFY_FIX"
                            self.assertEqual((group["action"], group["fixed_version"]), (action, None))
                            self.assertEqual(group["priority"], "P1_NEXT" if feed else "P2_VERIFY")
                            guidance = " ".join(group["verification_steps"]).lower()
                            self.assertEqual("a version fix is unavailable" in guidance, known_unavailable)
                            self.assertEqual("no confirmed fixed version" in guidance, not known_unavailable)
                            self.assertIn("installed", guidance)
                            self.assertIn("vendor advisory", guidance)
                            self.assertEqual("temporary protection" in guidance, action == "MITIGATE")
                            self.assertNotIn("rebuild", guidance)

    def test_group_with_mixed_evidence_preserves_both_observations(self):
        with TemporaryDirectory() as directory:
            src, kev = Path(directory) / "findings.json", Path(directory) / "kev.json"
            findings = []
            for i, version in enumerate(("NotAvailable", None), 1):
                row = finding(i, WEB, kind=ECR, advisory=cve(1), fixed=version, manager="NPM",
                              package="demo-tool", path="/app/node_modules/npm/node_modules/demo-tool/package.json")
                row["fixAvailable"] = "PARTIAL"
                findings.append(row)
            src.write_text(json.dumps({"findings": findings}))
            kev.write_text(json.dumps({"vulnerabilities": [{"cveID": cve(1)}]}))
            group, = diagnose(src, kev=kev, policy=Policy(AS_OF))["queue"]
        self.assertEqual((group["action"], group["findings"]), ("MITIGATE", 2))
        guidance = " ".join(group["verification_steps"])
        self.assertIn("Some observations mark a version fix unavailable", guidance)
        self.assertIn("others give no confirmed fixed version", guidance)
        self.assertIn("copy shipped inside npm", guidance)
        self.assertNotIn("update replaces it", guidance)
