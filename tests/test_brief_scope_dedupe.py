"""Brief-only compression retains the scope of shared wording."""

from io import StringIO
import unittest

from patchqueue.output import asset_key, brief_locations, brief_why
from patchqueue.triage import P2


class BriefScopeDedupeTests(unittest.TestCase):
    def test_repeats_once_and_retains_unique_guidance_and_paths(self):
        locations, labels = [], {}
        for index, (name, severity, family) in enumerate(
            (("one", "HIGH", "Family-A"), ("two", "HIGH", "Family-A"),
             ("three", "CRITICAL", "Family-B"), ("four", "CRITICAL", "Family-A")), 1
        ):
            asset = {"account": "111111111111", "region": "us-east-1", "kind": "AWS_EC2_INSTANCE",
                     "id": f"i-{index:017d}"}
            scope = {"asset": asset, "status": "confirmed", "verification": None, "workload": name}
            row = {"priority": P2, "remediation_surface": "ec2_host", "evidence_kind": "os_database", "severity": severity, "reasons": ["scope_review"],
                   "path": f"/fictional/{name}", "owner": "demo",
                   "package_context": {"os_support": {"family": family, "release": "1"}}}
            locations.append((scope, [row]))
            labels[asset_key(asset)] = f"asset-{index}"
        out = StringIO()
        brief_locations({"priority": P2}, locations, {}, labels, out)
        body = out.getvalue()
        common = brief_why(P2, locations[0][1])
        distinct = brief_why(P2, locations[2][1])
        self.assertEqual(body.count(common), 1)
        self.assertEqual(body.count("Trivy flags Family-A"), 1)
        self.assertIn(f"Why: {common} [scopes 1, 2]", body)
        self.assertRegex(body, r"Where to look: Trivy flags Family-A[^\n]+\[scopes 1, 2\]")
        for index, name in enumerate(("one", "two"), 1):
            self.assertIn(f"Where: {name} (asset-{index}) [scope {index}]", body)
            self.assertIn(f"Reported path: /fictional/{name}", body)
        three = body.split("Where: three", 1)[1].split(f"  Why: {common}", 1)[0]
        self.assertIn(f"    Why: {distinct}", three)
        self.assertIn("Where to look: Trivy flags Family-B", three)
        self.assertNotIn("[scope 3]", body)
        self.assertIn("1 more scope groups in private JSON", body)
        self.assertNotIn("/fictional/four", body)
