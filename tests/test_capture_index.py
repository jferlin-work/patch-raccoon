"""Fictional accounts and small paging fixtures for the offline capture verifier."""

from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from make_demo import ACCOUNT, AS_OF, HOST_1, REGION, T, finding
from patchqueue import InputError
from patchqueue.capture_index import FORMAT, REPORT_FORMAT, verify_index
from patchqueue.pages import FORMAT as PAGE_FORMAT
from patchqueue.pages import capture_json


ROOT = Path(__file__).resolve().parents[1]
SECOND = "222222222222"
WEST = "us-west-2"
COUNTED = (AS_OF - timedelta(hours=2)).isoformat()


def row(index, account=ACCOUNT, region=REGION, **kwargs):
    result = finding(index, HOST_1, **kwargs)
    result["awsAccountId"] = account
    result["findingArn"] = result["findingArn"].replace(ACCOUNT, account).replace(REGION, region)
    result["resources"][0]["region"] = region
    return result


class CaptureIndexTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.index = self.root / "private-index.json"

    def write(self, path, document):
        path.write_text(json.dumps(document), encoding="utf-8")
        return sha256(path.read_bytes()).hexdigest()

    def capture(self, name, pages, *, account=ACCOUNT, region=REGION, total=None,
                started_at=T, completed_at=T, counted_at=COUNTED, filters=None):
        capture = self.root / name
        capture.mkdir()
        if total is None:
            total = sum(map(len, pages))
        manifest = {"format": PAGE_FORMAT, "region": region, "expectedTotal": total,
                    "startedAt": started_at, "completedAt": completed_at, "pages": [],
                    "filterCriteria": filters if filters is not None else {
                        key: [{"comparison": "EQUALS", "value": value}] for key, value in (
                            ("awsAccountId", account), ("findingStatus", "ACTIVE"),
                            ("findingType", "PACKAGE_VULNERABILITY"),
                        )
                    }}
        token_hash = None
        for number, batch in enumerate(pages, 1):
            filename = f"page-{number:06d}.json"
            doc = {"findings": batch}
            if number < len(pages):
                doc["nextToken"] = f"page-token-{number}"
            checksum = self.write(capture / filename, doc)
            manifest["pages"].append({"file": filename, "sha256": checksum, "requestTokenSha256": token_hash})
            token_hash = sha256(doc["nextToken"].encode()).hexdigest() if "nextToken" in doc else None
        checksum = self.write(capture / "manifest.json", manifest)
        return {"account": account, "region": region, "state": "capture", "directory": name,
                "manifestSha256": checksum, "expectedTotal": total, "countedAt": counted_at}

    def plan(self, *entries):
        self.write(self.index, {"format": FORMAT, "scopes": entries})

    def verify(self, **options):
        return verify_index(self.index, as_of=AS_OF, **options)

    def cli(self, output):
        return subprocess.run(
            [sys.executable, "-BS", "-m", "contrib.capture_index", "--index", self.index,
             "--output", output, "--as-of", AS_OF.isoformat()],
            cwd=ROOT, capture_output=True, text=True, timeout=10,
        )

    def test_complete_multiple_accounts_and_regions_with_verified_empty_scope(self):
        east = self.capture("east", [[row(1, severity="CRITICAL")], [row(2, severity="HIGH")]])
        west = self.capture("west", [[row(1, region=WEST, severity="LOW")]], region=WEST)
        empty = self.capture("member", [[]], account=SECOND)
        self.plan(east, west, empty)
        report = self.verify()
        self.assertEqual(report["format"], REPORT_FORMAT)
        self.assertEqual(report["scope_counts"], {"requested": 3, "complete": 3, "failed": 0, "unavailable": 0})
        self.assertTrue(report["all_requested_scopes_complete"])
        self.assertEqual((report["complete_total"], report["verified_findings"]), (3, 3))
        self.assertEqual([scope["findings"] for scope in report["scopes"]], [2, 1, 0])
        receipt = report["scopes"][0]
        self.assertEqual((receipt["account"], receipt["region"], receipt["manifest_sha256"]),
                         (ACCOUNT, REGION, east["manifestSha256"]))
        self.assertEqual(receipt["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(receipt["severity_counts"]["HIGH"], 1)
        out = self.root / "result.json"
        response = self.cli(out)
        self.assertEqual((response.returncode, response.stdout, response.stderr), (0, "", ""))
        self.assertEqual(json.loads(out.read_text()), report)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_no_partial_credit_after_terminal_count_failure(self):
        a = self.capture("east", [[row(1)], [row(2)]], total=3)
        b = self.capture("west", [[row(1, region=WEST)]], region=WEST)
        self.plan(a, b, {"account": SECOND, "region": REGION, "state": "unavailable"},
                  {"account": SECOND, "region": WEST, "state": "failed"})
        report = self.verify(project_scope=lambda account, region, rows: sum(1 for _ in rows))
        self.assertEqual([scope["status"] for scope in report["scopes"]],
                         ["failed", "complete", "unavailable", "failed"])
        self.assertEqual(report["verified_findings"], 1)
        self.assertIsNone(report["complete_total"])
        self.assertFalse(report["all_requested_scopes_complete"])
        self.assertNotIn("projection", report["scopes"][0])
        self.assertNotIn("findings", report["scopes"][0])
        self.assertEqual(report["scopes"][1]["projection"], 1)
        out = self.root / "partial.json"
        result = self.cli(out)
        self.assertEqual((result.returncode, result.stdout), (3, ""))
        self.assertNotIn(ACCOUNT, result.stderr)
        self.assertNotIn("private-index.json", result.stderr)
        last = out.read_bytes()
        repeated = self.cli(out)
        self.assertEqual((repeated.returncode, out.read_bytes()), (2, last))

    def test_scope_contract_checksum_and_finding_selector_verified(self):
        a = self.capture("east", [[row(1)]])
        wrong_status = self.capture("status", [[row(1, status="CLOSED")]])
        wrong_account = self.capture("account", [[row(1, account=SECOND)]])
        # An impossible count or an unexpected narrowing filter cannot certify the requested scope.
        manifest_path = self.root / "east" / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        for scope, reason in (
            (dict(a, manifestSha256="0" * 64), "capture_unverified"),
            (dict(a, expectedTotal=0), "scope_mismatch"),
            (dict(a, region=WEST), "scope_mismatch"),
            (wrong_status, "scope_mismatch"),
            (wrong_account, "capture_unverified"),
        ):
            with self.subTest(scope=scope["directory"], reason=reason):
                self.plan(scope)
                report = self.verify()
                self.assertEqual(report["scopes"][0],
                                 {"account": scope["account"], "region": scope["region"],
                                  "status": "failed", "reason": reason})
                self.assertIsNone(report["complete_total"])
        filters = manifest["filterCriteria"]
        filters["severity"] = [{"comparison": "EQUALS", "value": "HIGH"}]
        checksum = self.write(manifest_path, manifest)
        self.plan(dict(a, manifestSha256=checksum))
        self.assertEqual(self.verify()["scopes"][0]["reason"], "scope_mismatch")

    def test_freshness_binds_the_count_as_well_as_capture(self):
        exact = (AS_OF - timedelta(hours=48)).isoformat()
        expired = (AS_OF - timedelta(hours=48, seconds=1)).isoformat()
        future = (AS_OF + timedelta(seconds=1)).isoformat()
        a = self.capture("today", [[]], counted_at=exact)
        b = self.capture("dated", [[]], started_at=expired, completed_at=expired, counted_at=expired)
        c = self.capture("future", [[]], completed_at=future)
        for scope, code in ((a, None), (b, "capture_or_count_outside_window"), (c, "capture_or_count_outside_window"),
                            (dict(a, countedAt=expired), "capture_or_count_outside_window"),
                            (dict(a, countedAt=AS_OF.isoformat()), "capture_or_count_outside_window")):
            self.plan(scope)
            report = self.verify()
            self.assertEqual(report["scopes"][0]["reason"], code)
            self.assertEqual(report["scopes"][0]["status"], "failed" if code else "complete")

    def test_finding_arn_requires_the_region_partition_and_a_finding_identifier(self):
        standard = row(1)
        foreign = dict(standard, findingArn=standard["findingArn"].replace("arn:aws:", "arn:aws-cn:"))
        empty = row(1, account=SECOND, region=WEST)
        empty["findingArn"] = empty["findingArn"].partition("finding/")[0] + "finding/"
        china_region = "cn-north-1"
        china = row(1, region=china_region)
        china["findingArn"] = china["findingArn"].replace("arn:aws:", "arn:aws-cn:")
        self.plan(self.capture("wrong-partition", [[standard, foreign]]),
                  self.capture("missing-finding-id", [[empty]], account=SECOND, region=WEST),
                  self.capture("regional-partition", [[china]], region=china_region))
        report = self.verify()
        self.assertEqual([s["status"] for s in report["scopes"]], ["failed", "failed", "complete"])
        self.assertEqual(report["scopes"][0]["reason"], "scope_mismatch")
        self.assertEqual(report["scopes"][1]["reason"], "scope_mismatch")
        self.assertIsNone(report["complete_total"])
        self.assertEqual(report["verified_findings"], 1)

    def test_index_rejects_duplicate_scope_ambiguous_paths_and_tampered_page(self):
        a = self.capture("east", [[row(1)]])
        for scopes in ((a, a), (a, dict(a, account=SECOND, directory="EAST")),
                       (dict(a, directory="../east"),), (dict(a, expectedTotal=True),),
                       (dict(a, countedAt="2026-12-09T18:00:00"),)):
            self.plan(*scopes)
            with self.assertRaises(InputError):
                self.verify()
        self.plan(a)
        self.write(self.root / "east" / "page-000001.json", {"findings": [row(2)]})
        self.assertEqual(self.verify()["scopes"][0]["reason"], "capture_unverified")
        (self.root / "linked").symlink_to(self.root / "east", target_is_directory=True)
        self.plan(dict(a, directory="linked"))
        self.assertEqual(self.verify()["scopes"][0]["status"], "failed")

    def test_budget_shared_by_all_scopes(self):
        a = self.capture("east", [[row(1)]])
        b = self.capture("member", [[row(1, account=SECOND)]], account=SECOND)
        self.plan(a, b)
        bytes_used = sum(p.stat().st_size for p in self.root.glob("*/*.json"))
        for bound, exact in (("MAX_ROWS", 2), ("MAX_PAGES", 2), ("MAX_CAPTURE_BYTES", bytes_used)):
            with self.subTest(bound=bound), patch("patchqueue.capture_index." + bound, exact):
                self.assertEqual(self.verify()["complete_total"], 2)
            with self.subTest(bound=bound), patch("patchqueue.capture_index." + bound, exact - 1):
                report = self.verify()
                self.assertEqual([s["status"] for s in report["scopes"]], ["complete", "failed"])
                self.assertEqual(report["scopes"][1]["reason"], "replay_budget_exceeded")
                self.assertIsNone(report["complete_total"])

    def test_projector_consumes_exact_verified_rows_without_rereading_input(self):
        a = self.capture("east", [[row(1, severity="CRITICAL")], [row(2, severity="HIGH")]])
        self.plan(a)
        def projector(account, region, rows):
            self.assertEqual((account, region), (ACCOUNT, REGION))
            return [r["severity"] for r in rows]
        with patch("patchqueue.pages.capture_json", wraps=capture_json) as read:
            # The other read is the top-level plan, imported separately by the index module.
            self.assertEqual(self.verify(project_scope=projector)["scopes"][0]["projection"], ["CRITICAL", "HIGH"])
            self.assertEqual([call.args[0].name for call in read.call_args_list],
                             ["manifest.json", "page-000001.json", "page-000002.json"])
        with self.assertRaisesRegex(ValueError, "exhaust"):
            self.verify(project_scope=lambda account, region, rows: next(rows)["severity"])
