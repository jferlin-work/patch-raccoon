"""The gate emits only counts and never treats missing evidence as a clean result."""

from datetime import timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from patchqueue.gate import critical_live_fix

from make_demo import AS_OF, ECR, STALE, WEB, cve, finding, target
from test_brief import cli
from test_digest_map import AMD, AMD64, INDEX, OCI, REPO


GATE = ("--gate", "kev-or-critical-live-fix")


class GateTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def gate(self, results, *, release=AS_OF, kev=True, workloads=(), extra=()):
        scan, catalog, inventory = (self.root / name for name in ("scan", "kev", "inventory"))
        scan.write_text(json.dumps({"findings": results}))
        catalog.write_text(json.dumps({
            "count": 1, "dateReleased": release.isoformat() if release else None,
            "vulnerabilities": [{"cveID": cve(10)}],
        }))
        inventory.write_text(json.dumps({"workloads": workloads}))
        return cli(*GATE, "--findings", scan, "--as-of", AS_OF.isoformat(),
                   *(("--kev", catalog) if kev else ()),
                   *(("--workloads", inventory) if workloads else ()),
                   *extra, check=False)

    def test_kev_truth_and_freshness(self):
        known = finding(10, WEB, kind=ECR)
        other = finding(11, WEB, kind=ECR)
        self.assertEqual(self.gate([known], extra=("--top", 1)).returncode, 1)
        self.assertEqual(self.gate([other]).returncode, 0)
        self.assertIn("no_match_in_evaluated_inputs", self.gate([other]).stdout)
        for bad_release in (None, AS_OF - timedelta(days=8), AS_OF + timedelta(hours=1)):
            for row in (known, other):
                self.assertEqual(self.gate([row], release=bad_release).returncode, 3)
        self.assertEqual(self.gate([other], kev=False).returncode, 3)
        self.assertEqual(self.gate([]).returncode, 3)

    def test_live_fix_and_single_finding_count(self):
        critical = finding(11, WEB, severity="CRITICAL", kind=ECR, image_count=9,
                           manager="OS", path="/var/lib/dpkg/status")
        live = target(WEB, "fictional-private-workload", kind=ECR)
        both = [live, dict(live, workload="another-workload")]
        blocked = self.gate([critical], workloads=both, kev=False)
        self.assertEqual(blocked.returncode, 1)
        self.assertIn("matched=1; unresolved=0; evaluated=1", blocked.stdout)
        for private in (WEB, cve(11), "fictional-private-workload"):
            self.assertNotIn(private, blocked.stdout + blocked.stderr)
        for workloads in ([], [dict(live, deployed=False)], [dict(live, observed_at=STALE)],
                          [dict(live, observed_at=(AS_OF + timedelta(hours=1)).isoformat())]):
            self.assertEqual(self.gate([critical], workloads=workloads).returncode, 3)
        no_fix = finding(11, WEB, severity="CRITICAL", kind=ECR, fixed=None)
        self.assertEqual(self.gate([no_fix], workloads=both).returncode, 0)
        declared = finding(11, WEB, severity="CRITICAL", kind=ECR, manager="PYTHON",
                           path="/srv/requirements.txt")
        self.assertEqual(self.gate([declared], workloads=both).returncode, 3)

    def test_inferred_only_live_is_visible_but_cannot_block(self):
        base = target(f"{REPO}@{INDEX}", "private-inferred-workload", kind=ECR)
        index = {"account": base["account"], "region": base["region"], "repository": REPO,
                 "index_digest": INDEX, "observed_at": AS_OF.isoformat(),
                 "manifests": [{"digest": AMD, "mediaType": OCI, "platform": AMD64}]}
        path = self.root / "map"
        path.write_text(json.dumps({"format": "patch-raccoon/digest-map/v1", "images": [index]}))
        critical = finding(11, f"{REPO}@{AMD}", kind=ECR, severity="CRITICAL",
                           manager="OS", path="/var/lib/dpkg/status")
        inferred = dict(base, platform=AMD64)
        another = dict(inferred, workload="private-inferred-replica")
        observed = dict(base, workload="private-observed-workload", running_digest=AMD)

        def evaluate(workloads):
            result = self.gate([critical], workloads=workloads, extra=("--digest-map", path))
            for private in (REPO, AMD, cve(11), "private-inferred", "private-observed"):
                self.assertNotIn(private, result.stdout + result.stderr)
            return result

        result = evaluate([inferred, another])
        self.assertEqual(result.returncode, 3)
        self.assertIn("inconclusive; matched=0; unresolved=1; evaluated=1;", result.stdout)
        self.assertIn("observed_live_findings=0; inferred_only_live_findings=1;", result.stdout)
        result = evaluate([inferred, observed])
        self.assertEqual(result.returncode, 1)
        self.assertIn("blocked; matched=1; unresolved=0; evaluated=1;", result.stdout)
        self.assertIn("observed_live_findings=1; inferred_only_live_findings=0;", result.stdout)
        result = evaluate([dict(inferred, observed_at=STALE)])
        self.assertEqual(result.returncode, 3)
        self.assertIn("observed_live_findings=0; inferred_only_live_findings=0;", result.stdout)

    def test_exact_image_and_fix_requirements_are_not_combined_across_candidates(self):
        row = {"severity": "CRITICAL", "fixed_version": "9.9.9",
               "workload_live_confirmed": True, "evidence_kind": "installed", "reasons": []}
        self.assertIs(critical_live_fix(dict(row, image_identity_basis="observed_child")), True)
        self.assertIsNone(critical_live_fix(dict(row, image_identity_basis="platform_child")))
        self.assertIsNone(critical_live_fix(dict(row, reasons=["conflicting_fix_reports"])))
        self.assertIsNone(critical_live_fix(dict(row, evidence_kind="unknown")))
        self.assertIsNone(critical_live_fix(dict(row, severity="UNTRIAGED")))

    def test_no_report_or_input_paths_on_gate_error(self):
        broken = self.root / "fictional-private-file"
        broken.write_text("malformed")
        result = cli(*GATE, "--findings", broken, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(str(broken), result.stderr)
        self.assertEqual(cli(*GATE, "--demo", "--format", "json", check=False).returncode, 2)
        self.assertEqual(cli("--demo", "--gate-max-kev-age-hours", 2, check=False).returncode, 2)
        # Legacy render mode is still available with no automatic gate.
        self.assertIn("schema_version", cli("--demo", "--format", "json").stdout)
