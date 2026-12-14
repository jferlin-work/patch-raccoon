"""Synthetic approved positive and fail-closed proof controls. No external calls."""
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from contrib.connections import FORMAT as SETUP
from contrib.ticket_lifecycle import RECEIPTS, fingerprint
from contrib.ticket_plan import build_plan
from contrib.ticket_remediation import INSTALL, PROOF, read_remediation
from make_demo import ACCOUNT, ECR, REGION, WEB, cve, finding, target
from patchqueue import Capture, Policy, diagnose
from patchqueue.inputs import InputError
from patchqueue.pages import FORMAT

DEST = {"type": "github", "repo": "sample-org/review"}
BASE = f"arn:aws:ecs:{REGION}:{ACCOUNT}"
CLUSTER = BASE + ":cluster/example"
WORKLOAD = CLUSTER + "/service/fixture#app"
TASKS = [BASE + f":task/example/task-{n}" for n in (1, 2)]
TD = BASE + ":task-definition/example:2"
NEW = "sha256:" + "b" * 64
IMAGE = dict(account=ACCOUNT, region=REGION, repository="web", digest=NEW)
ROOT = Path(__file__).resolve().parents[1]


class ClosureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.t = lambda h: (self.now + timedelta(hours=h)).isoformat()
        self.old, self.old_capture = self.capture(True, [self.finding(1, "ACTIVE")])
        self.new, self.new_capture = self.capture(False, [self.finding(1, "CLOSED")])
        self.bind_prior()
        self.sources = {
            "service": {"failures": [], "services": [{
                "clusterArn": CLUSTER, "serviceArn": BASE + ":service/example/fixture", "status": "ACTIVE",
                "pendingCount": 0, "runningCount": 2, "desiredCount": 2, "taskDefinition": TD,
                "deployments": [{"status": "PRIMARY", "rolloutState": "COMPLETED", "taskDefinition": TD}]}]},
            "list_tasks": {"taskArns": TASKS},
            "describe_tasks": {"failures": [], "tasks": [{
                "taskArn": task, "clusterArn": CLUSTER, "group": "service:fixture", "taskDefinitionArn": TD,
                "lastStatus": "RUNNING", "containers": [{"name": "app", "lastStatus": "RUNNING",
                    "image": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/web:sample", "imageDigest": NEW}]}
                for task in TASKS]},
            "coverage": {"coveredResources": [{"resourceType": ECR, "scanType": "PACKAGE",
                         "resourceId": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/web/{NEW}",
                         "scanStatus": {"statusCode": "ACTIVE", "reason":"SUCCESSFUL"}, "lastScannedAt": self.t(-7)}]},
            "installed": {"schema": INSTALL, "method": "python-install-metadata", "image": IMAGE,
                          "inspected_at": self.t(-4), "distributions": [{"name": "demo_lib", "version": "1.2.4"}]},
        }

    def finding(self, index, state, successor=False):
        return finding(index, "web@" + NEW if successor else WEB, kind=ECR, status=state, manager="PIP", advisory=cve(1),
                       path="/app/site-packages/demo_lib-1.2.3.dist-info/METADATA")

    def write(self, path, obj):
        path = self.root / path
        path.write_text(json.dumps(obj))
        path.chmod(0o600)
        return path

    def capture(self, older, findings, *, explicit_statuses=True):
        dir_ = self.root / ("earlier" if older else "later")
        dir_.mkdir(exist_ok=True)
        page = self.write(dir_ / "page-000001.json", {"findings":findings})
        filters = {"awsAccountId": [{"comparison": "EQUALS", "value": ACCOUNT}]}
        if explicit_statuses:
            filters["findingStatus"] = [{"comparison": "EQUALS", "value": v} for v in ("ACTIVE", "CLOSED", "SUPPRESSED")]
        self.write(dir_ / "manifest.json", {"format": FORMAT, "region": REGION, "filterCriteria": filters,
                   "startedAt": self.t(-21 if older else -6), "completedAt": self.t(-20 if older else -5),
                   "expectedTotal": len(findings),
                   "pages": [{"file": page.name, "sha256":sha256(page.read_bytes()).hexdigest(), "requestTokenSha256":None}]})
        kw = {}
        if older:
            workload = target(WEB, WORKLOAD, kind=ECR, observed_at=self.t(-19))
            workload.update(deployment_source="ecs_describe_tasks", observed_running_tasks=2)
            kw["workloads"] = self.write("inventory.json", {"workloads": [workload]})
        return diagnose(Capture(dir_), policy=Policy(self.now + timedelta(hours=-18 if older else -1)), **kw), dir_

    def bind_prior(self):
        self.prior = build_plan(self.old, DEST)
        self.issue, = self.prior["issues"]
        self.accepted = self.t(-17)
        self.receipt = {"id": self.issue["id"], "remote":"12", "delivery":"a"*32, "state":"accepted",
                        "accepted_at": self.accepted, "note":None}
        self.receipts = {"schema": RECEIPTS, "project_id": "7", "plan_sha256": fingerprint(self.prior), "tickets":[self.receipt]}

    def approved(self, sources=None):
        inputs = {}
        for name, data in (sources or self.sources).items():
            p = self.write(name + ".json", data)
            ref = {"filename": p.name, "sha256": sha256(p.read_bytes()).hexdigest()}
            inputs[name] = [ref] if name == "describe_tasks" else ref
        approval = {"issue_id":self.issue["id"], "project_id":"7", "remote":"12", "delivery":"a"*32,
                    "accepted_at":self.accepted, "prior_plan_sha256":fingerprint(self.prior),
                    "previous_queue_sha256":fingerprint(self.old), "current_queue_sha256":fingerprint(self.new),
                    "previous_manifest_sha256":sha256((self.old_capture/"manifest.json").read_bytes()).hexdigest(),
                    "current_manifest_sha256":sha256((self.new_capture/"manifest.json").read_bytes()).hexdigest()}
        proof = self.write("proof.json", {"schema":PROOF, "reviewed_by":"fixture-reviewer", "reviewed_at":self.t(-2),
                           "change_completed_at":self.t(-9), "observed_at":self.t(-3), "approval":approval, "image":IMAGE,
                           "package":{"name":"demo-lib", "prior_version":"1.2.3", "fixed_version":"1.2.4"},
                           "artifacts":inputs})
        return proof, sha256(proof.read_bytes()).hexdigest()

    def plan(self, proof=None, clock=None):
        args = {"previous":self.old, "prior_plan": self.prior, "receipts": self.receipts, "project_id":"7",
                "previous_capture":self.old_capture, "capture":self.new_capture}
        if proof is not None:
            args.update(remediation=read_remediation(*proof), remediation_at=clock or self.t(0))
        return build_plan(self.new, DEST, history=args)

    def cli(self, proof, expected=0):
        (self.root/"private").mkdir(mode=0o700, exist_ok=True)
        self.write("private/team.json", {"format":SETUP, "destinations":[DEST],
                   "source":{"type":"file", "file":"queue.json"}})
        cmd = [sys.executable, "-S", "-m", "contrib.ticket_plan", "team", "--only", "github:sample-org/review",
               "--queue", str(self.write("queue.json", self.new)), "--out", "proof", "--previous-queue",
               str(self.write("old-queue.json", self.old)), "--previous-plan", str(self.write("prior.json", self.prior)),
               "--previous-capture", str(self.old_capture), "--capture", str(self.new_capture), "--receipts",
               str(self.write("receipts.json", self.receipts)), "--project-id", "7", "--remediation-proof", str(proof[0]),
               "--reviewed-proof-sha256", proof[1]]
        env = {"PATH":"", "HOME":str(self.root), "PYTHONPATH":str(ROOT)}
        result = subprocess.run(cmd, cwd=self.root, env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return self.root/"private/ticket-review-proof.json"

    def test_reviewed_exact_proof_drafts_one_comment_and_acceptance_suppresses(self):
        self.assertFalse(self.plan()["notes"])
        proof = self.approved()
        note, = self.plan(proof)["notes"]
        self.assertEqual(note["remediation_proof_sha256"], proof[1])
        self.assertEqual(len(json.loads(self.cli(proof).read_bytes())["notes"]), 1)
        self.receipt["note"] = {"id":note["id"], "state":"accepted"}
        self.assertFalse(self.plan(proof)["notes"])

    def test_active_related_advisory_in_successor_holds(self):
        old = self.finding(1, "ACTIVE")
        old["packageVulnerabilityDetails"].update(vulnerabilityId="VENDOR-A", relatedVulnerabilities=["CVE-2099-10000"])
        self.old, self.old_capture = self.capture(True, [old])
        self.bind_prior()
        closed = deepcopy(old)
        closed["status"] = "CLOSED"
        new = self.finding(2, "SUPPRESSED", True)
        new["packageVulnerabilityDetails"].update(vulnerabilityId="VENDOR-B", relatedVulnerabilities=["cve-2099-10000"])
        self.new, self.new_capture = self.capture(False, [closed, new])
        self.cli(self.approved(), expected=2)

    def test_forged_prior_installed_classification_from_a_manifest_holds(self):
        old = self.finding(1, "ACTIVE")
        old["packageVulnerabilityDetails"]["vulnerablePackages"][0]["filePath"] = "/app/requirements.txt"
        self.old, self.old_capture = self.capture(True, [old])
        self.old["queue"][0]["evidence"][0].update(evidence_kind="installed", installed_version="1.2.3")
        self.bind_prior()
        self.cli(self.approved(), expected=2)

    def test_receipt_timestamp_and_raw_manifest_bytes_are_bound(self):
        proof = self.approved()
        self.receipt["accepted_at"] = self.t(-16)
        self.cli(proof, expected=2)
        self.receipt["accepted_at"] = self.accepted
        path = self.new_capture/"manifest.json"
        path.write_bytes(path.read_bytes() + b" ")
        self.cli(proof, expected=2)

    def test_http_failure_and_mixed_rollout_or_expired_scan_do_not_qualify(self):
        for key in ("service", "coverage", "list_tasks", "describe_tasks"):
            invalid = deepcopy(self.sources)
            invalid[key]["ResponseMetadata"] = {"HTTPStatusCode":503}
            self.cli(self.approved(invalid), expected=2)
        invalid = deepcopy(self.sources)
        invalid["coverage"]["coveredResources"][0]["scanStatus"] = {"statusCode":"INACTIVE", "reason":"EXPIRED"}
        self.cli(self.approved(invalid), expected=2)
        invalid = deepcopy(self.sources)
        invalid["describe_tasks"]["tasks"][0]["containers"][0]["imageDigest"] = WEB.partition("@")[2]
        self.cli(self.approved(invalid), expected=2)

    def test_valid_but_different_repository_suffix_cannot_prove_successor_coverage(self):
        wrong = deepcopy(self.sources)
        coverage = wrong["coverage"]["coveredResources"][0]
        coverage["resourceId"] = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/unrelated/repository/web/{NEW}"
        proof = self.approved(wrong)
        with self.assertRaisesRegex(InputError, "exact successor package scan"):
            self.plan(proof)
        self.cli(proof, expected=2)
        wrong["coverage"]["coveredResources"].append(self.sources["coverage"]["coveredResources"][0])
        self.assertEqual(len(self.plan(self.approved(wrong))["notes"]), 1)

    def test_related_suppressed_finding_with_missing_or_malformed_resource_scope_blocks(self):
        for resources in ([], None, [{"type": ECR, "id": "not-a-digest",
                                      "details": {"awsEcrContainerImage": {"repositoryName": "unrelated",
                                                                         "imageHash": NEW}}}]):
            with self.subTest(resources=resources):
                active = self.finding(2, "SUPPRESSED", True)
                active["resources"] = resources
                active["packageVulnerabilityDetails"].update(vulnerabilityId="VENDOR-alias", relatedVulnerabilities=[cve(1)])
                self.new, self.new_capture = self.capture(False, [self.finding(1, "CLOSED"), active])
                proof = self.approved()
                with self.assertRaisesRegex(InputError, "tracked advisory"):
                    self.plan(proof)
                self.cli(proof, expected=2)

    def test_tracked_closed_arn_must_still_name_the_exact_original_image(self):
        for substitute in ([], "successor"):
            closed = self.finding(1, "CLOSED", substitute == "successor")
            if substitute == []:
                closed["resources"] = []
            self.new, self.new_capture = self.capture(False, [closed])
            proof = self.approved()
            with self.assertRaisesRegex(InputError, "original image identity"):
                self.plan(proof)
            self.cli(proof, expected=2)

    def test_wrong_native_finding_partition_never_corroborates_closure(self):
        active, closed = self.finding(1, "ACTIVE"), self.finding(1, "CLOSED")
        for row in (active, closed):
            row["findingArn"] = row["findingArn"].replace("arn:aws:", "arn:aws-cn:")
        self.old, self.old_capture = self.capture(True, [active])
        self.bind_prior()
        self.new, self.new_capture = self.capture(False, [closed])
        proof = self.approved()
        with self.assertRaisesRegex(InputError, "partition"):
            self.plan(proof)
        self.cli(proof, expected=2)

    def test_malformed_native_finding_id_cannot_corroborate_closure(self):
        active, closed = self.finding(1, "ACTIVE"), self.finding(1, "CLOSED")
        for row in (active, closed):
            row["findingArn"] = row["findingArn"].rsplit("/", 1)[0] + "/not-an-inspector-id"
        self.old, self.old_capture = self.capture(True, [active])
        self.bind_prior()
        self.new, self.new_capture = self.capture(False, [closed])
        proof = self.approved()
        with self.assertRaisesRegex(InputError, "Native finding identity"):
            self.plan(proof)
        self.cli(proof, expected=2)

    def test_implicit_lifecycle_scope_cannot_corroborate_absence_of_suppressed_findings(self):
        self.old, self.old_capture = self.capture(True, [self.finding(1, "ACTIVE")], explicit_statuses=False)
        self.bind_prior()
        self.new, self.new_capture = self.capture(False, [self.finding(1, "CLOSED")], explicit_statuses=False)
        proof = self.approved()
        with self.assertRaisesRegex(InputError, "explicit ACTIVE, CLOSED and SUPPRESSED"):
            self.plan(proof)
        self.cli(proof, expected=2)

    def test_expiration_and_future_clock_are_not_hidden_by_historical_queue_time(self):
        for clock in (self.t(26), self.t(-2)):
            with self.assertRaises(InputError):
                self.plan(self.approved(), clock=clock)
