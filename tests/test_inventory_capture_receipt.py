"""Capture coverage stays separate from findings, routing and portable metrics."""

from copy import deepcopy
from datetime import datetime
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from patchqueue.api import diagnose
from patchqueue.output import render
from patchqueue.triage import Policy


AS_OF = "2026-12-15T04:00:00+00:00"
RECEIPT = {
    "scope": "listed_tasks_reconciled",
    "observed_at": AS_OF,
    "counts": {"tasks_observed": 3, "workload_rows": 0, "missing_or_invalid_image_digest": 2,
               "not_a_count_PRIVATE_CANARY": 17},
    "private_label": "PRIVATE_CANARY",
}


def rendered(report, fmt):
    out = StringIO()
    render(report, fmt, out)
    return out.getvalue()


class CaptureReceiptTests(unittest.TestCase):
    def report(self, document):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "workloads.json"
            path.write_text(json.dumps(document))
            return diagnose(Path("examples/portable.json"), workloads=path,
                            policy=Policy(datetime.fromisoformat(AS_OF)))

    def test_receipt_is_allowlisted_and_does_not_change_decisions(self):
        raw = {"workloads": []}
        before = self.report(raw)
        after = self.report(dict(raw, ecs_capture=RECEIPT))
        self.assertEqual(before["queue"], after["queue"])
        self.assertEqual(before["inventory_matching"], after["inventory_matching"])
        self.assertEqual(rendered(before, "metrics-jsonl"), rendered(after, "metrics-jsonl"))
        self.assertEqual(rendered(before, "summary-csv"), rendered(after, "summary-csv"))
        self.assertEqual(after["inventory_capture"], {
            "state": "reported", "provider": "ecs", "scope": "listed_tasks_reconciled", "freshness": "fresh",
            "observed_at": AS_OF, "objects_observed": 3, "workload_rows": 0, "unusable_digest_rows": 2,
        })
        for fmt in ("brief", "text", "markdown"):
            result = rendered(after, fmt)
            self.assertIn("supplied ECS task listing reconciled", result)
            self.assertIn("2 running container observations skipped", result)
            self.assertIn("Coverage beyond the supplied scope was not assessed.", result)
            self.assertNotIn("PRIVATE_CANARY", result)
        self.assertNotIn("PRIVATE_CANARY", rendered(after, "json"))
        for owner in (after["queue"][0]["owner"], "no matching owner"):
            scoped = StringIO()
            render(after, "markdown", scoped, route_filter=("owner", owner))
            self.assertNotIn("Inventory capture", scoped.getvalue())

    def test_missing_scope_explains_how_to_supply_it(self):
        findings_only = diagnose(Path("examples/portable.json"), policy=Policy(datetime.fromisoformat(AS_OF)))
        for report in (findings_only, self.report({"workloads": []})):
            for fmt in ("brief", "text", "markdown"):
                with self.subTest(format=fmt, inventory=report["sources"]["inventory"]):
                    output = rendered(report, fmt)
                    self.assertIn("A missing match is not a confirmed absence.", output)
                    self.assertIn("Pass ECS or Kubernetes converter output to --workloads", output)
                    self.assertIn("docs/ecs.md or docs/kubernetes.md", output)
            self.assertNotIn("--workloads", rendered(report, "metrics-jsonl"))
            scoped = StringIO()
            render(report, "markdown", scoped, route_filter=("owner", "no matching owner"))
            self.assertNotIn("Inventory capture", scoped.getvalue())

    def test_missing_invalid_and_stale_metadata_never_rewrite_queue(self):
        raw = {"workloads": []}
        self.assertEqual(self.report(raw)["inventory_capture"], {"state": "not_reported"})
        for field, value in (("scope", []), ("observed_at", "bad"), ("counts", {"workload_rows": True,
                            "tasks_observed": 2}), ("counts", {"workload_rows": 1, "tasks_observed": 2})):
            receipt = deepcopy(RECEIPT)
            receipt[field] = value
            actual = self.report(dict(raw, ecs_capture=receipt))
            self.assertEqual(actual["inventory_capture"], {"state": "invalid"})
            self.assertEqual(actual["queue"], self.report(raw)["queue"])
        kube = {"scope": "supplied_pods_only", "observed_at": "2026-01-03T00:00:00+00:00",
                "cluster": "PRIVATE_CANARY", "counts": {"pods_observed": 7, "workload_rows": 0}}
        self.assertEqual(self.report(dict(raw, kubernetes_capture=kube))["inventory_capture"]["freshness"], "stale")
        kube["observed_at"] = "2026-12-16T00:00:00+00:00"
        actual = self.report(dict(raw, kubernetes_capture=kube))
        self.assertIn("supplied Kubernetes Pods only (future)", rendered(actual, "brief"))
        self.assertNotIn("PRIVATE_CANARY", rendered(actual, "json"))


    def test_capture_cannot_describe_nonmatching_workload_rows(self):
        receipt = deepcopy(RECEIPT)
        receipt["counts"]["workload_rows"] = 1
        row = {"account": "111122223333", "region": "us-east-1", "resource_type": "AWS_ECR_CONTAINER_IMAGE",
               "resource_id": "fictional@sha256:" + "a" * 64, "workload": "fictional",
               "observed_at": AS_OF, "deployed": True}
        raw = {"workloads": [row], "ecs_capture": receipt}
        self.assertEqual(self.report(raw)["inventory_capture"], {"state": "invalid"})
        row["deployment_source"] = "ecs_describe_tasks"
        self.assertEqual(self.report(raw)["inventory_capture"]["state"], "reported")
        row["observed_at"] = "2026-12-15T03:00:00+00:00"
        self.assertEqual(self.report(raw)["inventory_capture"], {"state": "invalid"})


    def test_pod_receipt_cannot_describe_host_inventory(self):
        row = {"resource_type": "HOST", "resource_id": "fictional-host", "workload": "fictional",
               "observed_at": AS_OF, "deployed": True}
        kube = {"scope": "supplied_pods_only", "observed_at": AS_OF,
                "counts": {"pods_observed": 1, "workload_rows": 1}}
        actual = self.report({"workloads": [row], "kubernetes_capture": kube})
        self.assertEqual(actual["inventory_capture"], {"state": "invalid"})
