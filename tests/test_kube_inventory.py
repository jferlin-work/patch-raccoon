import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from contrib.kube_inventory import convert
from patchqueue.inputs import InputError, workload_entries


HOST = "012345678901.dkr.ecr.us-east-1.amazonaws.com"
DIGEST = "sha256:" + "a" * 64
STAMP = "2026-01-02T03:04:05Z"
REF = f"{HOST}/team/demo"
IMAGE_ID = f"docker-pullable://{REF}@{DIGEST}"


def pod(name="demo-a", uid="pod-a", namespace="demo"):
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"namespace": namespace, "name": name, "uid": uid, "ownerReferences": [
            {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "demo-abc", "uid": "rs-a", "controller": True},
        ]},
        "spec": {"containers": [{"name": "worker", "image": f"{REF}:stable"}]},
        "status": {"phase": "Running", "containerStatuses": [
            {"name": "worker", "imageID": IMAGE_ID, "state": {"running": {}}},
        ]},
    }


class KubernetesInventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "pods.json"
        self.output = Path(temp.name) / "inventory.json"

    def capture(self, *pods, kind="List", meta=None):
        self.path.write_text(json.dumps({"apiVersion": "v1", "kind": kind, "metadata": meta or {}, "items": pods}))

    def test_exact_ecr_join_and_immediate_owner(self):
        self.capture(pod(), pod("demo-b", "pod-b"), pod("demo-c", "pod-c", "other"))
        report, counts = convert(self.path, STAMP, "cluster-one")
        self.assertEqual(counts, {"additional_pods": 1, "pods_observed": 3, "workload_rows": 2})
        self.assertEqual(report["kubernetes_capture"]["scope"], "supplied_pods_only")
        row = report["workloads"][0]
        self.assertEqual((row["account"], row["region"], row["resource_id"]),
                         ("012345678901", "us-east-1", f"team/demo@{DIGEST}"))
        self.assertEqual(row["workload"], "k8s/cluster-one/demo/apps/v1/ReplicaSet/demo-abc@rs-a#containers/worker")
        self.assertIs(row["deployed"], True)
        self.output.write_text(json.dumps(report))
        self.assertTrue(next(workload_entries(self.output))[1].deployed)

    def test_unknown_and_conflicting_runtime_lookups_do_not_confirm(self):
        cases = {
            "missing_or_unusable_image_digest": [DIGEST, f"{REF}:latest", f"containerd://{DIGEST}", ""],
            "conflicting_image_identity": [f"{HOST}/team/other@{DIGEST}",
                                           f"112345678901.dkr.ecr.us-east-1.amazonaws.com/team/demo@{DIGEST}"],
        }
        for reason, values in cases.items():
            for value in values:
                with self.subTest(value=value):
                    item = pod()
                    item["status"]["containerStatuses"][0]["imageID"] = value
                    self.capture(item)
                    report, counts = convert(self.path, STAMP, "cluster-one")
                    self.assertEqual(report["workloads"], [])
                    self.assertEqual(counts[reason], 1)

    def test_status_reference_from_different_registry_does_not_confirm(self):
        item = pod()
        item["status"]["containerStatuses"][0]["image"] = "registry.example.invalid/team/demo:stable"
        self.capture(item)
        report, counts = convert(self.path, STAMP, "cluster-one")
        self.assertFalse(report["workloads"])
        self.assertEqual(counts["conflicting_image_identity"], 1)

    def test_pinned_mismatch_and_missing_status_are_explicit(self):
        item = pod()
        item["spec"]["containers"][0]["image"] = f"{REF}@sha256:" + "b" * 64
        item["spec"]["containers"].append({"name": "sidecar", "image": REF})
        self.capture(item)
        report, counts = convert(self.path, STAMP, "cluster-one")
        self.assertFalse(report["workloads"])
        self.assertEqual(counts["conflicting_image_identity"], 1)
        self.assertEqual(counts["missing_container_status"], 1)

    def test_reject_conflicting_pod_or_container_and_partial_list(self):
        item = pod()
        cases = [([item, copy.deepcopy(item)], {}),
                 ([item], {"continue": "next-page"})]
        duplicate = copy.deepcopy(item)
        duplicate["status"]["containerStatuses"] *= 2
        cases.append(([duplicate], {}))
        for items, meta in cases:
            self.capture(*items, meta=meta)
            with self.assertRaises(InputError):
                convert(self.path, STAMP, "cluster-one")

    def test_podlist_and_running_sidecar(self):
        item = pod()
        del item["kind"], item["apiVersion"]
        item["metadata"].pop("ownerReferences")
        item["spec"]["initContainers"] = item["spec"]["containers"]
        item["status"]["initContainerStatuses"] = item["status"].pop("containerStatuses")
        self.capture(item, kind="PodList")
        report, _ = convert(self.path, STAMP, "cluster-one")
        self.assertTrue(report["workloads"][0]["workload"].endswith("Pod/demo-a@pod-a#initContainers/worker"))
        item["status"]["initContainerStatuses"][0]["state"] = {"terminated": {}}
        self.capture(item, kind="PodList")
        self.assertEqual(convert(self.path, STAMP, "cluster-one")[1]["container_not_confirmed_running"], 1)

    def test_ephemeral_workload_requires_its_own_running_status(self):
        item = pod()
        item["spec"]["ephemeralContainers"] = [{"name": "debug", "image": f"{REF}:debug"}]
        self.capture(item)
        report, counts = convert(self.path, STAMP, "cluster-one")
        self.assertEqual(len(report["workloads"]), 1)
        self.assertEqual(counts["missing_container_status"], 1)
        item["status"]["ephemeralContainerStatuses"] = [
            {"name": "debug", "imageID": IMAGE_ID, "state": {"running": {}}},
        ]
        self.capture(item)
        report, counts = convert(self.path, STAMP, "cluster-one")
        self.assertEqual(counts["workload_rows"], 2)
        self.assertTrue(any(row["workload"].endswith("#ephemeralContainers/debug") for row in report["workloads"]))

    def test_missing_pod_or_owner_uid_does_not_confirm(self):
        item, other = pod(), pod("other", "other")
        del item["metadata"]["uid"], other["metadata"]["ownerReferences"][0]["uid"]
        self.capture(item, other)
        report, counts = convert(self.path, STAMP, "cluster-one")
        self.assertFalse(report["workloads"])
        self.assertEqual(counts["missing_or_invalid_pod_identity"], 1)
        self.assertEqual(counts["invalid_controller_identity"], 1)

    def test_cli_writes_private_inventory_and_prints_only_totals(self):
        self.capture(pod())
        command = [sys.executable, "-S", "-m", "contrib.kube_inventory", str(self.path), "--cluster",
                   "cluster-one", "--observed-at", STAMP, "--output"]
        done = subprocess.run(command + [str(self.output)], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(done.stdout), {"pods_observed": 1, "workload_rows": 1})
        self.assertEqual(self.output.stat().st_mode & 0o077, 0)
        self.assertEqual(subprocess.run(command + [str(self.path)], capture_output=True).returncode, 2)
        self.assertTrue(json.loads(self.path.read_text())["items"])
