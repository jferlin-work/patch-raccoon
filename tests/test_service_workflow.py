"""Follow one synthetic base change from two private registry images to running tasks."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from contrib.ecs_inventory import main as ecs
from make_demo import ACCOUNT, REGION, T
from patchqueue.__main__ import main as queue
from test_ecs_inventory import container, task
from test_layers import binding, observed


class ServiceWorkflowTests(unittest.TestCase):
    def test_two_build_consumers_and_one_base_change(self):
        repo = "example/worker"
        registry = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com"
        digests = ["sha256:" + digit * 64 for digit in "abcd"]
        images = [f"{repo}@{digest}" for digest in digests]
        findings = [observed(i * 3 + j, image, package=f"sample-{j}", path="/var/lib/dpkg/status")
                    for i, image in enumerate(images) for j in range(3)]
        # Two replicas on the first digest, another on the second. Others have no task in this capture.
        tasks = [task(i, containers=[container(image=f"{registry}/{repo}:stable", imageDigest=digest)])
                 for i, digest in enumerate([digests[0], digests[0], digests[1]], start=1)]
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            root = Path(tmp)
            def save(name, data):
                path = root / name
                path.write_text(json.dumps(data), encoding="utf-8")
                return str(path)
            observed_tasks = save("tasks", {"tasks": tasks, "failures": []})
            listing = save("listed", {"taskArns": [t["taskArn"] for t in tasks]})
            inventory, out = root / "inventory", root / "queue"
            self.assertEqual(ecs([observed_tasks, "--listed-tasks", listing, "--observed-at", T,
                                  "--output", str(inventory)]), 0)
            source = save("findings", {"findings": findings})
            lineage = save("lineage", {"format": "patch-raccoon/base-lineage/v1",
                                       "bindings": [binding(image) for image in images]})
            self.assertEqual(queue(["--findings", source, "--expect-total", "12", "--workloads", str(inventory),
                                    "--base-lineage", lineage, "--as-of", T, "--output", str(out)]), 0)
            report = json.loads(out.read_text(encoding="utf-8"))
        rows = [e for action in report["queue"] for e in action["evidence"]]
        self.assertEqual(len(report["queue"]), 12)
        self.assertEqual(report["diagnostics"]["finding_assets_without_workload_match"], 2)
        self.assertEqual({e["asset"]["id"] for e in rows if e["workload_live_confirmed"]}, set(images[:2]))
        self.assertTrue(all(e["deployment_source"] == "ecs_describe_tasks" for e in rows if e["workload"]))
        self.assertFalse(any(e["package_runtime_observed"] for e in rows))
        for action in report["queue"]:
            ecs_check = any("running ECS containers" in step for step in action["verification_steps"])
            self.assertEqual(ecs_check, action["evidence"][0]["workload_live_confirmed"])
        rebuild, = report["base_layers"]["rebuild_recommendations"]
        self.assertEqual((rebuild["platform_images"], len(rebuild["components"])), (4, 12))
        self.assertNotIn("retirement_review", report)
