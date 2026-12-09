"""Outside-user paths and regression boundaries for untrusted inputs."""

from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from make_demo import AS_OF, write_demo
from patchqueue.__main__ import main
from patchqueue.inputs import InputError, read_json

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
T = AS_OF.isoformat()


class OutsideUserTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def cli(self, *args, format_="json"):
        stream = StringIO()
        with redirect_stdout(stream):
            self.assertEqual(main([*map(str, args), "--format", format_]), 0)
        return stream.getvalue()

    def write(self, name, payload):
        path = self.tmp / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def example(self, name):
        return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))

    def review(self, filename):
        return json.loads(self.cli(
            "--findings", filename, "--workloads", EXAMPLES / "workloads.json",
            "--kev", EXAMPLES / "kev.json", "--as-of", T,
        ))

    def test_public_demo_contract(self):
        report = json.loads(self.cli("--demo"))
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["sources"]["finding_files"], {"inspector": 1, "portable": 1})
        baseline = report["baseline"]
        self.assertEqual(baseline["urgent_findings_total"], 5)
        self.assertEqual(len(baseline["urgent_findings_outside_severity_top"]), 4)

    def test_bundled_language_findings_follow_their_manifests(self):
        report = json.loads(self.cli("--demo"))
        by_path = {}
        for group in report["queue"]:
            if group["package"] != "sample-parser":
                continue
            paths = {row["path"] for row in group["evidence"]}
            self.assertEqual(len(paths), 1)
            path = paths.pop()
            self.assertNotIn(path, by_path)
            by_path[path] = group["assets"]
        self.assertEqual(by_path, {"/app/requirements.txt": 2, "/plugins/requirements.txt": 1})
        self.assertEqual(report["policy"]["as_of"], AS_OF.isoformat())

    def test_bundled_demo_reproduces_from_generator(self):
        write_demo(self.tmp)
        for path in self.tmp.iterdir():
            with self.subTest(fixture=path.name):
                self.assertEqual(path.read_bytes(), (EXAMPLES / path.name).read_bytes())

    def test_generic_and_trivy_ingest_produce_reason_coded_actions(self):
        for filename, source in (("portable.json", "sample-adapter"), ("trivy.json", "trivy")):
            with self.subTest(source=source):
                report = self.review(EXAMPLES / filename)
                group, = report["queue"]
                row, = group["evidence"]
                self.assertEqual((group["priority"], group["action"], group["owner"]),
                                 ("P0_NOW", "PATCH", "shop"))
                self.assertEqual(row["scanner"], source)
                self.assertIsNone(row["finding_arn"])
                self.assertIn(row["finding_ref"], report["baseline"]["top_refs"])

    def test_tag_and_ambiguous_digest_dont_join_inventory(self):
        original = self.example("trivy.json")
        for scenario in ("tag", "unlisted-digest"):
            with self.subTest(scenario=scenario):
                report = deepcopy(original)
                report["ArtifactName"] = (
                    "ghcr.io/example/checkout:latest" if scenario == "tag"
                    else "ghcr.io/example/checkout@sha256:" + "a" * 64
                )
                group, = self.review(self.write("test.json", report))["queue"]
                self.assertEqual((group["priority"], group["owner"]), ("P1_NEXT", None))
                row, = group["evidence"]
                self.assertIn("scanner_asset_not_bound_to_inventory", row["reasons"])

    def test_trivy_multiple_fix_tracks_are_not_called_one_patch(self):
        report = self.example("trivy.json")
        report["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = "1.2.4, 2.3.1"
        group, = self.review(self.write("test.json", report))["queue"]
        self.assertEqual((group["priority"], group["action"]), ("P0_NOW", "MITIGATE"))
        self.assertIsNone(group["fixed_version"])

    def test_portable_advisory_requires_asserted_cve_alias(self):
        doc = self.example("portable.json")
        item = doc["findings"][0]
        item["advisory"] = "GHSA-synthetic"
        evidence = self.review(self.write("test.json", doc))["queue"][0]["evidence"][0]
        self.assertIsNone(evidence["kev"])
        item["cves"] = ["CVE-2099-9000020"]
        group = self.review(self.write("test.json", doc))["queue"][0]
        self.assertEqual(group["priority"], "P0_NOW")
        self.assertEqual(group["evidence"][0]["kev_cves"], item["cves"])

    def test_alternate_manifests_are_not_one_fix_even_with_shared_target(self):
        doc = self.example("portable.json")
        one = doc["findings"][0]
        two = deepcopy(one)
        one["package"]["path"] = "app-a/requirements.txt"
        two["id"] += "-second"
        two["package"]["path"] = "app-b/requirements.txt"
        doc["findings"].append(two)
        report = self.review(self.write("test.json", doc))
        self.assertEqual(len(report["queue"]), 2)

    def test_metrics_forward_no_untrusted_strings(self):
        marker = "private-contact@example.invalid"
        doc = self.example("portable.json")
        item = doc["findings"][0]
        item["id"] = marker
        item["package"]["path"] = marker
        item["package"]["name"] = marker
        work = self.example("workloads.json")
        work["workloads"][-1]["owner"] = marker
        work["workloads"][-1]["workload"] = marker
        args = ("--findings", self.write("input.json", doc), "--workloads", self.write("workloads.json", work),
                "--as-of", T)
        raw = self.cli(*args)
        self.assertIn(marker, raw)
        public = self.cli(*args, format_="metrics-jsonl")
        self.assertNotIn(marker, public)
        self.assertEqual(len(public.splitlines()), 1)
        metrics = json.loads(public)
        self.assertEqual(set(metrics), {
            "schema", "as_of", "findings_ranked", "actions_total",
            "actions_by_priority", "actions_by_type", "urgent_findings_outside_severity_top",
            "comparison_size", "evidence_without_fresh_context", "evidence_without_owner",
            "evidence_without_epss",
        })
        self.assertEqual(metrics["schema"], "patch-raccoon.metrics.v1")

    def test_terminal_escapes_control_sequences(self):
        doc = self.example("portable.json")
        doc["findings"][0]["package"]["name"] = "demo\x1b[31m\nspoof"
        output = self.cli("--findings", self.write("test.json", doc), format_="text")
        self.assertNotIn("\x1b", output)
        self.assertIn(r"demo\u001b[31m\nspoof", output)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX named pipes")
    def test_named_pipe_is_refused_without_reading(self):
        path = self.tmp / "pipe"
        os.mkfifo(path)
        with self.assertRaisesRegex(InputError, "regular file"):
            read_json(path)

    def test_duplicate_json_keys_nonfinite_and_large_reports_fail(self):
        path = self.tmp / "bad.json"
        for content, message in (
            ('{"findings":[],"findings":[]}', "duplicate JSON key"),
            ('{"findings":NaN}', "non-finite JSON number"),
        ):
            with self.subTest(content=content):
                path.write_text(content, encoding="utf-8")
                with self.assertRaisesRegex(InputError, message):
                    read_json(path)
        with patch("patchqueue.inputs.MAX_JSON_BYTES", 8):
            with self.assertRaisesRegex(InputError, "input exceeds"):
                read_json(path)

    def test_metrics_failure_has_no_data_or_false_zero(self):
        filename = self.tmp / "private-user@example.invalid.json"
        filename.write_text("not JSON", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "patchqueue", "--findings", str(filename), "--format", "metrics-jsonl"],
            cwd=ROOT, capture_output=True, text=True, check=False, timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(filename.name, result.stderr)
        self.assertIn("rerun locally", result.stderr)

    def test_demo_needs_neither_network_nor_subprocesses(self):
        code = """import runpy, sys
def deny(event, args):
    if event.startswith(('socket.', 'subprocess.', 'urllib.')):
        raise PermissionError(event)
sys.addaudithook(deny)
sys.argv = ['patchqueue', '--demo', '--format', 'metrics-jsonl']
runpy.run_module('patchqueue', run_name='__main__')
"""
        result = subprocess.run([sys.executable, "-S", "-c", code], cwd=ROOT, check=True,
                                capture_output=True, text=True,
                                env={"PATH": os.defpath}, timeout=10)
        self.assertEqual(json.loads(result.stdout)["findings_ranked"], 27)


if __name__ == "__main__":
    unittest.main()
