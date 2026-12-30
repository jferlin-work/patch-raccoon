"""Exercise the distribution's single entry point with synthetic local evidence."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.cwd = Path(self.enterContext(TemporaryDirectory()))
        self.private = self.cwd / "private"

    def invoke(self, *args, code=0):
        result = subprocess.run([sys.executable, "-BS", "-m", "contrib.cli", *args], cwd=self.cwd,
                                env={"PYTHONPATH": str(ROOT), "HOME": str(self.cwd), "PATH": ""},
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, code, result.stderr + result.stdout)
        return result.stdout, result.stderr

    def test_wheel_mapping_and_command_help(self):
        metadata = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertEqual(metadata["project"]["dependencies"], [])
        self.assertEqual(metadata["project"]["scripts"]["patch-raccoon"], "patchqueue.ops.cli:main")
        packages = metadata["tool"]["setuptools"]
        self.assertEqual(packages["package-dir"]["patchqueue.ops"], "contrib")
        self.assertNotIn("contrib", packages["packages"])
        for init in (ROOT / "contrib").rglob("__init__.py"):
            suffix = init.parent.relative_to(ROOT / "contrib").parts
            self.assertIn(".".join(("patchqueue.ops", *suffix)), packages["packages"])
        for command in ("demo", "rank", "local", "connect", "run", "observe", "aws", "collect", "collect tags", "route",
                        "weekly run", "weekly check", "plan", "deliver", "tickets", "convert", "convert ecs",
                        "convert kubernetes", "convert gcp", "convert npm", "convert lineage", "fleet",
                        "fleet index", "fleet rollup"):
            with self.subTest(command=command):
                usage, _ = self.invoke(*command.split(), "--help")
                self.assertIn("patch-raccoon " + command, usage)
        self.assertIn("Offline evidence converters", self.invoke("convert", "--help")[0])
        self.assertIn("Offline multi-account Inspector capture tools", self.invoke("fleet", "--help")[0])
        for version_arg in ("--version", "-V", "version"):
            with self.subTest(version_arg=version_arg):
                out, _ = self.invoke(version_arg)
                self.assertRegex(out.strip(), r"^\d+\.\d+\.\d+$")
        self.assertFalse(self.private.exists())

    def test_demo_and_flag_only_compatibility_without_loading_clients(self):
        checks = [
            """
import sys
from contrib.cli import main
assert main(["--version"]) == 0
assert not ({"patchqueue.triage", "patchqueue.adapters", "patchqueue.routing"} & set(sys.modules))
""",
            """
import sys
from contrib.cli import main
try:
    main(["connect", "--help"])
except SystemExit as exc:
    assert exc.code == 0
else:
    raise AssertionError("connect --help did not exit cleanly")
assert not ({
    "patchqueue.triage",
    "patchqueue.adapters",
    "patchqueue.output",
    "patchqueue.routing",
    "contrib.collect_inspector",
    "contrib.gcp_occurrences",
    "contrib.tickets.providers.api",
} & set(sys.modules))
""",
            """
import sys
from contrib.cli import main
assert main(["rank", "--demo", "--top", "2"]) == 0
assert {name for name in sys.modules if name.startswith("contrib.")} == {"contrib.cli"}
assert "patchqueue.routing" not in sys.modules
""",
        ]
        for snippet in checks:
            result = subprocess.run([sys.executable, "-BS", "-c", snippet], cwd=ROOT,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.invoke("demo")[0])
        self.assertEqual(result.stdout, self.invoke("--demo", "--top", "2")[0])
        self.assertIn("blocked", self.invoke("rank", "--demo", "--gate", "kev-or-critical-live-fix", code=1)[0])
        self.assertFalse(self.private.exists())

    def test_demo_top_injection_respects_format_and_explicit_top(self):
        expected_out, _ = self.invoke("rank", "--demo", "--format", "metrics-jsonl")
        expected = json.loads(expected_out)
        self.assertEqual(expected["comparison_size"], 20)
        self.assertEqual(expected["urgent_findings_outside_severity_top"], 4)

        for args in (
            ("demo", "--format", "metrics-jsonl"),
            ("demo", "--format=metrics-jsonl"),
            ("demo", "--format", "brief", "--format", "metrics-jsonl"),
            ("demo", "--fo", "metrics-jsonl"),
            ("demo", "--for", "metrics-jsonl"),
            ("demo", "--form=metrics-jsonl"),
            ("demo", "--forma", "metrics-jsonl"),
        ):
            with self.subTest(args=args):
                out, _ = self.invoke(*args)
                self.assertEqual(out, expected_out)

        default_brief, _ = self.invoke("demo")
        for args in (
            ("demo", "--format", "brief"),
            ("demo", "--format=brief"),
            ("demo", "--fo=brief"),
            ("demo", "--format", "metrics-jsonl", "--format", "brief"),
            ("rank", "--demo", "--top", "2"),
        ):
            with self.subTest(args=args):
                self.assertEqual(self.invoke(*args)[0], default_brief)

        for args in (
            ("demo", "--format", "metrics-jsonl", "--top", "5"),
            ("demo", "--format=metrics-jsonl", "--top=5"),
            ("demo", "--for", "metrics-jsonl", "--to", "5"),
            ("demo", "--for", "metrics-jsonl", "--t", "5"),
        ):
            with self.subTest(args=args):
                parsed = json.loads(self.invoke(*args)[0])
                self.assertEqual(parsed["comparison_size"], 5)

        top_two = json.loads(self.invoke("demo", "--format", "metrics-jsonl", "--top", "2")[0])
        self.assertEqual(top_two["comparison_size"], 2)
        self.assertEqual(top_two["urgent_findings_outside_severity_top"], 5)

    def test_setup_and_run_are_private_and_do_not_save_permission(self):
        source = EXAMPLES / "portable.json"
        text, _ = self.invoke("connect", "--source", "file", "--file", source,
                              "--target", "github:example-org/review", "--save", "team")
        self.assertIn("patch-raccoon run team", text)
        self.assertNotIn("start.py", text)
        self.invoke("run", "team")
        run, = self.private.glob("run-*")
        self.invoke("local", source)
        brief, = (p for p in self.private.glob("run-*/brief.txt") if p.parent != run)
        self.assertIn("example-lib", brief.read_text())
        self.assertIn("example-lib", (run / "brief.txt").read_text())
        self.invoke("tickets", "team", "--run-dir", run)
        if os.name == "posix":
            for path in (run, brief, run / "tickets.json", self.private / "team.json"):
                self.assertEqual(path.stat().st_mode & 0o077, 0)
        setup = self.private / "team.json"
        config = json.loads(setup.read_text())
        for added in ({"collect": True}, {"sync_tickets": True}, {"apply": True}, {"policy": {"as_of": "now"}}):
            setup.write_text(json.dumps({**config, **added}))
            self.invoke("run", "team", code=2)
        self.assertEqual(len(list(self.private.glob("run-*"))), 2)

    def test_private_route_matches_existing_output_and_preserves_urgent_hold(self):
        scan = EXAMPLES / "review-demos/urgent-trivy-os.json"
        target = "github:example-org/review"
        self.invoke("connect", "--source", "file", "--file", scan, "--target", target, "--save", "team")
        policy = self.private / "policy.json"
        policy.write_text(json.dumps({"schema": "patch-raccoon/routing-policy/v1", "default_owner": "triage",
            "rules": [{"id": "image-owner", "fix_kind": "likely_base_image", "owner": "image-team",
                       "labels": [], "issue_type": "Task", "destination": target}]}))
        source = ["--findings", scan, "--kev", EXAMPLES / "kev.json", "--as-of", (EXAMPLES / "as-of.txt").read_text().strip()]
        route = [*source, "--routing-policy", policy]
        queue, routing, reference = (self.private / name for name in ("queue.json", "route.json", "reference.json"))
        self.invoke("rank", *source, "--output", queue)
        self.invoke("rank", *route, "--format", "routing-json", "--output", reference)
        self.assertEqual(self.invoke("route", *route, "--output", routing)[0], "")
        self.assertEqual(reference.read_bytes(), routing.read_bytes())
        self.invoke("route", *route, code=2)
        self.invoke("route", *route, "--output", routing, "--format=json", code=2)
        self.assertEqual(reference.read_bytes(), routing.read_bytes())
        plan = ["plan", "team", "--only", target, "--queue", queue, "--routing", routing]
        self.assertIn("route_not_resolved", self.invoke(*plan, "--out", "blocked", code=2)[1])
        self.assertFalse((self.private / "ticket-review-blocked.json").exists())
        self.invoke(*plan, "--verify-base-image", "--out", "verification")
        review = self.private / "ticket-review-verification.json"
        issue, = json.loads(review.read_text())["issues"]
        self.assertTrue(issue["review_only"])
        self.invoke("deliver", "apply", "team", "--only", target, "--plan", review, "--sha256", "0" * 64,
                    "--approval", "missing", code=2)
        self.assertFalse(list(self.private.glob("*.sqlite3")))

    def test_no_implicit_collection_or_delivery_and_static_command_names(self):
        self.assertIn("Plan only", self.invoke("aws")[0])
        for args in (["collect"], ["collect", "tags"], ["weekly", "run", "demo"], ["deliver"], ["plan", "--apply"],
                     ["unknown-input"], ["convert", "unknown-input"], ["fleet", "unknown-input"]):
            with self.subTest(args=args):
                _, errors = self.invoke(*args, code=2)
                self.assertNotIn("unknown-input", errors)
        text, _ = self.invoke("weekly", "check", "missing", "--within-hours", "1", code=3)
        self.assertEqual(json.loads(text)["check"], "missing")
        self.assertFalse(self.private.exists())
