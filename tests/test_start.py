"""Exercise the checkout entry point with public fixtures and a local AWS CLI stand-in."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
SCOPE = ["--profile", "example-reader", "--region", "us-east-1", "--account", "111111111111"]


class StartTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.private = self.root / "private"
        self.env = {**os.environ, "PATH": str(self.root), "HOME": str(self.root),
                    "AWS_PROFILE": "unselected-profile", "AWS_EC2_METADATA_DISABLED": "true"}

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-B", "-S", str(ROOT / "start.py"), *args],
                              cwd=self.root, env=self.env, capture_output=True, text=True, timeout=15)

    def test_demo_matches_native_first_view(self):
        result = self.invoke()
        native = subprocess.check_output([sys.executable, "-S", "-m", "patchqueue", "--demo", "--top", "2"],
                                         cwd=ROOT, text=True)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, native, ""))
        self.assertFalse(self.private.exists())

    def test_each_file_uses_native_private_brief_and_optional_inventory(self):
        for name in ("inspector", "trivy", "portable"):
            for inventory in ([], ["--workloads", str(EXAMPLES / "workloads.json")]):
                with self.subTest(name=name, inventory=bool(inventory)):
                    path = str(EXAMPLES / f"{name}.json")
                    result = self.invoke("local", path, *inventory)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    output = self.root / result.stdout.splitlines()[0].split(" at ")[1]
                    self.assertIn(output, self.private.glob("run-*/brief.txt"))
                    self.assertEqual("--workloads" in result.stdout, not inventory)
                    reference = self.root / "native.txt"
                    subprocess.run([sys.executable, "-S", "-m", "patchqueue", "--findings", path, *inventory,
                                    "--format", "brief", "--output", str(reference)], cwd=ROOT, check=True)
                    self.assertEqual(output.read_bytes(), reference.read_bytes())
                    if not inventory:
                        self.assertIn("Workload unconfirmed", output.read_text())
                    self.assertNotIn("CVE-", result.stdout)
                    if os.name == "posix":
                        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
                        self.assertEqual(output.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(len(list(self.private.iterdir())), 6)

    def test_bad_inputs_give_recovery_without_a_report(self):
        other = self.root / "other.json"
        other.write_text("{}")
        result = self.invoke("local", str(other))
        self.assertEqual(result.returncode, 2)
        self.assertIn("Inspector list-findings, Trivy v2 JSON, or patch-raccoon/v1 JSON", result.stderr)
        row = json.loads((EXAMPLES / "inspector.json").read_text())["findings"][0]
        del row["resources"]
        other.write_text(json.dumps({"findings": [row]}))
        malformed = self.invoke("local", str(other))
        self.assertEqual(malformed.returncode, 2)
        self.assertNotIn(row["findingArn"], malformed.stderr + malformed.stdout)
        result = self.invoke("local", str(EXAMPLES / "portable.json"), "--workloads", "absent.json")
        self.assertEqual(result.returncode, 2)
        self.assertIn("omit --workloads", result.stderr)
        self.assertEqual(list(self.private.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "checks POSIX ownership boundaries")
    def test_refuses_redirected_or_writable_private_root(self):
        other = self.root / "elsewhere"
        other.mkdir()
        self.private.symlink_to(other, target_is_directory=True)
        cmd = ("local", str(EXAMPLES / "trivy.json"))
        self.assertEqual(self.invoke(*cmd).returncode, 2)
        self.assertEqual(list(other.iterdir()), [])
        self.private.unlink()
        self.private.mkdir()
        self.private.chmod(0o777)
        self.assertEqual(self.invoke(*cmd).returncode, 2)
        self.assertEqual(list(self.private.iterdir()), [])

    def install_stub(self, pages=(), *, fail_at=None):
        # The stand-in sees the same argv and private request files as a real executable.
        (self.root / "pages.json").write_text(json.dumps(pages))
        self.env["FAIL_AT"] = fail_at or ""
        stub = self.root / "aws"
        stub.write_text(f"#!{sys.executable}\n" + """
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
request = None
if args[:2] == ["inspector2", "list-findings"]:
    request = json.loads(Path(args[args.index("--cli-input-json") + 1][7:]).read_text())
with Path("calls").open("a") as log:
    print(json.dumps([args, request]), file=log)
if args[0] == os.environ["FAIL_AT"]:
    sys.exit("synthetic-provider-detail")
if request is None:
    sys.exit(0 if args[:3] == ["configure", "get", "sso_role_name"] else 1)
pages = json.loads(Path("pages.json").read_text())
print(json.dumps(pages[1 if "nextToken" in request else 0]))
""")
        stub.chmod(0o700)

    @unittest.skipUnless(os.name == "posix", "uses a temporary executable with a shebang")
    def test_aws_plan_and_invalid_runs_make_no_calls(self):
        self.install_stub()
        for args in ([], SCOPE, [*SCOPE, "--expect-total", "0"]):
            result = self.invoke("aws", *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Plan only", result.stdout)
        for args in (SCOPE, [*SCOPE, "--expect-total", "-1"], ["--expect-total", "1"],
                     [*SCOPE[:-1], "123", "--expect-total", "1"]):
            self.assertEqual(self.invoke("aws", "--run", *args).returncode, 2)
        self.assertEqual(self.invoke("aws", "--ru", *SCOPE, "--expect-total", "0").returncode, 2)
        self.assertFalse((self.root / "calls").exists())
        self.assertFalse(self.private.exists())

    @unittest.skipUnless(os.name == "posix", "uses a temporary executable with a shebang")
    def test_verified_capture_and_brief_share_the_scoped_run(self):
        findings = json.loads((EXAMPLES / "inspector.json").read_text())["findings"][:2]
        self.install_stub([{"findings": findings[:1], "nextToken": "fictional-next"}, {"findings": findings[1:]}])
        result = self.invoke("aws", "--run", *SCOPE, "--expect-total", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--findings-dir", result.stdout)
        run, = self.private.iterdir()
        capture = run / "capture"
        manifest = json.loads((capture / "manifest.json").read_text())
        self.assertEqual((manifest["expectedTotal"], len(manifest["pages"])), (2, 2))
        reference = self.root / "reference"
        subprocess.run([sys.executable, "-S", "-m", "patchqueue", "--findings-dir", str(capture),
                        "--expect-total", "2", "--format", "brief", "--output", str(reference)], cwd=ROOT, check=True)
        self.assertEqual((run / "brief.txt").read_bytes(), reference.read_bytes())
        calls = [json.loads(line) for line in (self.root / "calls").read_text().splitlines()]
        self.assertEqual(calls[0], [["configure", "get", "sso_role_name", "--profile", "example-reader"], None])
        self.assertEqual(len(calls), 3)
        filters = {k: [{"comparison": "EQUALS", "value": v}] for k, v in
                   (("awsAccountId", "111111111111"), ("findingType", "PACKAGE_VULNERABILITY"),
                    ("findingStatus", "ACTIVE"))}
        for argv, request in calls[1:]:
            self.assertEqual(argv[:2], ["inspector2", "list-findings"])
            self.assertEqual(argv[argv.index("--profile") + 1], "example-reader")
            self.assertEqual(argv[argv.index("--region") + 1], "us-east-1")
            self.assertIn("--no-paginate", argv)
            self.assertNotIn("fictional-next", argv)
            self.assertEqual(request["filterCriteria"], filters)
        self.assertNotIn("nextToken", calls[1][1])
        self.assertEqual(calls[2][1]["nextToken"], "fictional-next")
        for path in run.rglob("*"):
            self.assertEqual(path.stat().st_mode & 0o077, 0)

    @unittest.skipUnless(os.name == "posix", "uses a temporary executable with a shebang")
    def test_count_scope_or_rank_failure_preserves_previous_verified_run(self):
        row = json.loads((EXAMPLES / "inspector.json").read_text())["findings"][0]
        self.install_stub([{"findings": []}])
        self.assertEqual(self.invoke("aws", "--run", *SCOPE, "--expect-total", "0").returncode, 0)
        before = {p: p.read_bytes() for p in self.private.rglob("*") if p.is_file()}
        invalid = self.root / "bad-inventory.json"
        invalid.write_text('{"workloads":false}')
        cases = (
            (2, SCOPE[-1], "us-east-1", []),
            (0, SCOPE[-1], "us-east-1", []),
            (1, "222222222222", "us-east-1", []),
            (1, SCOPE[-1], "us-west-2", []),
            (1, SCOPE[-1], "us-east-1", ["--workloads", str(invalid)]),
        )
        for count, account, region, inventory in cases:
            with self.subTest(count=count, account=account, region=region, inventory=bool(inventory)):
                self.install_stub([{"findings": [row]}])
                result = self.invoke("aws", "--run", "--profile", "example-reader", "--region", region,
                                     "--account", account, "--expect-total", str(count), *inventory)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(before, {p: p.read_bytes() for p in self.private.rglob("*") if p.is_file()})
                self.assertEqual(len(list(self.private.iterdir())), 1)

    @unittest.skipUnless(os.name == "posix", "uses a temporary executable with a shebang")
    def test_cli_profile_and_session_errors(self):
        args = ("aws", "--run", *SCOPE, "--expect-total", "1")
        result = self.invoke(*args)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Install AWS CLI v2", result.stderr)
        for failure, hint in (("configure", "SSO role profile"), ("inspector2", "aws sso login --profile")):
            self.install_stub(fail_at=failure)
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 2)
            self.assertIn(hint, result.stderr)
            self.assertNotIn("synthetic-provider-detail", result.stderr)
            self.assertEqual(list(self.private.iterdir()), [])
