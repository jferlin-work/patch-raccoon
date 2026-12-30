"""Exercise the checkout wizard with fictional scope and disposable CLIs only."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "us-docker.pkg.dev/sample-project/example/image@sha256:" + "b" * 64
SOURCES = {
    "file": ["--file", "sample.json"],
    "aws": ["--profile", "example-reader", "--region", "us-east-1", "--account", "111111111111"],
    "gcp": ["--image", IMAGE],
}
DESTINATIONS = {"none": [], "github": ["--repo", "sample-team/tool"],
                "gitlab": ["--repo", "sample-team/tools/tool"],
                "jira": ["--site", "sample-team.atlassian.net", "--key", "DEMO"]}


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.private = self.root / "private"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls.jsonl"
        self.env = {"PATH": str(self.bin), "HOME": str(self.root), "CALL_LOG": str(self.log),
                    "GH_HOST": "other.invalid", "GITLAB_HOST": "other.invalid"}
        self.script = ROOT / "start.py"
        shutil.copyfile(ROOT / "examples/portable.json", self.root / "sample.json")

    def cli(self, *args, stdin="", rc=0):
        result = subprocess.run([sys.executable, "-S", str(self.script), *args], env=self.env, cwd=self.root,
                                input=stdin, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, rc, result.stderr)
        return result.stdout + result.stderr

    def setup_args(self, source, dest):
        return ["connect", "--source", source, *SOURCES[source], "--destination", dest, *DESTINATIONS[dest]]

    def stub(self, name, *, rc=0):
        path = self.bin / name
        path.write_text(f"#!{sys.executable}\n" + """import json, os, sys
from pathlib import Path
args = sys.argv[1:]
request = None
if "--cli-input-json" in args:
    request = json.loads(Path(args[args.index("--cli-input-json")+1][7:]).read_text())
with open(os.environ["CALL_LOG"], "a") as log:
    print(json.dumps([Path(sys.argv[0]).name, args, request]), file=log)
if request:
    print(json.dumps({"findings": []}))
else:
    print("fictional-response-payload")
print("fictional-provider-diagnostic", file=sys.stderr)
""" + f"sys.exit({rc})\n")
        path.chmod(0o700)

    def test_all_combinations_plan_with_no_side_effects_even_on_first_use(self):
        checkout = self.root / "fresh"
        for path in ["patchqueue", "contrib"]:
            shutil.copytree(ROOT / path, checkout / path, ignore=shutil.ignore_patterns("__pycache__"))
        self.script = checkout / "start.py"
        shutil.copyfile(ROOT / "start.py", self.script)
        for binary in ("aws", "gcloud", "gh", "glab", "acli", "git"):
            self.stub(binary)
        before = set(self.root.rglob("*"))
        for source in SOURCES:
            for dest in DESTINATIONS:
                with self.subTest(source=source, dest=dest):
                    plan = self.cli(*self.setup_args(source, dest))
                    self.assertIn(f"Configured ({source})", plan)
                    self.assertIn("Not connected" if dest == "none" else f"Configured ({dest})", plan)
                    self.assertNotIn("Verified:", plan)
        self.assertEqual(before, set(self.root.rglob("*")))

    def test_interactive_and_scripted_configs_have_same_policy(self):
        self.cli("connect", stdin="file\ngithub\nsample.json\nsample-team/tool\nmedium=9\nfirst\n")
        self.cli(*self.setup_args("file", "github"), "--sla", "medium=9", "--save", "second")
        first = self.private / "first.json"
        self.assertEqual(first.read_bytes(), (self.private / "second.json").read_bytes())
        self.assertEqual(json.loads(first.read_text())["policy"]["sla_days"], {"MEDIUM": 9})
        self.cli("connect", "--config", "first", "--check", "source")
        self.assertEqual({p.name for p in self.private.iterdir()}, {"first.json", "second.json"})

    def test_invalid_scope_settings_and_foreign_fields_fail_before_saving(self):
        cases = (["--source", "file", "--file", "https://name.invalid/file.json"],
                 ["--source", "file", "--file", "//example/share.json"],
                 ["--source", "file", "--file", "input.json", "--account", "111111111111"],
                 ["--source", "gcp", "--image", IMAGE.split("@")[0]+":latest"],
                 ["--source", "gcp", "--image", IMAGE.replace(".pkg.dev", ".invalid")],
                 ["--source", "aws", *SOURCES["aws"][:-1], "123"],
                 ["--source", "file", "--file", "sample.json", "--sla", "high=30,high=15"],
                 ["--source", "file", "--file", "sample.json", "--sla", "high=-1"])
        for args in cases:
            self.cli("connect", *args, "--destination", "none", "--save", "bad", rc=2)
        for dest, args in (("jira", ["--site","sample.atlassian.net.evil.invalid","--key","DEMO"]),
                           ("github", ["--repo", "sample/../project"]), ("gitlab", ["--repo", "sample/a;echo"])):
            self.cli("connect", "--source", "file", *SOURCES["file"], "--destination", dest, *args,
                     "--save", "bad", rc=2)
        sentinel = "glpat-" + "fictional-rejected-input"
        result = self.cli("connect", "--source", "aws", "--profile", sentinel, "--region", "us-east-1",
                          "--account", "111111111111", "--destination", "none", "--save", "bad", rc=2)
        self.assertNotIn(sentinel, result)
        self.assertFalse(self.private.exists())

    def test_saved_config_is_revalidated_and_never_overwritten(self):
        cmd = self.setup_args("file", "github")
        self.cli(*cmd, "--save", "team")
        file = self.private / "team.json"
        before = file.read_bytes()
        self.cli(*cmd, "--save", "team", rc=2)
        self.assertEqual(file.read_bytes(), before)
        for changes in ({"verified": True}, {"publish": True}, {"destination": {"type": "github", "repo": "../x"}},
                        {"policy": {"sla_days": {"HIGH": True}}}, {"policy": {"as_of": "2099-01-01"}}):
            file.write_text(json.dumps({**json.loads(before), **changes}))
            self.cli("connect", "--config", "team", "--check", "destination", rc=2)
        file.write_text('{"format":"one","format":"two"}')
        self.cli("run", "team", rc=2)
        self.assertEqual(list(self.private.iterdir()), [file])
        self.assertFalse(self.log.exists())

    def test_repeated_file_run_uses_team_limits_and_native_action_ids(self):
        f = self.root / "sample.json"
        data = json.loads(f.read_text())
        data["findings"].append({**data["findings"][0], "id": "example-observed",
                                 "first_observed_at": "2001-01-01T00:00:00Z"})
        f.write_text(json.dumps(data))
        policy = {"sla_days": {"MEDIUM": 12}, "top": 1, "max_context_age_hours": 72}
        (self.root / "policy.json").write_text(json.dumps(policy))
        self.cli(*self.setup_args("file", "gitlab"), "--policy", "policy.json", "--save", "team")
        self.cli(*self.setup_args("file", "none"), "--save", "plain")
        self.cli("run", "plain")
        plain, = self.private.glob("run-*")
        ref = json.loads((plain / "queue.json").read_text())
        self.assertNotIn("sla", ref["finding_age"])
        self.assertFalse((plain / "draft.md").exists())
        for _ in range(2):
            seen = set(self.private.glob("run-*"))
            self.cli("run", "team")
            new, = set(self.private.glob("run-*")) - seen
            report = json.loads((new / "queue.json").read_text())
            self.assertEqual(report["finding_age"]["sla"], {"applicable_findings": 2, "unknown_age_findings": 1,
                                                            "overdue_findings": 1})
            self.assertEqual([(x["id"], x["priority"]) for x in report["queue"]],
                             [(x["id"], x["priority"]) for x in ref["queue"]])
            self.assertIn("1 overdue", (new / "brief.txt").read_text())
            self.assertIn("Findings past your SLA in this change: 1", (new / "brief.txt").read_text())
            draft = (new / "draft.md").read_text()
            self.assertIn("Findings past your SLA in this change: 1", draft)
            self.assertIn("sample-team/tools/tool", draft)
            self.assertIn(report["queue"][0]["id"], draft)
            if os.name == "posix":
                self.assertEqual((new / "draft.md").stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.log.exists())

    @unittest.skipUnless(os.name == "posix", "stand-ins use POSIX shebangs")
    def test_issue_checks_are_host_scoped_read_only_and_transient(self):
        for dest, binary, endpoint in (("github", "gh", "repos/sample-team/tool/issues?per_page=1"),
                                       ("gitlab", "glab", "projects/sample-team%2Ftools%2Ftool/issues?per_page=1")):
            self.stub(binary)
            args = self.setup_args("file", dest)
            before = self.cli(*args)
            result = self.cli(*args, "--check", "destination")
            self.assertIn("Verified:", result)
            self.assertNotIn("fictional-", result)
            self.assertEqual(self.cli(*args), before)
            _, argv, _ = json.loads(self.log.read_text().splitlines()[-1])
            self.assertEqual(argv, ["api", "--hostname", dest+".com", "--method", "GET", "--silent", endpoint])
            self.stub(binary, rc=1)
            result = self.cli(*args, "--check", "destination", rc=2)
            self.assertNotIn("Verified:", result)
            self.assertNotIn("fictional-provider", result)
        self.assertEqual(len(self.log.read_text().splitlines()), 4)

    def test_export_only_manual_checks_and_local_drafts(self):
        plan = self.cli(*self.setup_args("gcp", "jira"))
        self.assertIn("gcloud artifacts vulnerabilities list "+IMAGE+" --project=sample-project", plan)
        self.assertIn("python3 -m contrib.gcp_occurrences", plan)
        self.assertIn("https://sample-team.atlassian.net/rest/api/3/project/DEMO", plan)
        # Destination reads are now an explicit, separately mocked operation in test_issue_destinations.
        for action in (["--preview", "draft"], ["--check", "source"]):
            self.cli(*self.setup_args("gcp", "jira"), *action, rc=2)
        for dest in ("jira", "gitlab", "github"):
            self.cli(*self.setup_args("file", dest), "--preview", dest)
            self.assertIn("example-lib", (self.private / f"{dest}.md").read_text())
        self.cli(*self.setup_args("file", "none"), "--preview", "unused", rc=2)
        self.assertFalse(self.log.exists())

    @unittest.skipUnless(os.name == "posix", "stand-ins use POSIX shebangs")
    def test_saved_aws_collection_replay_count_and_scope_fail_closed(self):
        self.stub("aws")
        self.cli(*self.setup_args("aws", "jira"), "--save", "team")
        for flags in ([], ["--collect"], ["--collect", "--expect-total", "-1"], ["--expect-total", "0"]):
            self.cli("run", "team", *flags, rc=2)
        self.assertFalse(self.log.exists())
        self.cli("run", "team", "--collect", "--expect-total", "0")
        run, = self.private.glob("run-*")
        capture = str(run / "capture")
        self.cli("run", "team", "--capture", capture)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(len(calls), 2)
        _, argv, request = calls[-1]
        self.assertEqual(argv[argv.index("--profile")+1], "example-reader")
        self.assertEqual(argv[argv.index("--region")+1], "us-east-1")
        self.assertEqual(request["filterCriteria"]["awsAccountId"], [{"comparison":"EQUALS","value":"111111111111"}])
        private_files = set(self.private.iterdir())
        self.cli("run", "team", "--collect", "--expect-total", "1", rc=2)
        self.assertEqual(set(self.private.iterdir()), private_files)
        manifest = Path(capture) / "manifest.json"
        saved = json.loads(manifest.read_text())
        for patch in ({"region":"us-west-2"}, {"filterCriteria":{}}, {"expectedTotal":None}):
            manifest.write_text(json.dumps({**saved, **patch}))
            self.cli("run", "team", "--capture", capture, rc=2)
            self.assertEqual(set(self.private.iterdir()), private_files)

    def test_init_routing_standalone_and_saved_with_run_preview(self):
        out = self.cli("connect", "--init-routing", "starter")
        self.assertIn("Saved starter routing policy to private/starter.json.", out)
        starter = json.loads((self.private / "starter.json").read_text())
        self.assertEqual(starter["schema"], "patch-raccoon/routing-policy/v1")
        self.assertEqual(starter["owner_assignees"], {})
        self.assertEqual(starter["rules"][0]["destination"], "github:sample-org/review")

        out = self.cli("connect", "--init-routing", "gl-rules", "--target", "gitlab:sample/tools/review")
        gl_rules = json.loads((self.private / "gl-rules.json").read_text())
        self.assertEqual(gl_rules["rules"][0]["destination"], "gitlab:sample/tools/review")

        self.cli("connect", "--init-routing", "conflict", "--routing-policy", "private/starter.json", rc=2)
        self.cli("connect", "--init-routing", "same", "--save", "same", "--source", "file",
                 "--file", "sample.json", "--target", "github:sample-org/review", rc=2)
        self.assertFalse((self.private / "same.json").exists())
        self.cli("connect", "--init-routing", "nosrc", "--save", "team", rc=2)
        self.assertFalse((self.private / "nosrc.json").exists())

        unsaved = self.cli(*self.setup_args("file", "github"), "--routing-policy", "private/starter.json")
        self.assertIn("--routing-policy private/starter.json", unsaved)

        plan = self.cli(*self.setup_args("file", "github"), "--init-routing", "team-rules", "--save", "routed")
        self.assertIn("connect --config routed", plan)
        saved = json.loads((self.private / "routed.json").read_text())
        self.assertEqual(saved["routing_policy"], "private/team-rules.json")
        self.cli(*self.setup_args("file", "github"), "--init-routing", "stray", "--save", "routed", rc=2)
        self.assertFalse((self.private / "stray.json").exists())
        run_out = self.cli("run", "routed")
        self.assertIn("routing.json", run_out)
        run, = self.private.glob("run-*")
        routing_doc = json.loads((run / "routing.json").read_text())
        self.assertEqual(routing_doc["schema"], "patch-raccoon/routing-preview/v1")

    @unittest.skipUnless(os.name == "posix", "stand-ins use POSIX shebangs")
    def test_discover_ids_across_github_gitlab_and_jira(self):
        remote = self.root / "remote"
        remote.mkdir()
        netrc_dir = self.root / "netrc"
        netrc_dir.mkdir(mode=0o700)
        cred = netrc_dir / "example.atlassian.net.netrc"
        cred.write_text("machine example.atlassian.net\n")
        cred.chmod(0o600)
        self.env["FAKE_REMOTE"] = str(remote)
        self.env["PATCH_RACCOON_JIRA_NETRC_DIR"] = str(netrc_dir)
        fake_src = (ROOT / "tests/fake_issue_client.py").read_text()
        for tool in ("gh", "glab", "curl"):
            path = self.bin / tool
            path.write_text(f"#!{sys.executable}\n" + fake_src)
            path.chmod(0o700)
        gh_out = self.cli("connect", "--source", "file", "--file", "sample.json",
                          "--target", "github:sample-org/review", "--discover")
        self.assertIn("Discovered github:sample-org/review: project_id=101", gh_out)
        gl_out = self.cli("connect", "--source", "file", "--file", "sample.json",
                          "--target", "gitlab:sample/tools/review", "--discover")
        self.assertIn("Discovered gitlab:sample/tools/review: project_id=101", gl_out)
        jira_out = self.cli("connect", "--source", "file", "--file", "sample.json",
                            "--target", "jira:example.atlassian.net/DEMO/10001;security_level_id=10021", "--discover")
        self.assertIn(
            "Discovered jira:example.atlassian.net/DEMO: project_id=101 issue_type_ids=10001 security_level_ids=10021",
            jira_out,
        )

    def test_init_routing_rejects_ignored_flags_in_standalone_mode(self):
        cases = (
            ["--file", "findings.json"],
            ["--profile", "example-reader"],
            ["--region", "us-east-1"],
            ["--account", "111111111111"],
            ["--image", IMAGE],
            ["--workloads", "workloads.json"],
            ["--digest-map", "digest.json"],
            ["--kev", "kev.json"],
            ["--epss", "epss.csv"],
            ["--coverage", "coverage.json"],
            ["--package-graph", "graph.json"],
            ["--base-lineage", "lineage.json"],
            ["--sla", "critical=999"],
            ["--policy", "policy.json"],
            ["--issue-type-id", "10001"],
            ["--capture", "capture-dir"],
        )
        for extra in cases:
            with self.subTest(extra=extra):
                out = self.cli("connect", "--init-routing", "standalone",
                               "--destination", "github", "--repo", "sample-org/review", *extra, rc=2)
                self.assertIn("Standalone --init-routing", out)
                self.assertFalse((self.private / "standalone.json").exists())

        dest_mismatch_cases = (
            ["--file", "findings.json"],
            ["--repo", "sample-org/review"],
            ["--site", "ex.atlassian.net"],
            ["--key", "DEMO"],
            ["--destination", "none", "--repo", "sample-org/review"],
            ["--destination", "github", "--repo", "sample-org/review", "--site", "ex.atlassian.net", "--key", "DEMO"],
            ["--destination", "gitlab", "--repo", "sample/tools/review", "--key", "DEMO"],
            ["--destination", "jira", "--site", "ex.atlassian.net", "--key", "DEMO", "--repo", "sample-org/review"],
            ["--target", "github:sample-org/review", "--repo", "other/repo"],
            ["--target", "jira:ex.atlassian.net/DEMO", "--site", "ex.atlassian.net"],
        )
        for args in dest_mismatch_cases:
            with self.subTest(args=args):
                out = self.cli("connect", "--init-routing", "standalone", *args, rc=2)
                self.assertIn("Standalone --init-routing", out)
                self.assertFalse((self.private / "standalone.json").exists())

        valid_cases = (
            ("valid-default", [], "github:sample-org/review"),
            ("valid-none", ["--destination", "none"], "github:sample-org/review"),
            ("valid-gh", ["--destination", "github", "--repo", "sample-org/review"], "github:sample-org/review"),
            ("valid-jira", ["--destination", "jira", "--site", "sample-team.atlassian.net", "--key", "DEMO"],
             "jira:sample-team.atlassian.net/DEMO"),
            ("valid-target", ["--target", "github:sample-org/review"], "github:sample-org/review"),
        )
        for name, args, expected in valid_cases:
            with self.subTest(valid=name):
                self.cli("connect", "--init-routing", name, *args)
                policy = json.loads((self.private / f"{name}.json").read_text())
                self.assertEqual(policy["rules"][0]["destination"], expected)

    def test_token_rejection_is_case_insensitive_without_false_positives(self):
        for sentinel in (
            "atatt3abcdef123456",
            "ATATT3ABCDEF123456",
            "aiza1234567890abcdef1234",
            "aiza_short",
            "GHP_" + "a" * 20,
            "GLPAT-sample",
        ):
            with self.subTest(sentinel=sentinel):
                out = self.cli("connect", "--source", "file", "--file", "sample.json",
                               "--target", f"github:sample-org/{sentinel}", rc=2)
                self.assertNotIn(sentinel, out)
                self.assertFalse(self.private.exists())

        ok = self.cli("connect", "--source", "file", "--file", "sample.json",
                      "--target", "github:sample-org/data-analysis")
        self.assertIn("Configured (github)", ok)

    def test_long_gitlab_host_init_routing_flows_into_plan(self):
        long_target = (
            "gitlab-host:gitlab.internal.example.com/"
            "org/sub0/sub1/sub2/sub3/sub4/sub5/very-long-application-service-name-repository"
        )
        self.assertGreater(len(long_target), 96)
        self.cli("connect", "--source", "file", "--file", "sample.json",
                 "--target", long_target, "--init-routing", "longr", "--save", "longteam")
        rules = json.loads((self.private / "longr.json").read_text())
        self.assertEqual(rules["rules"][0]["destination"], long_target)
        plan_proc = subprocess.run(
            [sys.executable, "-S", "-m", "contrib.cli", "plan", "longteam", "--only", long_target, "--out", "longplan"],
            env={**self.env, "PYTHONPATH": str(ROOT)},
            cwd=self.root,
            text=True,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(plan_proc.returncode, 0, plan_proc.stdout + plan_proc.stderr)
        self.assertIn("Plan SHA-256:", plan_proc.stdout)
        planned = json.loads((self.private / "ticket-review-longplan.json").read_text())
        self.assertEqual(planned["destination"]["type"], "gitlab")
        self.assertEqual(planned["destination"]["host"], "gitlab.internal.example.com")
