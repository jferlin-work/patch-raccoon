"""Drive the saved workflow and replay entry points against three fictional issue services."""

import hashlib
import itertools
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GITHUB = "github:sample-org/review"
GITLAB = "gitlab:sample/tools/review"
JIRA = "jira:example.atlassian.net/DEMO/10001"
JIRA_RESTRICTED = JIRA + ";security_level_id=10021"
SCOPES = (GITHUB, GITLAB, JIRA_RESTRICTED)


class TicketTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "empty-home"
        self.home.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.remote = self.root / "remote"
        self.remote.mkdir()
        for client in ("gh", "glab", "curl"):
            path = self.bin / client
            path.write_text(f"#!{sys.executable}\n" + (ROOT / "tests/fake_issue_client.py").read_text())
            path.chmod(0o700)
        self.env = {"PATH": str(self.bin), "HOME": str(self.home), "FAKE_REMOTE": str(self.remote)}
        self.env.update(PATCH_RACCOON_JIRA_NETRC_DIR=str(self.home), GITLAB_API_HOST="other.invalid",
                        GLAB_API_PROTOCOL="http")
        fake_auth = self.home / "example.atlassian.net.netrc"
        fake_auth.touch(mode=0o600)  # Only a stand-in sees this empty file.
        self.finding = self.root / "finding.json"
        data = json.loads((ROOT / "examples/portable.json").read_text())
        data["findings"][0]["first_observed_at"] = "2001-01-01T00:00:00Z"
        data["findings"][0]["package"]["name"] = "fictional-private-package"
        self.finding.write_text(json.dumps(data))
        self.private = self.root / "private"

    def cli(self, *argv, rc=0, stdin=""):
        p = subprocess.run([sys.executable, "-B", "-S", str(ROOT / "start.py"), *argv], cwd=self.root,
                           env=self.env, input=stdin, capture_output=True, text=True, timeout=20)
        self.assertEqual(p.returncode, rc, p.stdout+p.stderr)
        return p.stdout+p.stderr

    def setup_config(self, choices=SCOPES):
        args = [x for target in choices for x in ("--target", target)]
        self.cli("connect", "--source", "file", "--file", "finding.json", *args, "--save", "team")

    def run_local(self, *flags, rc=0):
        before = set(self.private.glob("run-*"))
        self.cli("run", "team", *flags, rc=rc)
        run, = set(self.private.glob("run-*"))-before
        return run

    def replay(self, run, *flags, rc=0):
        return self.cli("tickets", "team", "--run-dir", str(run), *flags, rc=rc)

    def calls(self):
        path = self.remote / "calls"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def writes(self):
        return [c for c in self.calls() if c[1] == "POST"]

    def overdue(self):
        config = self.private / "team.json"
        data = json.loads(config.read_text())
        data["policy"] = {"sla_days":{"MEDIUM":0}}
        config.write_text(json.dumps(data))

    def fault(self, value):
        (self.remote / "fault").write_text(value)

    def test_subsets_and_repeated_repositories_are_offline(self):
        for n in range(1,4):
            for choices in itertools.combinations(SCOPES,n):
                args = [x for target in choices for x in ("--target",target)]
                self.assertIn("Configured",self.cli("connect","--source","file","--file","finding.json",*args))
        self.setup_config([GITHUB,"github:another-team/review",GITLAB,JIRA])
        run = self.run_local()
        preview = self.replay(run)
        self.assertEqual(preview.count("Patch Raccoon reference:"),4)
        self.assertNotIn("fictional-private-package", preview)
        self.assertFalse(self.calls())
        self.assertFalse((self.private/"ticket-state").exists())
        self.cli("connect","--source","file","--file","finding.json","--target",GITHUB,"--target",GITHUB,rc=2)

    def test_interactive_fanout_matches_noninteractive_template(self):
        self.cli("connect",stdin="file\ngithub,gitlab,jira\nfinding.json\nsample-org/review\nsample/tools/review\nexample.atlassian.net\nDEMO\n10001\n\ninteractive\n")
        self.setup_config((GITHUB, GITLAB, JIRA))
        self.assertEqual(json.loads((self.private/"team.json").read_text()),
                         json.loads((self.private/"interactive.json").read_text()))

    @unittest.skipUnless(os.name == "posix", "executable stand-ins")
    def test_elevated_preview_stays_offline_and_matches_explicit_private_delivery(self):
        self.setup_config([GITHUB + ";detail=package-and-fix"])
        run = self.run_local()
        preview = self.replay(run)
        self.assertIn("Package: fictional-private-package", preview)
        self.assertIn("Candidate fix:", preview)
        self.assertNotIn("CVE-", preview)
        self.assertFalse(self.calls())
        self.replay(run, "--apply")
        write, = self.writes()
        self.assertIn("Package: fictional-private-package", write[3]["body"])
        for private in ("CVE-", "sample-adapter", "ghcr.io", "/lib/apk"):
            self.assertNotIn(private, write[3]["body"])

    @unittest.skipUnless(os.name == "posix","executable stand-ins")
    def test_create_noop_then_comment_all_without_overwriting_human_edits(self):
        self.setup_config()
        run = self.run_local("--sync-tickets")
        self.assertEqual([c[0] for c in self.writes()],["gh","glab","curl"])
        for client in ("gh","glab","curl"):
            path = self.remote/(client+".json")
            state = json.loads(path.read_text())
            issue = next(iter(state["issues"].values()))
            if "fields" in issue:
                issue["fields"]["summary"] = "human authored"
            else:
                issue["title"] = "human authored"
            path.write_text(json.dumps(state))
        self.replay(run,"--apply")
        self.assertEqual(len(self.writes()),3)
        self.overdue()
        newer = self.run_local("--sync-tickets")
        self.assertEqual(len(self.writes()),6)
        self.assertIn("past limit", self.writes()[3][3]["body"])
        self.assertNotIn("past limit", json.dumps(self.writes()[-2:]))
        self.replay(run,"--apply")
        self.replay(newer,"--apply")
        self.assertEqual(len(self.writes()),6)
        for client in ("gh","glab","curl"):
            self.assertIn("human authored",(self.remote/(client+".json")).read_text())
        for private in ("fictional-private-package","CVE-","sample-adapter","ghcr.io","/lib/apk","1.2.4"):
            self.assertNotIn(private,json.dumps(self.writes()))

    @unittest.skipUnless(os.name == "posix","executable stand-ins")
    def test_failure_isolated_and_reconciliation_uses_exact_remote_marker(self):
        self.setup_config()
        self.fault("glab-lost")
        run = self.run_local("--sync-tickets",rc=2)
        self.assertEqual([c[0] for c in self.writes()],["gh","glab","curl"])
        self.fault("")
        self.replay(run,"--apply",rc=2)
        self.assertEqual(len(self.writes()),3)
        preview = self.replay(run,"--only",GITLAB)
        ref = next(s.split()[-1] for s in preview.splitlines() if s.startswith("Patch Raccoon reference:"))
        self.replay(run,"--only",GITLAB,"--reconcile",ref,"--issue","2",rc=2)
        self.replay(run,"--only",GITLAB,"--reconcile",ref,"--issue","1")
        self.replay(run,"--apply")
        self.assertEqual(len(self.writes()),3)
        self.overdue()
        self.fault("glab-lost")
        run = self.run_local("--sync-to",GITLAB,rc=2)
        self.fault("")
        self.replay(run,"--only",GITLAB,"--apply",rc=2)
        self.replay(run,"--only",GITLAB,"--reconcile",ref,"--issue","1","--comment","1")
        self.replay(run,"--only",GITLAB,"--apply")
        self.assertEqual(len(self.writes()),4)

    @unittest.skipUnless(os.name == "posix", "executable stand-ins")
    def test_jira_origin_mismatch_never_authenticates_or_leaks_provider_body(self):
        self.setup_config([JIRA_RESTRICTED])
        self.fault("curl-other-origin")
        run = self.run_local("--sync-tickets", rc=2)
        self.assertEqual(self.calls(), [["curl", "GET", "anonymous-serverInfo", None]])
        failure = self.replay(run, "--apply", rc=2)
        self.assertNotIn("other.invalid", failure)
        self.assertNotIn("private-server-diagnostic", failure)
        self.assertEqual(self.calls(), [["curl", "GET", "anonymous-serverInfo", None]] * 2)

    @unittest.skipUnless(os.name == "posix", "executable stand-ins")
    def test_silent_confidentiality_downgrade_holds_opaque_creation_without_retry(self):
        for provider, scope in (("glab", GITLAB), ("curl", JIRA_RESTRICTED)):
            with self.subTest(provider=provider):
                if not (self.private / "team.json").exists():
                    self.setup_config([GITLAB, JIRA_RESTRICTED])
                self.fault(provider + "-downgrade")
                run = self.run_local("--sync-to", scope, rc=2)
                first = [c for c in self.writes() if c[0] == provider]
                self.assertEqual(len(first), 1)
                raw = json.dumps(first)
                self.assertIn("Patch Raccoon reference", raw)
                self.assertIn("Delivery receipt:", raw)
                for withheld in ("fictional-private-package", "Priority:", "Team SLA:", "Review PATCH", "Observation:"):
                    self.assertNotIn(withheld, raw)
                self.replay(run, "--only", scope, "--apply", rc=2)
                self.assertEqual([c for c in self.writes() if c[0] == provider], first)

    @unittest.skipUnless(os.name == "posix","executable stand-ins")
    def test_private_visibility_closed_and_tampered_plan(self):
        self.setup_config()
        run = self.run_local()
        for target, client in zip(SCOPES,("gh","glab","curl")):
            self.fault(client+"-public")
            self.replay(run,"--only",target.rsplit("/",1)[0] if client=="curl" else target,"--apply",rc=2)
        self.assertFalse(self.writes())
        self.fault("")
        self.replay(run,"--only",GITHUB,"--apply")
        self.assertEqual(len(self.writes()),1)
        self.overdue()
        self.fault("gh-closed")
        run = self.run_local("--sync-to",GITHUB)
        self.fault("gh-pr")
        self.replay(run,"--only",GITHUB,"--apply",rc=2)
        self.assertEqual(len(self.writes()),1)
        path = run/"tickets.json"
        plan = json.loads(path.read_text())
        plan["actions"][0]["action"] = "fictional-private-string"
        path.write_text(json.dumps(plan))
        before = self.calls()
        self.replay(run,"--apply",rc=2)
        self.assertEqual(before,self.calls())

    @unittest.skipUnless(os.name == "posix", "executable stand-ins")
    def test_repeated_payload_cannot_acknowledge_new_uncertain_delivery(self):
        self.setup_config([GITLAB])
        self.run_local("--sync-tickets")
        config = self.private / "team.json"
        original = config.read_bytes()
        self.overdue()
        self.run_local("--sync-tickets")  # First B comment.
        config.write_bytes(original)
        self.run_local("--sync-tickets")  # Back to A.
        self.overdue()
        self.fault("glab-lost")
        run = self.run_local("--sync-tickets", rc=2)
        self.fault("")
        ref = next(s.split()[-1] for s in self.replay(run).splitlines() if s.startswith("Patch Raccoon reference:"))
        flags = ["--only", GITLAB, "--reconcile", ref, "--issue", "1", "--comment"]
        self.replay(run, *flags, "1", rc=2)
        self.replay(run, *flags, "3")
        self.replay(run, "--apply")
        self.assertEqual(len(self.writes()), 4)

    @unittest.skipUnless(os.name == "posix", "executable stand-ins")
    def test_reopened_ticket_rejects_observations_older_than_last_closed_check(self):
        self.setup_config([GITHUB])
        self.run_local("--sync-tickets")
        self.overdue()
        middle = self.run_local()
        self.fault("gh-closed")
        self.run_local("--sync-tickets")
        self.fault("")
        self.replay(middle, "--apply")
        self.assertEqual(len(self.writes()), 1)

    @unittest.skipUnless(os.name == "posix", "executable stand-ins")
    def test_busy_destination_does_not_block_other_destinations_or_duplicate_on_retry(self):
        self.setup_config()
        run = self.run_local()
        state = self.private / "ticket-state"
        state.mkdir(mode=0o700)
        lock = state / (hashlib.sha256(GITHUB.encode()).hexdigest() + ".lock")
        lock.touch(mode=0o600)
        lock.chmod(0o600)
        guard = sqlite3.connect(lock)
        try:
            guard.execute("BEGIN IMMEDIATE")
            self.replay(run, "--apply", rc=2)
        finally:
            guard.close()
        self.assertEqual([c[0] for c in self.writes()], ["glab", "curl"])
        self.replay(run, "--apply")
        self.assertEqual([c[0] for c in self.writes()], ["glab", "curl", "gh"])

    def test_existing_run_cannot_be_retargeted_by_editing_the_saved_setup(self):
        self.setup_config()
        run = self.run_local()
        self.replay(run, "--only", JIRA)
        self.replay(run, "--only", JIRA, "--only", JIRA.rsplit("/", 1)[0], rc=2)
        config = self.private / "team.json"
        data = json.loads(config.read_text())
        data["destinations"][0]["repo"] = "unrelated/project"
        config.write_text(json.dumps(data))
        self.assertIn("differs", self.replay(run, "--only", "github:unrelated/project", "--apply", rc=2))
        self.assertFalse(self.calls())
