"""Synthetic counterexample tests for security hardening, optimizations, and packaging."""

from contextlib import chdir, redirect_stderr
from datetime import UTC, datetime
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
from subprocess import CompletedProcess
import tempfile
import tomllib
import unittest
from unittest.mock import MagicMock, patch

from contrib import collect_inspector, collect_resource_tags, starter
from contrib.cli import main as ops_main
from contrib.fleet_rollup import context_scopes
from contrib.tickets.observations import (
    _ensure_private_db,
    check_prior_github_ledger,
    digest,
    ledger,
    pin_enterprise_locator,
    pin_github_locator,
)
from contrib.tickets.providers.api import DeliveryError, IssueAPI
from patchqueue import Policy, diagnose
from patchqueue.__main__ import atomic_output, main as cli_main
from patchqueue.inputs import EC2, ECR, InputError, unique_keys
from patchqueue.output import render, terminal
from patchqueue.triage import group_key

ROOT = Path(__file__).resolve().parent.parent
AS_OF = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
ACCOUNT = "111111111111"
DIGEST_A = "sha256:" + "a" * 64


def synthetic_inspector_finding(index, *, kind, region="us-east-1", advisory="CVE-2026-4242"):
    if kind == ECR:
        resource = {
            "type": ECR,
            "id": DIGEST_A,
            "region": region,
            "details": {"awsEcrContainerImage": {
                "registry": ACCOUNT,
                "repositoryName": "sample/service",
                "imageHash": DIGEST_A,
                "architecture": "amd64",
            }},
        }
    else:
        resource = {
            "type": EC2,
            "id": "i-0123456789abcdef0",
            "region": region,
            "details": {"awsEc2Instance": {"imageId": "ami-0123456789abcdef0"}},
        }
    return {
        "findingArn": f"arn:aws:inspector2:{region}:{ACCOUNT}:finding/{index:032x}",
        "awsAccountId": ACCOUNT,
        "status": "ACTIVE",
        "type": "PACKAGE_VULNERABILITY",
        "severity": "CRITICAL",
        "inspectorScore": 9.1,
        "firstObservedAt": "2026-03-01T00:00:00Z",
        "updatedAt": "2026-03-10T11:00:00Z",
        "fixAvailable": "YES",
        "resources": [resource],
        "packageVulnerabilityDetails": {
            "vulnerabilityId": advisory,
            "vulnerablePackages": [{
                "name": "openssl",
                "version": "3.0.13-1",
                "fixedInVersion": "3.0.14-1",
                "packageManager": "OS",
                "arch": "x86_64",
                "filePath": "/var/lib/dpkg/status",
            }],
        },
    }


class SecurityAndCleanupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO check")
    def test_fifo_inputs_fail_immediately_without_blocking(self):
        fifo = self.root / "pipe.json"
        os.mkfifo(fifo)
        epss_fifo = self.root / "pipe.csv"
        os.mkfifo(epss_fifo)
        epss_gz_fifo = self.root / "pipe.csv.gz"
        os.mkfifo(epss_gz_fifo)
        valid_findings = self.root / "findings.json"
        valid_findings.write_text(json.dumps({"findings": []}), encoding="utf-8")

        with self.assertRaisesRegex(InputError, "regular file"):
            diagnose([fifo], policy=Policy(as_of=AS_OF))
        with self.assertRaisesRegex(InputError, "regular file"):
            diagnose([valid_findings], epss=epss_fifo, policy=Policy(as_of=AS_OF))
        with self.assertRaisesRegex(InputError, "regular file"):
            diagnose([valid_findings], epss=epss_gz_fifo, policy=Policy(as_of=AS_OF))

        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as result:
            cli_main(["--findings", str(fifo), "--as-of", AS_OF.isoformat()])
        self.assertEqual(result.exception.code, 2)
        self.assertIn("regular file", err.getvalue())

    @unittest.skipUnless(os.name == "posix", "POSIX parent ownership")
    def test_foreign_owner_refused_before_private_state_creation(self):
        from contrib.private_files import private_directory
        with chdir(self.root):
            foreign = MagicMock(st_uid=os.geteuid() + 1, st_mode=0o700)
            with patch("contrib.private_files.os.stat", return_value=foreign):
                with self.assertRaisesRegex(InputError, "owner-controlled"):
                    private_directory(create=True)
            self.assertFalse(Path("private").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX parent permissions")
    def test_shared_working_directory_refused_before_private_state_creation(self):
        with chdir(self.root):
            self.root.chmod(0o770)
            try:
                with self.assertRaisesRegex(InputError, "owner-controlled"):
                    with ledger({"type": "github", "repo": "sample-org/review"}):
                        self.fail("unexpected ledger")
                self.assertFalse(Path("private").exists())
            finally:
                self.root.chmod(0o700)

    @unittest.skipUnless(os.name == "posix", "POSIX parent permissions")
    def test_sticky_shared_working_directory_allows_private_state(self):
        with chdir(self.root):
            self.root.chmod(0o1770)
            try:
                with ledger({"type": "github", "repo": "sample-org/review"}):
                    self.assertTrue(Path("private").is_dir())
            finally:
                self.root.chmod(0o700)

    @unittest.skipUnless(os.name == "posix", "POSIX parent permissions")
    def test_world_writable_working_directory_refused_before_private_state_creation(self):
        with chdir(self.root):
            self.root.chmod(0o702)
            try:
                with self.assertRaisesRegex(InputError, "owner-controlled"):
                    with ledger({"type": "github", "repo": "sample-org/review"}):
                        self.fail("unexpected ledger")
                self.assertFalse(Path("private").exists())
            finally:
                self.root.chmod(0o700)
            
    def test_atomic_output_refuses_symlinks_and_directories(self):
        findings = self.root / "findings.json"
        findings.write_text(json.dumps({"findings": []}), encoding="utf-8")
        report = diagnose([findings], policy=Policy(as_of=AS_OF))

        protected = self.root / "protected.json"
        protected.write_text('{"sentinel": true}\n', encoding="utf-8")
        link = self.root / "link-out.json"
        link.symlink_to(protected)
        dangling = self.root / "dangling-out.json"
        dangling.symlink_to(self.root / "nonexistent.json")
        directory = self.root / "dir-out"
        directory.mkdir()

        for bad_target in (link, dangling, directory):
            with self.subTest(target=bad_target.name):
                with self.assertRaisesRegex(InputError, "regular file path"):
                    atomic_output(bad_target, report, "json")
                err = io.StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as result:
                    ops_main(["rank", "--findings", str(findings), "--as-of", AS_OF.isoformat(),
                              "--output", str(bad_target)])
                self.assertEqual(result.exception.code, 2)
        self.assertEqual(protected.read_text(encoding="utf-8"), '{"sentinel": true}\n')

    @unittest.skipUnless(os.name == "posix", "POSIX links")
    def test_output_rejects_linked_ancestor_before_staging(self):
        real = self.root / "real"
        (real / "child").mkdir(parents=True)
        (self.root / "alias").symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(InputError, "symbolic links"):
            atomic_output(self.root / "alias" / "child" / "report.json", {}, "json")
        self.assertEqual(list((real / "child").iterdir()), [])
    
    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_output_rejects_writable_ancestor_before_staging(self):
        parent = self.root / "shared"
        child = parent / "child"
        child.mkdir(parents=True)
        parent.chmod(0o777)
        try:
            with self.assertRaisesRegex(InputError, "operator-controlled"):
                atomic_output(child / "report.json", {}, "json")
            self.assertEqual(list(child.iterdir()), [])
        finally:
            parent.chmod(0o700)
            
    def test_aws_collectors_scrub_endpoint_url_overrides(self):
        injected = {
            "AWS_ENDPOINT_URL": "https://redirect.invalid",
            "AWS_ENDPOINT_URL_INSPECTOR2": "https://redirect-inspector.invalid",
            "AWS_ENDPOINT_URL_STS": "https://redirect-sts.invalid",
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false",
        }
        with patch.dict(os.environ, injected, clear=False):
            env = collect_inspector.aws_cli_env()
            self.assertEqual(env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true")
            self.assertNotIn("AWS_ENDPOINT_URL", env)
            self.assertFalse(any(key.startswith("AWS_ENDPOINT_URL_") for key in env))

            seen_envs = []

            def fake_inspector_run(_cmd, *, stdout=None, env=None, **_kwargs):
                seen_envs.append(dict(env))
                if stdout is not None and hasattr(stdout, "write"):
                    stdout.write(b'{"findings": []}')
                return CompletedProcess([], 0)

            with patch.object(collect_inspector.subprocess, "run", side_effect=fake_inspector_run):
                collect_inspector.require_sso_profile("readonly-sso")
                collect_inspector.collect(self.root / "capture", "us-east-1", {}, 0, profile="readonly-sso")
            self.assertEqual(len(seen_envs), 2)
            for call_env in seen_envs:
                self.assertEqual(call_env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true")
                self.assertNotIn("AWS_ENDPOINT_URL", call_env)

            tag_envs = []

            def fake_tag_run(cmd, *, stdout, env=None, **_kwargs):
                tag_envs.append(dict(env))
                if "get-caller-identity" in cmd:
                    stdout.write(json.dumps({
                        "Account": ACCOUNT,
                        "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/reader/session",
                    }).encode("utf-8"))
                else:
                    stdout.write(b'{"tags": []}')

            scope = {
                "schema": "patch-raccoon/aws-tag-scope/v1",
                "account": ACCOUNT,
                "region": "us-east-1",
                "tag_keys": ["Owner"],
                "resources": [{"kind": "AWS_ECR_REPOSITORY", "id": "sample/service"}],
            }
            self.root.chmod(0o700)
            self.assertTrue(collect_resource_tags.collect(
                self.root / "tags", "readonly-sso", scope, runner=fake_tag_run,
            ))
            for call_env in tag_envs:
                self.assertEqual(call_env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true")
                self.assertNotIn("AWS_ENDPOINT_URL", call_env)

    def test_ungrouped_jira_cloud_rejects_redirect_body_and_bypasses_proxies(self):
        jira = {
            "type": "jira", "site": "example.atlassian.net", "key": "DEMO",
            "issue_type_id": "10001", "security_level_id": "10002",
        }
        credential = self.root / "example.atlassian.net.netrc"
        credential.touch(mode=0o600)
        api = IssueAPI(jira, grouped=False)
        with patch.dict(os.environ, {"PATCH_RACCOON_JIRA_NETRC_DIR": str(self.root)}), \
                patch("contrib.tickets.providers.api.subprocess.run",
                      return_value=CompletedProcess([], 0, b'{"key":"DEMO-1"}\n302')) as run:
            with self.assertRaisesRegex(DeliveryError, "redirects are not followed"):
                api.request("GET", "issue/DEMO-1")
            argv = run.call_args.args[0]
            self.assertIn("--noproxy", argv)
            self.assertEqual(argv[argv.index("--noproxy") + 1], "*")
            self.assertIn("--no-location", argv)

        with patch("contrib.tickets.providers.api.subprocess.run",
                   return_value=CompletedProcess([], 0, b"404")) as probe:
            api.jira_visibility()
            self.assertIn("--noproxy", probe.call_args.args[0])

    @unittest.skipUnless(os.name == "posix", "POSIX file mode and symlink checks")
    def test_ticket_state_creates_owner_only_sqlite_files_and_refuses_symlinks(self):
        dest = {"type": "github", "repo": "sample-org/review"}
        gitlab_dest = {"type": "gitlab", "repo": "sample-group/review"}
        with chdir(self.root):
            previous_mask = os.umask(0o022)
            try:
                with ledger(dest):
                    pass
                gh_api = MagicMock(dest=dest, project_id="101")
                pin_github_locator(gh_api)
                gl_api = MagicMock(dest=gitlab_dest, project_id="202")
                pin_enterprise_locator(gl_api)
            finally:
                os.umask(previous_mask)

            state_dir = self.root / "private" / "ticket-state"
            sqlite_files = list(state_dir.iterdir())
            self.assertGreaterEqual(len(sqlite_files), 4)
            for file_path in sqlite_files:
                self.assertEqual(file_path.stat().st_mode & 0o077, 0, file_path.name)

            outside = self.root / "outside.txt"
            outside.write_text("do-not-touch\n", encoding="utf-8")
            other_dest = {"type": "github", "repo": "sample-org/other"}
            stem = digest("github:sample-org/other")
            (state_dir / (stem + ".sqlite3")).symlink_to(outside)
            with self.assertRaises(DeliveryError):
                with ledger(other_dest):
                    pass
            self.assertEqual(outside.read_text(encoding="utf-8"), "do-not-touch\n")

    @unittest.skipUnless(os.name == "posix", "POSIX file mode checks")
    def test_ticket_state_and_prior_ledger_reject_group_or_world_modes(self):
        dest = {"type": "github", "repo": "sample-org/perm-check"}
        gitlab_dest = {"type": "gitlab", "repo": "sample-group/perm-check"}
        stem = digest(f"github:{dest['repo']}".casefold())
        other_stem = digest("github:sample-org/other-prior")
        with chdir(self.root):
            with ledger(dest):
                pass
            state_dir = self.root / "private" / "ticket-state"
            lock_path = state_dir / (stem + ".lock")
            db_path = state_dir / (stem + ".sqlite3")
            gh_index = state_dir / "github-locators.sqlite3"
            ent_index = state_dir / "enterprise-locators.sqlite3"
            prior_db = state_dir / (other_stem + ".sqlite3")
            prior_db.touch(mode=0o600)
            gh_api = MagicMock(dest=dest, project_id="101")
            gl_api = MagicMock(dest=gitlab_dest, project_id="202")
            pin_github_locator(gh_api)
            pin_enterprise_locator(gl_api)

            # Positive: 0o600 files are accepted across all ticket state entrypoints.
            for target_path in (lock_path, db_path, gh_index, ent_index, prior_db):
                target_path.chmod(0o600)
            with ledger(dest):
                pass
            pin_github_locator(gh_api)
            pin_enterprise_locator(gl_api)
            check_prior_github_ledger(state_dir, f"github:{dest['repo']}".casefold(), "101")

            def _enter_ledger():
                with ledger(dest):
                    pass

            # Negative: pre-existing 0o644 / 0o660 files fail closed with DeliveryError.
            for bad_mode in (0o644, 0o660):
                for target_path, action in (
                    (lock_path, _enter_ledger),
                    (db_path, _enter_ledger),
                    (gh_index, lambda: pin_github_locator(gh_api)),
                    (ent_index, lambda: pin_enterprise_locator(gl_api)),
                    (
                        prior_db,
                        lambda: check_prior_github_ledger(
                            state_dir, f"github:{dest['repo']}".casefold(), "101"
                        ),
                    ),
                ):
                    target_path.chmod(bad_mode)
                    try:
                        with self.subTest(file=target_path.name, mode=oct(bad_mode)):
                            with self.assertRaises(DeliveryError):
                                action()
                    finally:
                        target_path.chmod(0o600)

            # _ensure_private_db opens with O_NONBLOCK and rejects a FIFO without blocking.
            if hasattr(os, "mkfifo"):
                fifo_path = state_dir / "state.fifo"
                os.mkfifo(fifo_path, 0o600)
                with self.assertRaises(DeliveryError):
                    _ensure_private_db(fifo_path)

            seen_flags = []
            real_open = os.open

            def _spy_open(path, flags, mode=0o777, *args, **kwargs):
                seen_flags.append(flags)
                return real_open(path, flags, mode, *args, **kwargs)

            with patch("contrib.tickets.observations.os.open", side_effect=_spy_open):
                _ensure_private_db(db_path)
            self.assertEqual(len(seen_flags), 1)
            self.assertTrue(seen_flags[0] & os.O_NONBLOCK)
            self.assertTrue(seen_flags[0] & os.O_NOFOLLOW)

            # _ensure_private_db rejects live and dangling symlinks before os.open and maps OSError.
            db_err_re = f"^{re.escape('Ticket state requires owner-only local regular files.')}$"
            live_db_link = state_dir / "live_link.sqlite3"
            live_db_link.symlink_to(db_path)
            dangling_target = state_dir / "never_created.sqlite3"
            dangling_link = state_dir / "dangling.sqlite3"
            dangling_link.symlink_to(dangling_target)

            def _forbid_db_link_open(path, flags, mode=0o777, *args, **kwargs):
                if Path(path) in (live_db_link, dangling_link):
                    raise AssertionError("os.open must not run on symlink")
                return real_open(path, flags, mode, *args, **kwargs)

            try:
                for link in (live_db_link, dangling_link):
                    for nofollow_zero in (False, True):
                        with self.subTest(db_link=link.name, nofollow_zero=nofollow_zero):
                            with patch("contrib.tickets.observations.os.open", side_effect=_forbid_db_link_open):
                                if nofollow_zero:
                                    with patch.object(os, "O_NOFOLLOW", 0):
                                        with self.assertRaisesRegex(DeliveryError, db_err_re):
                                            _ensure_private_db(link)
                                else:
                                    with self.assertRaisesRegex(DeliveryError, db_err_re):
                                        _ensure_private_db(link)
                self.assertFalse(dangling_target.exists())
            finally:
                live_db_link.unlink()
                dangling_link.unlink()

            with patch("contrib.tickets.observations.os.open", side_effect=OSError("EACCES")):
                with self.assertRaisesRegex(DeliveryError, db_err_re):
                    _ensure_private_db(db_path)

            with patch.object(Path, "is_symlink", side_effect=PermissionError("EACCES")):
                with self.assertRaisesRegex(DeliveryError, db_err_re):
                    _ensure_private_db(db_path)

            # check_prior_github_ledger passes O_NOFOLLOW|O_NONBLOCK, rejects live and dangling symlinks
            # unconditionally, and maps is_symlink/os.open OSError.
            prior_flags = []

            def _spy_prior_open(path, flags, mode=0o777, *args, **kwargs):
                if Path(path) == prior_db:
                    prior_flags.append(flags)
                return real_open(path, flags, mode, *args, **kwargs)

            with patch("contrib.tickets.observations.os.open", side_effect=_spy_prior_open):
                check_prior_github_ledger(
                    state_dir, f"github:{dest['repo']}".casefold(), "101"
                )
            self.assertEqual(len(prior_flags), 1)
            self.assertTrue(prior_flags[0] & os.O_NONBLOCK)
            self.assertTrue(prior_flags[0] & os.O_NOFOLLOW)

            sym_stem = digest("github:sample-org/symlink-prior")
            sym_db = state_dir / (sym_stem + ".sqlite3")
            dangling_prior_stem = digest("github:sample-org/dangling-prior")
            dangling_prior_db = state_dir / (dangling_prior_stem + ".sqlite3")
            sym_db.symlink_to(prior_db)
            dangling_prior_db.symlink_to(state_dir / "missing_prior_target.sqlite3")
            expected_msg = "A prior ticket ledger is not a verified owner-only regular file."
            expected_re = f"^{re.escape(expected_msg)}$"

            def _forbid_sym_open(path, flags, mode=0o777, *args, **kwargs):
                if Path(path) in (sym_db, dangling_prior_db):
                    raise AssertionError("os.open must not run on symlink")
                return real_open(path, flags, mode, *args, **kwargs)

            try:
                for link in (sym_db, dangling_prior_db):
                    for nofollow_zero in (False, True):
                        with self.subTest(prior_link=link.name, nofollow_zero=nofollow_zero):
                            with patch("contrib.tickets.observations.os.open", side_effect=_forbid_sym_open):
                                if nofollow_zero:
                                    with patch.object(os, "O_NOFOLLOW", 0):
                                        with self.assertRaisesRegex(DeliveryError, expected_re):
                                            check_prior_github_ledger(
                                                state_dir, f"github:{dest['repo']}".casefold(), "101"
                                            )
                                else:
                                    with self.assertRaisesRegex(DeliveryError, expected_re):
                                        check_prior_github_ledger(
                                            state_dir, f"github:{dest['repo']}".casefold(), "101"
                                        )
            finally:
                sym_db.unlink()
                dangling_prior_db.unlink()

            with patch("contrib.tickets.observations.os.open", side_effect=OSError("EACCES")):
                with self.assertRaisesRegex(DeliveryError, expected_re):
                    check_prior_github_ledger(
                        state_dir, f"github:{dest['repo']}".casefold(), "101"
                    )

            with patch.object(Path, "is_symlink", side_effect=PermissionError("EACCES")):
                with self.assertRaisesRegex(DeliveryError, expected_re):
                    check_prior_github_ledger(
                        state_dir, f"github:{dest['repo']}".casefold(), "101"
                    )

    def test_starter_sanitizes_control_characters_and_terminal_matches_json_escaping(self):
        for sample in (
            "openssl",
            "us-east-1 / sample/service@sha256:aaaaaaaaaaaa",
            'quote"and\\slash',
            "control\x1b[31m\r\ntext",
            "unicode-pkg-\u2603",
            None,
        ):
            for limit in (72, 12, None):
                expected = "unknown" if sample is None else json.dumps(str(sample)[:limit], ensure_ascii=True)[1:-1]
                self.assertEqual(terminal(sample, limit=limit), expected)

        findings = self.root / "findings.json"
        findings.write_text("{}", encoding="utf-8")
        err = io.StringIO()
        with chdir(self.root), patch.object(
            starter, "write_brief", side_effect=InputError("bad\x1b[31m\ninput"),
        ), redirect_stderr(err):
            self.assertEqual(starter.main(["local", str(findings)]), 2)
        self.assertNotIn("\x1b", err.getvalue())
        self.assertEqual(len(err.getvalue().strip().splitlines()), 1)

    def test_fleet_context_supports_sovereign_regions_and_cli_validates_output_parent(self):
        workloads = self.root / "workloads.json"
        raw = b'{"workloads":[]}\n'
        workloads.write_bytes(raw)
        valid_ctx = self.root / "context.json"
        valid_ctx.write_text(json.dumps({
            "format": "patch-raccoon/fleet-context/v1",
            "scopes": [
                {"account": ACCOUNT, "region": "eusc-de-east-1",
                 "workloads": {"file": "workloads.json", "sha256": sha256(raw).hexdigest()}},
                {"account": ACCOUNT, "region": "us-east-12"},
            ],
        }), encoding="utf-8")
        parsed = context_scopes(valid_ctx)
        self.assertIn((ACCOUNT, "eusc-de-east-1"), parsed)
        self.assertIn((ACCOUNT, "us-east-12"), parsed)

        invalid_ctx = self.root / "bad-context.json"
        invalid_ctx.write_text(json.dumps({
            "format": "patch-raccoon/fleet-context/v1",
            "scopes": [{"account": ACCOUNT, "region": "us-e1ast-1"}],
        }), encoding="utf-8")
        with self.assertRaises(InputError):
            context_scopes(invalid_ctx)

        missing_out = self.root / "missing-dir" / "out.json"
        for subcommand in ("index", "rollup"):
            err = io.StringIO()
            with redirect_stderr(err):
                rc = ops_main(["fleet", subcommand, "--index", str(self.root / "none.json"),
                               "--output", str(missing_out)])
            self.assertEqual(rc, 2)

    def test_unique_keys_and_ecr_ec2_parity_across_api_and_cli_and_example_packaging(self):
        with self.assertRaisesRegex(InputError, "duplicate JSON key"):
            unique_keys([("a", 1), ("b", 2), ("a", 3)])
        self.assertEqual(unique_keys([("a", 1), ("b", 2)]), {"a": 1, "b": 2})

        findings = self.root / "inspector.json"
        findings.write_text(json.dumps({"findings": [
            synthetic_inspector_finding(1, kind=ECR),
            synthetic_inspector_finding(2, kind=EC2),
        ]}), encoding="utf-8")
        # EC2 has a stale workload observation; ECR has a missing workload observation.
        workloads = self.root / "workloads.json"
        workloads.write_text(json.dumps({"workloads": [{
            "account": ACCOUNT,
            "region": "us-east-1",
            "resource_type": EC2,
            "resource_id": "i-0123456789abcdef0",
            "workload": "legacy-host",
            "owner": "platform-team",
            "deployed": True,
            "environment": "prod",
            "exposure": "public",
            "criticality": "crown_jewel",
            "observed_at": "2026-03-01T00:00:00Z",
        }]}), encoding="utf-8")

        api_report = diagnose([findings], workloads=workloads, policy=Policy(as_of=AS_OF))
        self.assertEqual(len(api_report["queue"]), 2)
        by_kind = {row["evidence"][0]["asset"]["kind"]: row for row in api_report["queue"]}
        self.assertIn("context_missing", by_kind[ECR]["evidence"][0]["reasons"])
        self.assertIn("context_stale", by_kind[EC2]["evidence"][0]["reasons"])
        self.assertEqual(group_key(by_kind[ECR]["evidence"][0]),
                         json.dumps(["local", ACCOUNT, "us-east-1", ECR, f"sample/service@{DIGEST_A}",
                                     None, "/var/lib/dpkg/status", None, None,
                                     "evidence_kind", "os_database", "PATCH", "OS", "x86_64",
                                     "openssl", None, "3.0.13-1", None, "3.0.14-1"],
                                    separators=(",", ":"), ensure_ascii=False))

        cli_out = self.root / "cli-queue.json"
        rc = ops_main(["rank", "--findings", str(findings), "--workloads", str(workloads),
                       "--as-of", AS_OF.isoformat(), "--format", "json", "--output", str(cli_out)])
        self.assertEqual(rc, 0)
        cli_report = json.loads(cli_out.read_text(encoding="utf-8"))
        self.assertEqual(cli_report, json.loads(json.dumps(api_report)))

        buf = io.StringIO()
        render(api_report, "brief", buf)
        self.assertIn("openssl", buf.getvalue())

        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        patterns = pyproject["tool"]["setuptools"]["package-data"]["patchqueue.examples"]
        examples_dir = ROOT / "examples"
        matched = {path.relative_to(examples_dir).as_posix()
                   for pattern in patterns for path in examples_dir.glob(pattern) if path.is_file()}
        tracked = {path.relative_to(examples_dir).as_posix()
                   for path in examples_dir.rglob("*") if path.is_file()}
        self.assertEqual(matched, tracked)


if __name__ == "__main__":
    unittest.main()
