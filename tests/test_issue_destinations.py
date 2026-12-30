"""Synthetic capability, origin and disclosure controls. No real provider calls."""

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
from itertools import product
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from contrib.connections import SetupError, main, parse_target, target_name
from contrib.issue_api import DeliveryError, IssueAPI
from contrib.issue_transport import NoRedirect, https
from contrib.tickets import EVIDENCE_FORMAT, FORMAT, make_plan, observation, validate_plan


class IssueDestinationTests(unittest.TestCase):
    def opaque(self, api):
        action = {"id": "a"*20, "priority": "P2_VERIFY", "action": "PATCH", "sla": "past limit"}
        title, body, marker, _ = observation(api.dest, action)
        return title, body + "\nDelivery receipt: " + "b"*32, marker

    def test_explicit_target_syntax_validates_exact_origin_and_preserves_hosted_identity(self):
        self.assertEqual(target_name(parse_target("gitlab:shared/tools/project")), "gitlab:shared/tools/project")
        private = "gitlab-host:gitlab.tools.example/shared/tools/project"
        self.assertEqual(target_name(parse_target(private)), private)
        self.assertEqual(target_name(parse_target("jira:team.atlassian.net/TM/10011")), "jira:team.atlassian.net/TM")
        invalid = (
            "gitlab-host:http://gitlab.tools.example/team/project",
            "gitlab-host:user@gitlab.tools.example/team/project",
            "gitlab-host:gitlab.tools.example:443/team/project",
            "gitlab-host:gitlab.com/team/project",
            "jira-server:team.atlassian.net/TM/10011", "jira-server:192.0.2.1/TM/10011",
            "gitlab-host:glpat-token.example/team/project",
            "github:team/project;visibility=public;detail=full-evidence",
            "github:team/project;detail=reference-only;detail=package-and-fix",
            "github:team/project;extra=VALUE", "jira:team.atlassian.net/TM/10011;security_level_id=VALUE",
        )
        for scope in invalid:
            with self.subTest(scope=scope), self.assertRaises(SetupError) as result:
                parse_target(scope)
            self.assertNotIn("VALUE", str(result.exception))

    def test_explicit_check_uses_only_project_get_and_no_output_for_configured_private_fields(self):
        src = ["--source", "file", "--file", "demo.json"]
        gitlab = ["--target", "gitlab-host:gitlab.tools.example/team/subgroup/project"]
        jira = ["--target", "jira-server:jira.tools.example/DEMO/10001"]
        project = {"id": 101, "path_with_namespace": "team/subgroup/project", "visibility": "private",
                   "archived": False, "issues_access_level": "enabled", "private_detail": "not for display"}
        metadata = {"deploymentType": "Server", "baseUrl": "https://jira.tools.example",
                    "serverTitle": "not for display"}
        with patch("contrib.issue_api.https", side_effect=[project, metadata, {"id":101, "key":"DEMO"}]) as send:
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main([*src, *gitlab, *jira]), 0)
            send.assert_not_called()
            with redirect_stdout(StringIO()) as stream, redirect_stderr(StringIO()):
                self.assertEqual(main([*src, *gitlab, *jira, "--check", "destination"]), 0)
            reads = [it.args for it in send.call_args_list]
            self.assertEqual(reads, [
                ("gitlab.tools.example", "api/v4/projects/team%2Fsubgroup%2Fproject", "GET", None),
                ("jira.tools.example", "rest/api/2/serverInfo", "GET"),
                ("jira.tools.example", "rest/api/2/project/DEMO", "GET", None),
            ])
            self.assertEqual(stream.getvalue().count("Read access only."), 2)
            self.assertNotIn("not for display", stream.getvalue())
        with patch("contrib.issue_api.https", return_value=dict(metadata, deploymentType="Cloud")) as send:
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as stream:
                self.assertEqual(main([*src, *jira, "--check", "destination"]), 2)
            self.assertEqual(send.call_count, 1)
            self.assertNotIn("not for display", stream.getvalue())

    @unittest.skipUnless(os.name == "posix", "host-bound token file safety checks are POSIX")
    def test_token_files_are_bound_to_host_and_redirects_do_not_repeat_requests(self):
        host = "gitlab.tools.example"
        with TemporaryDirectory() as td, patch.dict(os.environ, PATCH_RACCOON_GITLAB_TOKEN_DIR=td):
            path = Path(td) / (host + ".token")
            path.write_text("fictional_token")
            path.chmod(0o600)
            redirect = HTTPError(f"https://{host}/api/v4/projects/1", 302, "fictional",
                                 {"Location": "https://elsewhere.invalid/object"}, BytesIO(b""))
            with patch("contrib.issue_transport.build_opener") as opener:
                opener.return_value.open.side_effect = redirect
                with self.assertRaisesRegex(DeliveryError, "request failed") as failure:
                    https(host, "api/v4/projects/1", "GET", provider="gitlab")
                request = opener.return_value.open.call_args.args[0]
                self.assertEqual(request.full_url, f"https://{host}/api/v4/projects/1")
                self.assertEqual(request.get_header("Private-token"), "fictional_token")
                self.assertNotIn("fictional_token", str(failure.exception))
                self.assertFalse(opener.call_args.args[0].proxies)
                redirector = opener.call_args.args[1]
                self.assertIsInstance(redirector, NoRedirect)
                self.assertIsNone(redirector.redirect_request(request, None, 302, None, None, "elsewhere.invalid"))
                opener.return_value.open.assert_called_once()
            path.chmod(0o644)
            with patch("contrib.issue_transport.build_opener") as opener:
                with self.assertRaises(DeliveryError):
                    https(host, "api/v4/projects/1", "GET", provider="gitlab")
                with self.assertRaises(DeliveryError):
                    https("another.tools.example", "api/v4/projects/1", "GET", provider="gitlab")
                opener.assert_not_called()
            path.chmod(0o600)
            path.write_bytes(b"a" * 4096 + b"\ntrailing")
            with patch("contrib.issue_transport.build_opener") as opener:
                with self.assertRaises(DeliveryError):
                    https(host, "api/v4/projects/1", "GET", provider="gitlab")
                opener.assert_not_called()

    def test_jira_private_write_requires_exact_approved_level_and_correct_edition_shape(self):
        bare = "jira-server:jira.tools.example/DEMO/10001"
        with patch("contrib.issue_api.https") as send:
            with self.assertRaisesRegex(DeliveryError, "security level"):
                IssueAPI(parse_target(bare)).preflight()
            send.assert_not_called()
        api = IssueAPI(parse_target(bare + ";security_level_id=10021"))
        project, levels = {"id":"101", "key":"DEMO"}, {"levels": [{"id":"10021"}]}
        title, body, marker = self.opaque(api)
        origin = {"deploymentType": "Server", "baseUrl": "https://jira.tools.example"}
        fields = {"project": {"id": "101"}, "status": {"statusCategory": {"key": "new"}},
                  "description": body, "security": {"id": "10021"}}
        with patch("contrib.issue_api.https", side_effect=[origin, 404, project, levels, {"key": "DEMO-1"},
                   {"key": "DEMO-1", "fields": fields}]) as send:
            api.preflight()
            self.assertEqual(api.create(title, body), "DEMO-1")
            self.assertEqual(api.inspect("DEMO-1", marker), (False, body.splitlines()))
            create = send.call_args_list[4]
            self.assertEqual(create.args[:3], ("jira.tools.example", "rest/api/2/issue", "POST"))
            self.assertEqual(create.args[3]["fields"]["security"], {"id":"10021"})
            self.assertEqual(create.args[3]["fields"]["description"], body)
            self.assertIsNone(send.call_args_list[0].kwargs.get("provider"))
            self.assertIsNone(send.call_args_list[1].kwargs.get("provider"))
        with patch("contrib.issue_api.https", return_value={"key":"DEMO-1", "fields": dict(fields, security=None)}):
            with self.assertRaises(DeliveryError):
                api.inspect("DEMO-1", marker)
        for replies in ([origin, 200], [origin, 404, project, {"levels":[]}]):
            with patch("contrib.issue_api.https", side_effect=replies) as send:
                with self.assertRaises(DeliveryError):
                    api.preflight()
                self.assertTrue(all(it.args[2] == "GET" for it in send.call_args_list))

    def test_edition_and_origin_are_verified_before_authenticated_jira_reads(self):
        api = IssueAPI(parse_target("jira-server:jira.tools.example/DEMO/10001;security_level_id=10021"))
        for info in ({"deploymentType":"Cloud", "baseUrl":"https://jira.tools.example"},
                     {"deploymentType":"Server", "baseUrl":"https://other.invalid"},
                     {"baseUrl":"https://jira.tools.example"}):
            with self.subTest(info=info), patch("contrib.issue_api.https", return_value=info) as send:
                with self.assertRaises(DeliveryError) as result:
                    api.preflight()
                send.assert_called_once_with("jira.tools.example", "rest/api/2/serverInfo", "GET")
                self.assertNotIn("other.invalid", str(result.exception))

    def test_elevated_delivery_is_preview_only_even_on_an_apparently_private_project(self):
        for spec in ("gitlab-host:gitlab.tools.example/team/subgroup/project",
                     "jira-server:jira.tools.example/DEMO/10001;security_level_id=10021"):
            api = IssueAPI(parse_target(spec + ";detail=full-evidence"))
            with patch("contrib.issue_api.https") as send, patch("contrib.issue_api.subprocess.run") as shell:
                with self.assertRaisesRegex(DeliveryError, "preview-only"):
                    api.preflight()
                with self.assertRaisesRegex(DeliveryError, "preview-only"):
                    api.create("fictional-secret", "private package or credential")
                send.assert_not_called()
                shell.assert_not_called()

    def test_opaque_wire_body_does_not_reveal_finite_action_fields_by_hash(self):
        for spec in ("gitlab-host:gitlab.tools.example/team/subgroup/project",
                     "jira-server:jira.tools.example/DEMO/10001;security_level_id=10021"):
            fields = (("P0_NOW", "P1_NEXT", "P2_VERIFY", "P3_PLAN"),
                      ("PATCH", "MITIGATE", "VERIFY_FIX"),
                      ("past limit", "none confirmed overdue", "unconfigured"))
            results = [observation(parse_target(spec), {"id":"a"*20, "priority":p, "action":a, "sla":s})
                       for p, a, s in product(*fields)]
            self.assertEqual(len({result[:3] for result in results}), 1)
            self.assertEqual(len({result[3] for result in results}), 36)
            self.assertNotIn("Observation:", results[0][1])

    def test_each_detail_level_is_explicit_and_allowlisted(self):
        report = {"policy":{"as_of":"2026-12-14T20:41:00+00:00"}, "queue":[
            {"id":"a"*20, "priority":"P2_VERIFY", "action":"PATCH", "overdue_findings":None,
             "package":"sample-lib", "fixed_version":"1.2.4", "findings":2, "assets":1, "raw":"not for delivery",
             "evidence":[{"cves":["CVE-2099-12345"], "workload":"workload-secret", "path":"/example/nope"}]}
        ]}
        minimal, package, full = (parse_target(s) for s in (
            "github:team/minimal", "github:team/package;detail=package-and-fix", "github:team/full;detail=full-evidence",
        ))
        default = make_plan([minimal], report)
        self.assertEqual(default["format"], FORMAT)
        self.assertNotIn("evidence", default["actions"][0])
        plan = make_plan([minimal, package, full], report)
        self.assertEqual(plan["format"], EVIDENCE_FORMAT)
        validate_plan(plan)
        bodies = [observation(dest, plan["actions"][0])[1] for dest in (minimal, package, full)]
        self.assertNotIn("sample-lib", bodies[0])
        self.assertIn("Package: sample-lib", bodies[1])
        self.assertIn("Candidate fix: 1.2.4", bodies[1])
        self.assertNotIn("CVE-", bodies[1])
        self.assertIn("Distinct input findings: 2", bodies[2])
        self.assertIn("CVE-2099-12345", bodies[2])
        for marker in ("workload-secret", "/example/nope", "not for delivery"):
            self.assertNotIn(marker, json.dumps(plan) + "\n".join(bodies))
        plan["actions"][0]["evidence"]["package"] = "@sample/team"
        self.assertIn("Package: " + chr(96) + "@sample/team" + chr(96),
                      observation(package, plan["actions"][0])[1])
        plan["actions"][0]["evidence"]["package"] = "glpat-fictional-token"
        with self.assertRaises(DeliveryError) as failure:
            validate_plan(plan)
        self.assertNotIn("glpat", str(failure.exception))

    def test_gitlab_issue_visibility_is_verified_before_updates(self):
        target = parse_target("gitlab-host:gitlab.tools.example/team/subgroup/project")
        api = IssueAPI(target)
        metadata = {"id": 101, "path_with_namespace": "team/subgroup/project", "visibility": "private",
                    "archived": False, "issues_access_level": "enabled"}
        title, body, marker = self.opaque(api)
        with patch("contrib.issue_api.https") as send:
            with self.assertRaisesRegex(DeliveryError, "opaque"):
                api.create(title, body + "\nprivate-package")
            send.assert_not_called()
        with patch("contrib.issue_api.https", side_effect=[metadata, {"iid": 1}, {
            "iid": 1, "project_id": 101, "state": "opened", "description": body, "confidential": False,
        }]) as send:
            api.preflight()
            self.assertEqual(api.create(title, body), "1")
            self.assertIs(send.call_args_list[1].args[3]["confidential"], True)
            with self.assertRaises(DeliveryError):
                api.inspect("1", marker)
        for visibility in ("public", "unknown", None):
            with patch("contrib.issue_api.https", return_value=dict(metadata, visibility=visibility)) as send:
                with self.assertRaises(DeliveryError):
                    api.preflight()
                self.assertEqual([it.args[2] for it in send.call_args_list], ["GET"])
        api = IssueAPI(parse_target("gitlab-host:gitlab.tools.example/team/subgroup/project;visibility=public"))
        with patch("contrib.issue_api.https", side_effect=[dict(metadata, visibility="public"), {"iid": 2}]) as send:
            api.preflight()
            self.assertEqual(api.create(title, body), "2")
            self.assertIs(send.call_args_list[1].args[3]["confidential"], False)

    def test_jira_integer_ids_accepted_and_invalid_ids_rejected(self):
        dest = parse_target("jira-server:jira.tools.example/SEC/10001;security_level_id=10021")
        api = IssueAPI(dest)
        title, body, marker = self.opaque(api)
        origin = {"deploymentType": "Server", "baseUrl": "https://jira.tools.example"}
        project = {"id": 55, "key": "SEC", "issueTypes": [{"id": 10001}]}
        levels = {"levels": [{"id": 10021}]}
        preflight_levels = {"levels": [{"id": None}, {"id": True}, {"id": 10021}]}
        fields = {
            "project": {"id": 55},
            "status": {"statusCategory": {"key": "new"}},
            "description": body,
            "security": {"id": 10021},
        }
        with patch("contrib.issue_api.https", side_effect=[
            origin, 404, project, levels,
            origin, 404, project, preflight_levels,
            {"key": "SEC-1"},
            {"key": "SEC-1", "fields": fields},
        ]):
            self.assertEqual(api.discover_ids(), {
                "project_id": "55",
                "issue_type_ids": ["10001"],
                "security_level_ids": ["10021"],
            })
            api.preflight()
            self.assertEqual(api.create(title, body), "SEC-1")
            self.assertEqual(api.inspect("SEC-1", marker), (False, body.splitlines()))

        # Boolean, None, float, malformed, and mismatched security level IDs fail closed in preflight().
        api_level_one = IssueAPI(parse_target("jira-server:jira.tools.example/SEC/10001;security_level_id=1"))
        for bad_id in (True, False, None, 1.0, 10021.0, "01", "10022"):
            with self.subTest(preflight_level_id=bad_id):
                with patch("contrib.issue_api.https", side_effect=[
                    origin, 404, project, {"levels": [{"id": bad_id}]},
                ]):
                    with self.assertRaises(DeliveryError):
                        api_level_one.preflight()

        # Invalid configured security_level_id fails closed before any Jira origin probe.
        for bad_cfg in (True, False, "010021", "bad"):
            with self.subTest(bad_cfg=bad_cfg):
                bad_api = IssueAPI({"type": "jira", "site": "jira.tools.example", "edition": "self-managed",
                                    "key": "SEC", "issue_type_id": "10001", "security_level_id": bad_cfg})
                with patch("contrib.issue_api.https") as send:
                    with self.assertRaises(DeliveryError):
                        bad_api.preflight()
                    send.assert_not_called()

        # Boolean, None, float, leading-zero, and mismatched project/security IDs fail closed in inspect().
        api.project_id = "55"
        for field_name, bad_id in (
            ("project", True), ("project", False), ("project", None), ("project", 55.0), ("project", "055"), ("project", 56),
            ("security", True), ("security", False), ("security", None), ("security", 10021.0), ("security", "010021"), ("security", 10022),
        ):
            bad_fields = dict(fields, **{field_name: {"id": bad_id}})
            with self.subTest(inspect_field=field_name, bad_id=bad_id):
                with patch("contrib.issue_api.https", return_value={"key": "SEC-1", "fields": bad_fields}):
                    with self.assertRaises(DeliveryError):
                        api.inspect("SEC-1", marker)

        # Even if caller skips preflight(), invalid configured security_level_id fails closed in inspect().
        bad_api = IssueAPI({"type": "jira", "site": "jira.tools.example", "edition": "self-managed",
                            "key": "SEC", "issue_type_id": "10001", "security_level_id": True})
        bad_api.project_id = "55"
        with patch("contrib.issue_api.https", return_value={"key": "SEC-1", "fields": fields}):
            with self.assertRaises(DeliveryError):
                bad_api.inspect("SEC-1", marker)

    def test_github_null_or_non_string_urls_raise_delivery_error(self):
        api = IssueAPI(parse_target("github:Sample-Org/Review"))
        marker = "<!-- patch-raccoon:test -->"
        receipt = "Delivery receipt: " + "b" * 32
        body = "\n".join((marker, receipt))

        # Mixed-case string URLs pass.
        good_issue = {
            "number": 7,
            "state": "open",
            "repository_url": "https://api.github.com/repos/sample-org/review",
            "body": body,
        }
        good_comment = {
            "id": 99,
            "issue_url": "https://api.github.com/repos/sample-org/review/issues/7",
            "body": body,
        }
        with patch.object(api, "request", return_value=good_issue):
            self.assertEqual(api.inspect("7", marker), (False, body.splitlines()))
        with patch.object(api, "request", return_value=good_comment):
            api.confirm_comment("7", "99", marker, None, receipt)

        # Missing, null, and non-string URLs raise DeliveryError instead of AttributeError.
        bad_values = (None, 123, True, [], {})
        for value in (*bad_values, "<missing>"):
            issue = dict(good_issue)
            comment = dict(good_comment)
            if value == "<missing>":
                issue.pop("repository_url")
                comment.pop("issue_url")
            else:
                issue["repository_url"] = value
                comment["issue_url"] = value
            with self.subTest(repository_url=value):
                with patch.object(api, "request", return_value=issue):
                    with self.assertRaises(DeliveryError):
                        api.inspect("7", marker)
            with self.subTest(issue_url=value):
                with patch.object(api, "request", return_value=comment):
                    with self.assertRaises(DeliveryError):
                        api.confirm_comment("7", "99", marker, None, receipt)
