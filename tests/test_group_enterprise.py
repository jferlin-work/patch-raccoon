"""Offline transport contracts for confidential, opaque grouped issue delivery."""
from contextlib import chdir
from unittest import TestCase
from unittest.mock import patch

from contrib.group_ticket_apply import apply, make_approval, state
from contrib.issue_api import DeliveryError, IssueAPI
from contrib.tickets import bind_project, ledger
from test_group_ticket_apply import GroupApplyTests

GITLAB = {"type": "gitlab", "repo": "group/review"}
JIRA = {"type": "jira", "site": "example.atlassian.net", "key": "DEMO",
        "issue_type_id": "10001", "security_level_id": "10002"}


class GroupEnterpriseTests(TestCase):
    """Reuse fixture construction without rerunning GitHub tests."""

    setUp = GroupApplyTests.setUp
    write = GroupApplyTests.write
    config = GroupApplyTests.config
    fixture = GroupApplyTests.fixture

    def exercise(self, dest, fault=None):
        jira = dest["type"] == "jira"
        plan = self.fixture("enterprise", dest)
        approval = make_approval(plan, dest, "101", [plan["issues"][0]["id"]], [])
        self.assertNotIn("Priority:", approval["writes"][0]["body"])
        self.assertNotIn("Observation:", approval["writes"][0]["body"])
        api = IssueAPI(dest, grouped=True)
        writes = []

        def request(method, path, data=None):
            if method == "POST":
                writes.append(data)
                if jira:
                    self.assertEqual(data["fields"]["security"], {"id": "10002"})
                    return {"key": "DEMO-5"}
                self.assertIs(data["confidential"], True)
                return {"iid": 5}
            if path == api.project:
                return ({"key": "DEMO", "id": "101"} if jira else
                        {"path_with_namespace": "group/review", "visibility": "public" if fault == "public" else "private",
                         "archived": False, "issues_access_level": "enabled", "id": 101})
            if path.endswith("/securitylevel"):
                return {"levels": [] if fault == "level" else [{"id": "10002"}]}
            if path.startswith("mypermissions?"):
                return {"permissions": {"CREATE_ISSUES": {"havePermission": True},
                                        "SET_ISSUE_SECURITY": {"havePermission": fault != "permission"}}}
            self.assertTrue(writes)
            if jira:
                return {"key": "DEMO-5", "fields": {"project": {"id": "101"},
                        "status": {"statusCategory": {"key": "new"}},
                        "security": {"id": "10003" if fault == "downgrade" else "10002"},
                        "description": writes[0]["fields"]["description"]}}
            return {"iid": 5, "project_id": 101, "state": "opened", "confidential": fault != "downgrade",
                    "description": writes[0]["description"]}

        with chdir(self.root), patch.object(api, "request", side_effect=request), \
                patch.object(api, "jira_origin"), patch.object(api, "jira_visibility"), ledger(dest) as db:
            state(db)
            if fault:
                with self.assertRaises(DeliveryError):
                    apply(db, api, plan, approval)
                self.assertEqual(len(writes), int(fault == "downgrade"))
                if fault == "downgrade":
                    with self.assertRaisesRegex(DeliveryError, "unresolved prior write"):
                        apply(db, api, plan, approval)
                    self.assertEqual(len(writes), 1)
            else:
                self.assertEqual(apply(db, api, plan, approval), {"created": 1})
                self.assertEqual(apply(db, api, plan, approval), {"unchanged": 1})
                self.assertEqual(len(writes), 1)

    def test_gitlab_group_delivery(self):
        self.exercise(GITLAB)

    def test_self_managed_gitlab_group_delivery(self):
        self.exercise(GITLAB | {"host": "gitlab.example.com"})

    def test_jira_cloud_group_delivery(self):
        self.exercise(JIRA)

    def test_jira_dc_group_delivery(self):
        self.exercise(JIRA | {"site": "jira.example.com", "edition": "self-managed"})

    def test_public_gitlab_never_posts(self):
        self.exercise(GITLAB, "public")

    def test_gitlab_downgraded_issue_blocks_retry(self):
        self.exercise(GITLAB, "downgrade")

    def test_jira_downgraded_issue_blocks_retry(self):
        self.exercise(JIRA, "downgrade")

    def test_jira_missing_security_level_never_posts(self):
        self.exercise(JIRA, "level")

    def test_jira_missing_security_permission_never_posts(self):
        self.exercise(JIRA, "permission")

    def test_hosted_gitlab_uses_exact_origin_https(self):
        with patch("contrib.issue_api.https", side_effect=DeliveryError("redirect refused")) as transport:
            with self.assertRaisesRegex(DeliveryError, "redirect refused"):
                IssueAPI(GITLAB, grouped=True).request("GET", "projects/101")
            transport.assert_called_once_with("gitlab.com", "api/v4/projects/101", "GET", None, provider="gitlab")


    def test_jira_cloud_redirect_body_is_not_an_issue_receipt(self):
        from subprocess import CompletedProcess

        credential = self.root / "example.atlassian.net.netrc"
        credential.touch(mode=0o600)
        with patch.dict("os.environ", {"PATCH_RACCOON_JIRA_NETRC_DIR": str(self.root)}), \
                patch("contrib.issue_api.subprocess.run",
                      return_value=CompletedProcess([], 0, b'{"key":"DEMO-5"}\n302')) as run:
            with self.assertRaisesRegex(DeliveryError, "redirects are not followed"):
                IssueAPI(JIRA, grouped=True).request("GET", "issue/DEMO-5")
            args = run.call_args.args[0]
            self.assertIn("--no-location", args)
            self.assertIn("--noproxy", args)

    def test_jira_unknown_anonymous_visibility_holds_before_auth_request(self):
        api = IssueAPI(JIRA | {"site": "jira.example.com", "edition": "self-managed"}, grouped=True)
        with patch.object(api, "jira_origin"), patch("contrib.issue_api.https", return_value=200), \
                patch.object(api, "request") as request:
            with self.assertRaisesRegex(DeliveryError, "publicly readable"):
                api.preflight()
            request.assert_not_called()

    def test_jira_cloud_group_probes_disable_proxies_and_redirects(self):
        from subprocess import CompletedProcess

        api = IssueAPI(JIRA, grouped=True)
        origin = b'{"deploymentType":"Cloud","baseUrl":"https://example.atlassian.net"}\n200'
        with patch("contrib.issue_api.subprocess.run", side_effect=[
            CompletedProcess([], 0, origin), CompletedProcess([], 0, b"404"),
        ]) as run:
            api.jira_origin()
            api.jira_visibility()
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            argv = call.args[0]
            self.assertEqual(argv[:4], ["curl", "--disable", "--noproxy", "*"])
            self.assertIn("--no-location", argv)
            self.assertNotIn("--netrc-file", argv)

    def test_project_rename_holds_but_equal_id_on_other_host_is_distinct(self):
        def bind(dest):
            api = IssueAPI(dest, grouped=True)
            api.project_id = "101"
            with ledger(dest) as db, patch.object(api, "preflight"):
                bind_project(db, api, expected="101")

        with chdir(self.root):
            bind(GITLAB)
            with self.assertRaisesRegex(DeliveryError, "bound to another locator"):
                bind(GITLAB | {"repo": "group/moved"})
            bind(GITLAB | {"host": "gitlab.example.com"})

    def test_enterprise_assignee_payloads_and_jira_single_assignee_limit(self):
        from patchqueue.inputs import InputError

        for dest, assignees, check in (
            (GITLAB, ["42", "7"], lambda body: self.assertEqual(body["assignee_ids"], [42, 7])),
            (JIRA, ["557058:abc-123"], lambda body: self.assertEqual(body["fields"]["assignee"], {"accountId": "557058:abc-123"})),
            (JIRA | {"site": "jira.example.com", "edition": "self-managed"}, ["alice.ops"],
             lambda body: self.assertEqual(body["fields"]["assignee"], {"name": "alice.ops"})),
        ):
            with self.subTest(dest=dest):
                plan = self.fixture("assn", dest)
                plan["issues"][0]["route"]["assignees"] = assignees
                approval = make_approval(plan, dest, "101", [plan["issues"][0]["id"]], [], assignees=assignees)
                api = IssueAPI(dest, grouped=True)
                writes = []
                jira = dest["type"] == "jira"

                def request(method, path, data=None):
                    if method == "POST":
                        writes.append(data)
                        return {"key": "DEMO-5"} if jira else {"iid": 5}
                    if path == api.project:
                        return ({"key": "DEMO", "id": "101"} if jira else
                                {"path_with_namespace": "group/review", "visibility": "private",
                                 "archived": False, "issues_access_level": "enabled", "id": 101})
                    if path.endswith("/securitylevel"):
                        return {"levels": [{"id": "10002"}]}
                    if path.startswith("mypermissions?"):
                        return {"permissions": {"CREATE_ISSUES": {"havePermission": True},
                                                "SET_ISSUE_SECURITY": {"havePermission": True}}}
                    if jira:
                        return {"key": "DEMO-5", "fields": {"project": {"id": "101"},
                                "status": {"statusCategory": {"key": "new"}},
                                "security": {"id": "10002"},
                                "description": writes[0]["fields"]["description"]}}
                    return {"iid": 5, "project_id": 101, "state": "opened", "confidential": True,
                            "description": writes[0]["description"]}

                with chdir(self.root), patch.object(api, "request", side_effect=request), \
                        patch.object(api, "jira_origin"), patch.object(api, "jira_visibility"), ledger(dest) as db:
                    state(db)
                    self.assertEqual(apply(db, api, plan, approval), {"created": 1})
                check(writes[0])

        # Jira rejects more than one assignee on a single issue.
        multi = self.fixture("jira-multi", JIRA)
        multi["issues"][0]["route"]["assignees"] = ["557058:abc-111", "557058:abc-222"]
        with self.assertRaisesRegex(InputError, "at most one assignee"):
            make_approval(multi, JIRA, "101", [multi["issues"][0]["id"]], [],
                          assignees=["557058:abc-111", "557058:abc-222"])

del GroupApplyTests
