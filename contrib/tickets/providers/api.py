"""Issue-only transports. Use the operator's existing clients; discard their diagnostics."""

import json
import os
from pathlib import Path
import stat
import re
import subprocess
from urllib.parse import quote

from .transport import DeliveryError, MAX_RESPONSE, https
from ..privacy import DETAILS, OPAQUE_PROVIDERS, OPAQUE_RECEIPT, SENSITIVE, VISIBILITIES, opaque_title


_GITHUB_ASSIGNEE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_GITLAB_ASSIGNEE_ID = re.compile(r"[1-9][0-9]{0,17}")
_JIRA_CLOUD_ACCOUNT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_-]{2,127}")
_JIRA_SERVER_USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,127}")


def integer_id(value):
    if type(value) not in (int, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", str(value)):
        raise DeliveryError("Invalid issue or project identifier.")
    return str(value)


def _same_integer_id(raw, expected):
    try:
        return integer_id(raw) == expected
    except DeliveryError:
        return False


def checked_provider_assignees(kind, jira_local, values):
    if not isinstance(values, (list, tuple)) or len(values) > 8:
        raise DeliveryError("Invalid assignee identifier for the selected provider.")
    if not values:
        return []
    if any(not isinstance(item, str) or SENSITIVE.search(item) for item in values):
        raise DeliveryError("Invalid assignee identifier for the selected provider.")
    if len(set(values)) != len(values):
        raise DeliveryError("Invalid assignee identifier for the selected provider.")
    if kind == "jira" and len(values) > 1:
        raise DeliveryError("Jira supports at most one assignee per issue.")
    pattern = (
        _GITHUB_ASSIGNEE if kind == "github"
        else _GITLAB_ASSIGNEE_ID if kind == "gitlab"
        else (_JIRA_SERVER_USERNAME if jira_local else _JIRA_CLOUD_ACCOUNT_ID)
    )
    if any(not pattern.fullmatch(item) for item in values):
        raise DeliveryError("Invalid assignee identifier for the selected provider.")
    return sorted(values)


def adf(text):
    return {"type": "doc", "version": 1, "content": [
        {"type": "paragraph", "content": [{"type": "text", "text": line}]}
        for line in text.splitlines() if line
    ]}


def lines(body):
    if isinstance(body, str):
        return body.splitlines()
    if isinstance(body, dict) and body.get("type") == "doc":
        return [node.get("text") for para in body.get("content", []) if isinstance(para, dict)
                for node in para.get("content", []) if isinstance(node, dict) and node.get("type") == "text"]
    return []


class IssueAPI:
    def __init__(self, dest, *, grouped=False):
        self.dest = dest
        self.grouped = grouped
        self.kind = dest["type"]
        visibility, detail = dest.get("visibility", "confidential"), dest.get("detail", "reference-only")
        if (visibility not in tuple(VISIBILITIES) or detail not in tuple(DETAILS)
                or (visibility == "public" and detail != "reference-only")):
            raise DeliveryError("Unsupported destination visibility or disclosure level.")
        self.confidential = visibility == "confidential"
        if grouped and not self.confidential:
            raise DeliveryError("Grouped delivery requires confidential visibility.")
        self.jira_local = self.kind == "jira" and dest.get("edition") == "self-managed"
        if self.kind == "github":
            self.project = "repos/" + dest["repo"]
        elif self.kind == "gitlab":
            self.project = "projects/" + quote(dest["repo"], safe="")
        else:
            self.project = "project/" + dest["key"]

    def request(self, method, path, payload=None):
        if self.kind == "gitlab" and ("host" in self.dest or self.grouped):
            return https(self.dest.get("host", "gitlab.com"), "api/v4/" + path, method, payload, provider="gitlab")
        if self.jira_local:
            return https(self.dest["site"], "rest/api/2/" + path, method, payload, provider="jira")
        if self.kind == "jira":
            directory = os.environ.get("PATCH_RACCOON_JIRA_NETRC_DIR")
            if not directory or not Path(directory).is_absolute():
                raise DeliveryError("Set PATCH_RACCOON_JIRA_NETRC_DIR to the approved absolute credential directory.")
            credential = Path(directory) / (self.dest["site"] + ".netrc")
            try:
                info = credential.lstat()
            except OSError:
                raise DeliveryError("Could not access the approved site-specific curl credential file.") from None
            if (not stat.S_ISREG(info.st_mode) or (os.name == "posix" and
                    (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
                raise DeliveryError("Use an owner-private, site-specific curl credential file.")
            argv = ["curl", "--disable", "--noproxy", "*", "--netrc-file", str(credential),
                    "--silent", "--fail", "--no-location", "--max-time", "20",
                    "--proto", "=https", "--request", method, "--header", "Accept: application/json",
                    "--write-out", "\n%{http_code}",
                    f"https://{self.dest['site']}/rest/api/3/{path}"]
            if payload is not None:
                argv.extend(["--header", "Content-Type: application/json", "--data-binary", "@-"])
        else:
            client, host = ("gh", "github.com") if self.kind == "github" else ("glab", "gitlab.com")
            argv = [client, "api", "--hostname", host, "--method", method, path]
            if payload is not None:
                argv.extend(["--header", "Content-Type: application/json", "--input", "-"])
        env = {**os.environ, "GH_PROMPT_DISABLED": "1", "GIT_TERMINAL_PROMPT": "0", "DO_NOT_TRACK": "1",
               "GH_TELEMETRY": "false", "GH_NO_UPDATE_NOTIFIER": "1", "GLAB_SEND_TELEMETRY": "false",
               "GITLAB_API_HOST": "gitlab.com", "GLAB_API_PROTOCOL": "https"}
        try:
            proc = subprocess.run(argv, input=json.dumps(payload).encode() if payload is not None else b"",
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=25, env=env)
            if len(proc.stdout) > 4 * 1024 * 1024:
                raise DeliveryError("Provider response exceeded the issue response limit.")
            raw = proc.stdout
            if self.kind == "jira" and not self.jira_local:
                raw, _, status = raw.rpartition(b"\n")
                if not re.fullmatch(rb"2[0-9]{2}", status):
                    raise DeliveryError("Unexpected Jira status; redirects are not followed.")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise DeliveryError("Unrecognized provider response.")
            return result
        except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
            raise DeliveryError("Request failed or returned an unreadable receipt. Check the approved client and scope.") from None

    def jira_visibility(self):
        if self.jira_local:
            status = https(self.dest["site"], "rest/api/2/" + self.project, "GET", status=True)
        else:
            # A named project can still allow anonymous browsing. Establish that this route denies it.
            try:
                probe = subprocess.run(
                    ["curl", "--disable", "--noproxy", "*",
                     "--silent", "--no-location", "--max-time", "20", "--proto", "=https",
                     "--output", os.devnull, "--write-out", "%{http_code}",
                     f"https://{self.dest['site']}/rest/api/3/project/{self.dest['key']}"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=25)
            except (OSError, subprocess.SubprocessError):
                raise DeliveryError("Could not establish Jira project visibility.") from None
            status = {b"401": 401, b"403": 403, b"404": 404}.get(probe.stdout)
        if status not in {401, 403, 404}:
            raise DeliveryError("Jira project is publicly readable or its visibility is unverified.")

    def jira_origin(self):
        """Verify the explicit origin/edition before accessing any Jira credential."""
        host = self.dest["site"]
        if self.jira_local:
            info = https(host, "rest/api/2/serverInfo", "GET")
        else:
            try:
                probe = subprocess.run(
                    ["curl", "--disable", "--noproxy", "*",
                     "--silent", "--no-location", "--max-time", "20", "--proto", "=https",
                     "--header", "Accept: application/json", "--write-out", "\n%{http_code}",
                     f"https://{host}/rest/api/2/serverInfo"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=25)
                raw, _, status = probe.stdout.rpartition(b"\n")
                if status != b"200" or len(raw) > MAX_RESPONSE:
                    raise ValueError
                info = json.loads(raw)
            except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
                raise DeliveryError("Could not verify Jira edition and origin. No credential was sent.") from None
        expected = ("Server", "DataCenter", "Data Center") if self.jira_local else ("Cloud",)
        canonical = "https://" + host
        if (not isinstance(info, dict) or info.get("deploymentType") not in expected
                or info.get("baseUrl") not in (canonical, canonical + "/")):
            raise DeliveryError("Could not verify Jira edition and origin. No credential was sent.")

    def check_configured(self):
        """Explicit read-only connectivity check; never infer a new host or switch transports."""
        if self.kind == "jira":
            self.jira_origin()
        self.check_project()

    def _verify_project_payload(self, project):
        if self.kind == "github":
            name = project.get("full_name")
            matches = (isinstance(name, str) and name.casefold() == self.dest["repo"].casefold()
                       and type(project.get("private")) is bool
                       and (not self.confidential or project["private"])
                       and project.get("has_issues") is True
                       and project.get("archived") is False)
        elif self.kind == "gitlab":
            visibility = project.get("visibility")
            name = project.get("path_with_namespace")
            matches = (isinstance(name, str) and name.casefold() == self.dest["repo"].casefold()
                       and visibility in ("public", "internal", "private")
                       and (not self.confidential or visibility == "private") and project.get("archived") is False
                       and project.get("issues_access_level") in ("private", "enabled"))
        else:
            matches = project.get("key") == self.dest["key"]
        if not matches:
            raise DeliveryError("Destination check failed. Check the exact project, visibility and issue settings.")
        self.project_id = integer_id(project.get("id"))

    def check_project(self):
        project = self.request("GET", self.project)
        self._verify_project_payload(project)

    def discover_ids(self, *, include_security_levels=True):
        """Read-only lookup of immutable project ID and Jira issue-type/security-level IDs."""
        if self.kind == "jira":
            self.jira_origin()
            if self.confidential:
                self.jira_visibility()
        project = self.request("GET", self.project)
        self._verify_project_payload(project)
        issue_type_ids = []
        security_level_ids = []
        if self.kind == "jira":
            raw_types = project.get("issueTypes")
            if isinstance(raw_types, list):
                issue_type_ids = sorted(
                    {integer_id(item["id"]) for item in raw_types if isinstance(item, dict) and item.get("id") is not None},
                    key=int,
                )
            if include_security_levels:
                raw_levels = self.request("GET", self.project + "/securitylevel").get("levels")
                if not isinstance(raw_levels, list):
                    raise DeliveryError("Could not read Jira project security levels.")
                security_level_ids = sorted(
                    {integer_id(item["id"]) for item in raw_levels if isinstance(item, dict) and item.get("id") is not None},
                    key=int,
                )
        return {
            "project_id": self.project_id,
            "issue_type_ids": issue_type_ids,
            "security_level_ids": security_level_ids,
        }

    def preflight(self):
        self.check_delivery_level()
        if self.kind == "jira":
            if not self.dest.get("issue_type_id"):
                raise DeliveryError("Configure the Jira project's issue type ID before enabling writes.")
            if self.confidential:
                level = self.dest.get("security_level_id")
                if not level:
                    raise DeliveryError("Configure and approve the Jira project's restricted issue security level first.")
                expected_level = integer_id(level)
            self.jira_origin()
            if self.confidential:
                self.jira_visibility()
        self.check_project()
        if self.kind == "jira" and self.confidential:
            levels = self.request("GET", self.project + "/securitylevel").get("levels")
            if not isinstance(levels, list) or not any(
                    isinstance(item, dict) and _same_integer_id(item.get("id"), expected_level) for item in levels):
                raise DeliveryError("Could not verify the approved Jira issue security level in the selected project.")
            if self.grouped:
                permissions = self.request("GET", "mypermissions?projectId=" + self.project_id
                                           + "&permissions=CREATE_ISSUES,SET_ISSUE_SECURITY").get("permissions")
                if not isinstance(permissions, dict) or any(
                    not isinstance(permissions.get(key), dict) or permissions[key].get("havePermission") is not True
                    for key in ("CREATE_ISSUES", "SET_ISSUE_SECURITY")
                ):
                    raise DeliveryError("Jira credentials cannot create issues with the approved security level.")

    def check_delivery_level(self):
        if self.kind in OPAQUE_PROVIDERS and self.dest.get("detail", "reference-only") != "reference-only":
            raise DeliveryError("Elevated GitLab and Jira detail is preview-only; project roles and audience are unverified.")

    def check_outbound(self, body, title=None):
        self.check_delivery_level()
        if self.kind in OPAQUE_PROVIDERS:
            match = OPAQUE_RECEIPT.fullmatch(body) if isinstance(body, str) else None
            if not match or (title is not None and title != opaque_title(match[1])):
                raise DeliveryError("GitLab and Jira delivery accepts only an opaque reference and receipt.")

    def issue_id(self, raw):
        if self.kind != "jira":
            return integer_id(raw)
        if not isinstance(raw, str) or not re.fullmatch(re.escape(self.dest["key"]) + r"-[1-9][0-9]{0,17}", raw):
            raise DeliveryError("Jira issue key is outside the configured project.")
        return raw

    def create(self, title, body, *, labels=(), assignees=()):
        if labels and (self.kind != "github" or not self.confidential):
            raise DeliveryError("Label writes are enabled only for private GitHub delivery.")
        checked_assn = checked_provider_assignees(self.kind, self.jira_local, assignees)
        if checked_assn and not self.confidential:
            raise DeliveryError("Assignee writes require confidential visibility.")
        self.check_outbound(body, title)
        if self.kind == "jira":
            fields = {
                "project": {"id": self.project_id}, "issuetype": {"id": self.dest["issue_type_id"]},
                "summary": title, "description": self.body_value(body)}
            if self.confidential:
                fields["security"] = {"id": self.dest["security_level_id"]}
            if checked_assn:
                fields["assignee"] = {"name" if self.jira_local else "accountId": checked_assn[0]}
            result = self.request("POST", "issue", {"fields": fields})
            return self.issue_id(result.get("key"))
        path = self.project if self.kind == "github" else "projects/" + self.project_id
        fields = {"title": title, ("body" if self.kind == "github" else "description"): body}
        if labels:
            fields["labels"] = list(labels)
        if self.kind == "gitlab":
            fields["confidential"] = self.confidential
            if checked_assn:
                fields["assignee_ids"] = [int(item) for item in checked_assn]
        elif checked_assn:
            fields["assignees"] = checked_assn
        result = self.request("POST", path + "/issues", fields)
        return self.issue_id(result.get("number" if self.kind == "github" else "iid"))

    def body_value(self, body):
        return adf(body) if self.kind == "jira" and not self.jira_local else body

    def issue_path(self, remote):
        remote = self.issue_id(remote)
        if self.kind == "jira":
            return "issue/" + remote
        path = self.project if self.kind == "github" else "projects/" + self.project_id
        return path + "/issues/" + remote

    def inspect(self, remote, marker):
        path = self.issue_path(remote)
        if self.kind == "jira":
            fields_query = "?fields=project,status,description" + (",security" if self.confidential else "")
            data = self.request("GET", path + fields_query)
            fields = data.get("fields") or {}
            category = ((fields.get("status") or {}).get("statusCategory") or {}).get("key")
            valid = (data.get("key") == remote and category in {"new", "indeterminate", "done"}
                     and _same_integer_id((fields.get("project") or {}).get("id"), self.project_id))
            if self.confidential:
                expected_level = integer_id(self.dest["security_level_id"])
                valid = valid and _same_integer_id((fields.get("security") or {}).get("id"), expected_level)
            body, closed = fields.get("description"), category == "done"
        elif self.kind == "gitlab":
            data = self.request("GET", path)
            valid = (integer_id(data.get("project_id")) == self.project_id and integer_id(data.get("iid")) == remote
                     and data.get("state") in {"closed", "opened"})
            if self.confidential:
                valid = valid and data.get("confidential") is True
            body, closed = data.get("description"), data.get("state") == "closed"
        else:
            data = self.request("GET", path)
            repository_url = data.get("repository_url")
            valid = ("pull_request" not in data and integer_id(data.get("number")) == remote
                     and data.get("state") in {"open", "closed"}
                     and isinstance(repository_url, str)
                     and repository_url.casefold() == ("https://api.github.com/" + self.project).casefold())
            body, closed = data.get("body"), data.get("state") == "closed"
        if not valid or marker not in lines(body):
            raise DeliveryError("Existing issue failed its scope or ownership check. No update sent.")
        return closed, lines(body)

    def comment(self, remote, body):
        self.check_outbound(body)
        path = self.issue_path(remote)
        suffix = {"github": "/comments", "gitlab": "/notes", "jira": "/comment"}[self.kind]
        result = self.request("POST", path + suffix, {"body": self.body_value(body)})
        comment_id = integer_id(result.get("id"))
        if not set(body.splitlines()) <= set(lines(result.get("body"))):
            raise DeliveryError("Comment receipt did not match the submitted observation.")
        return comment_id

    def confirm_comment(self, remote, comment_id, marker, revision, receipt):
        comment_id = integer_id(comment_id)
        path = self.issue_path(remote)
        if self.kind == "github":
            result = self.request("GET", self.project + "/issues/comments/" + comment_id)
            issue_url = result.get("issue_url")
            if not isinstance(issue_url, str) or issue_url.casefold() != ("https://api.github.com/" + path).casefold():
                raise DeliveryError("Comment belongs to another issue.")
        else:
            result = self.request("GET", path + ("/notes/" if self.kind == "gitlab" else "/comment/") + comment_id)
        required = {marker, receipt}
        if revision is not None:
            required.add(revision)
        if integer_id(result.get("id")) != comment_id or not required <= set(lines(result.get("body"))):
            raise DeliveryError("Comment does not match the pending observation.")
