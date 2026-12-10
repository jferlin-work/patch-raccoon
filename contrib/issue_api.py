"""Issue-only transports. Use the operator's existing clients; discard their diagnostics."""

import json
import os
from pathlib import Path
import stat
import re
import subprocess
from urllib.parse import quote


class DeliveryError(Exception):
    """A fixed diagnostic suitable for a private runner log."""


def integer_id(value):
    if type(value) not in (int, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", str(value)):
        raise DeliveryError("Invalid issue or project identifier.")
    return str(value)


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
    def __init__(self, dest):
        self.dest = dest
        self.kind = dest["type"]
        if self.kind == "github":
            self.project = "repos/" + dest["repo"]
        elif self.kind == "gitlab":
            self.project = "projects/" + quote(dest["repo"], safe="")
        else:
            self.project = "project/" + dest["key"]

    def request(self, method, path, payload=None):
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
            argv = ["curl", "--disable", "--netrc-file", str(credential), "--silent", "--fail", "--no-location", "--max-time", "20",
                    "--proto", "=https", "--request", method, "--header", "Accept: application/json",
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
            result = json.loads(proc.stdout)
            if not isinstance(result, dict):
                raise DeliveryError("Unrecognized provider response.")
            return result
        except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
            raise DeliveryError("Request failed or returned an unreadable receipt. Check the approved client and scope.") from None

    def preflight(self):
        if self.kind == "jira":
            if not self.dest.get("issue_type_id"):
                raise DeliveryError("Configure the Jira project's issue type ID before enabling writes.")
            # A named project can still allow anonymous browsing. Establish that this route denies it.
            try:
                probe = subprocess.run(
                    ["curl", "--disable", "--silent", "--no-location", "--max-time", "20", "--proto", "=https",
                     "--output", os.devnull, "--write-out", "%{http_code}",
                     f"https://{self.dest['site']}/rest/api/3/project/{self.dest['key']}"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=25)
            except (OSError, subprocess.SubprocessError):
                raise DeliveryError("Could not establish Jira project visibility.") from None
            if probe.stdout not in {b"401", b"403", b"404"}:
                raise DeliveryError("Jira project is publicly readable or its visibility is unverified.")
        project = self.request("GET", self.project)
        if self.kind == "github":
            matches = (project.get("full_name", "").casefold() == self.dest["repo"].casefold()
                       and project.get("private") is True and project.get("has_issues") is True
                       and project.get("archived") is False)
        elif self.kind == "gitlab":
            matches = (project.get("path_with_namespace", "").casefold() == self.dest["repo"].casefold()
                       and project.get("visibility") == "private" and project.get("archived") is False
                       and project.get("issues_access_level") in {"private", "enabled"})
        else:
            matches = project.get("key") == self.dest["key"] and bool(self.dest.get("issue_type_id"))
        if not matches:
            raise DeliveryError("Destination check failed. Check the exact private project, issue settings or Jira type ID.")
        self.project_id = integer_id(project.get("id"))

    def issue_id(self, raw):
        if self.kind != "jira":
            return integer_id(raw)
        if not isinstance(raw, str) or not re.fullmatch(re.escape(self.dest["key"]) + r"-[1-9][0-9]{0,17}", raw):
            raise DeliveryError("Jira issue key is outside the configured project.")
        return raw

    def create(self, title, body):
        if self.kind == "jira":
            result = self.request("POST", "issue", {"fields": {
                "project": {"id": self.project_id}, "issuetype": {"id": self.dest["issue_type_id"]},
                "summary": title, "description": adf(body)}})
            return self.issue_id(result.get("key"))
        path = self.project if self.kind == "github" else "projects/" + self.project_id
        result = self.request("POST", path + "/issues",
                              {"title": title, ("body" if self.kind == "github" else "description"): body})
        return self.issue_id(result.get("number" if self.kind == "github" else "iid"))

    def issue_path(self, remote):
        remote = self.issue_id(remote)
        if self.kind == "jira":
            return "issue/" + remote
        path = self.project if self.kind == "github" else "projects/" + self.project_id
        return path + "/issues/" + remote

    def inspect(self, remote, marker):
        path = self.issue_path(remote)
        if self.kind == "jira":
            data = self.request("GET", path + "?fields=project,status,description")
            fields = data.get("fields") or {}
            category = ((fields.get("status") or {}).get("statusCategory") or {}).get("key")
            valid = (data.get("key") == remote and category in {"new", "indeterminate", "done"}
                     and (fields.get("project") or {}).get("id") == self.project_id)
            body, closed = fields.get("description"), category == "done"
        elif self.kind == "gitlab":
            data = self.request("GET", path)
            valid = (integer_id(data.get("project_id")) == self.project_id and integer_id(data.get("iid")) == remote
                     and data.get("state") in {"closed", "opened"})
            body, closed = data.get("description"), data.get("state") == "closed"
        else:
            data = self.request("GET", path)
            valid = ("pull_request" not in data and integer_id(data.get("number")) == remote
                     and data.get("state") in {"open", "closed"} and data.get("repository_url", "").casefold()
                     == ("https://api.github.com/" + self.project).casefold())
            body, closed = data.get("body"), data.get("state") == "closed"
        if not valid or marker not in lines(body):
            raise DeliveryError("Existing issue failed its scope or ownership check. No update sent.")
        return closed, lines(body)

    def comment(self, remote, body):
        path = self.issue_path(remote)
        suffix = {"github": "/comments", "gitlab": "/notes", "jira": "/comment"}[self.kind]
        result = self.request("POST", path + suffix, {"body": adf(body) if self.kind == "jira" else body})
        integer_id(result.get("id"))
        if not set(body.splitlines()) <= set(lines(result.get("body"))):
            raise DeliveryError("Comment receipt did not match the submitted observation.")

    def confirm_comment(self, remote, comment_id, marker, revision, receipt):
        comment_id = integer_id(comment_id)
        path = self.issue_path(remote)
        if self.kind == "github":
            result = self.request("GET", self.project + "/issues/comments/" + comment_id)
            if result.get("issue_url", "").casefold() != ("https://api.github.com/" + path).casefold():
                raise DeliveryError("Comment belongs to another issue.")
        else:
            result = self.request("GET", path + ("/notes/" if self.kind == "gitlab" else "/comment/") + comment_id)
        if integer_id(result.get("id")) != comment_id or not {marker, revision, receipt} <= set(lines(result.get("body"))):
            raise DeliveryError("Comment does not match the pending observation.")
