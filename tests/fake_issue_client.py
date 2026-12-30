"""Disposable gh/glab/curl stand-in for test_tickets. Never opens a network connection."""

import json
import os
from pathlib import Path
import sys

client = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ["FAKE_REMOTE"])
state_file = root / (client + ".json")
state = json.loads(state_file.read_text()) if state_file.exists() else {"issues": {}, "comments": {}}
fault_path = root / "fault"
fault = fault_path.read_text() if fault_path.exists() else ""
assert client in {"gh", "glab", "curl"}
if client == "curl":
    url = next(x for x in args if x.startswith("https://"))
    if url == "https://example.atlassian.net/rest/api/2/serverInfo":
        assert "--netrc-file" not in args and args[0] == "--disable" and "--no-location" in args
        info = {"deploymentType": "Cloud", "baseUrl": "https://example.atlassian.net",
                "serverTitle": "private-server-diagnostic"}
        if fault == "curl-other-origin":
            info["baseUrl"] = "https://other.invalid"
        with (root / "calls").open("a") as stream:
            print(json.dumps([client, "GET", "anonymous-serverInfo", None]), file=stream)
        print(json.dumps(info))
        sys.stdout.write("200")
        sys.exit(0)
    assert url.startswith("https://example.atlassian.net/rest/api/3/")
    path = url.split("/rest/api/3/")[1]
    if "--write-out" in args and "--netrc-file" not in args:
        assert args[0] == "--disable" and "--noproxy" in args and "--no-location" in args
        sys.stdout.write("200" if fault == "curl-public" else "404")
        sys.exit(0)
    assert args[0] == "--disable" and "--noproxy" in args and "--netrc-file" in args and "--no-location" in args
    assert Path(args[args.index("--netrc-file")+1]).name == "example.atlassian.net.netrc"
    method = args[args.index("--request")+1]
else:
    assert args[:3] == ["api", "--hostname", "github.com" if client == "gh" else "gitlab.com"]
    if client == "glab":
        assert os.environ["GITLAB_API_HOST"] == "gitlab.com" and os.environ["GLAB_API_PROTOCOL"] == "https"
    method = args[args.index("--method")+1]
    path = args[args.index("--method")+2]
assert method in {"GET", "POST"}
payload = json.load(sys.stdin) if method == "POST" else None
with (root / "calls").open("a") as stream:
    print(json.dumps([client, method, path, payload]), file=stream)
if fault == client+"-denied":
    sys.exit("fictional-private-provider-message")
key = "DEMO-1" if client == "curl" else "1"
collection = {"gh": "repos/sample-org/review/issues", "glab": "projects/101/issues", "curl": "issue"}[client]
issue_path = collection + "/" + key
project_path = {"gh": "repos/sample-org/review", "glab": "projects/sample%2Ftools%2Freview", "curl":"project/DEMO"}[client]
notes = {"gh": "/comments", "glab": "/notes", "curl": "/comment"}[client]
if path == project_path and method == "GET":
    result = {"id": "101", "key":"DEMO", "full_name":"sample-org/review",
              "path_with_namespace":"sample/tools/review", "archived":False,
              "visibility":"private", "private":True, "has_issues":True, "issues_access_level":"enabled",
              "issueTypes": [{"id": "10001", "name": "Task"}]}
    if fault == client+"-public":
        result.update(visibility="public", private=False)
elif client == "curl" and path == project_path + "/securitylevel" and method == "GET":
    result = {"levels": [{"id": "10021"}]}
elif path == collection and method == "POST":
    assert not state["issues"], "duplicate issue created"
    if client == "curl":
        assert payload["fields"]["project"] == {"id":"101"} and payload["fields"]["issuetype"] == {"id":"10001"}
        assert payload["fields"]["description"]["type"] == "doc"
        assert payload["fields"]["security"] == {"id": "10021"}
    if client == "glab":
        assert payload["confidential"] is True
    state["issues"][key] = payload
    result = {"key":key,"number":1,"iid":1}
elif path.split("?")[0] == issue_path and method == "GET":
    ticket = state["issues"][key]
    closed = fault == client+"-closed"
    result = dict(ticket, number=1, iid=1, key=key, project_id=101,
                  repository_url="https://api.github.com/repos/sample-org/review",
                  state="closed" if closed else ("opened" if client=="glab" else "open"))
    if "fields" in result:
        result["fields"] = dict(result["fields"],status={"statusCategory":{"key":"done" if closed else "new"}})
        if fault == "curl-downgrade":
            result["fields"].pop("security", None)
    if fault == "glab-downgrade":
        result["confidential"] = False
    if fault == "gh-pr":
        result["pull_request"] = {}
elif path == issue_path + notes and method == "POST":
    cid = str(len(state["comments"])+1)
    result = {"id":cid,"body":payload["body"]}
    state["comments"][cid] = result
elif method == "GET" and path.startswith((issue_path + notes + "/", "repos/sample-org/review/issues/comments/")):
    result = dict(state["comments"][path.rsplit("/", 1)[1]], issue_url="https://api.github.com/"+issue_path)
else:
    sys.exit("unexpected API operation")
if method == "POST":
    state_file.write_text(json.dumps(state))
    if fault == client+"-lost":
        sys.exit("simulated lost receipt")
print(json.dumps(result))
if client == "curl" and "--write-out" in args:
    sys.stdout.write("200")
