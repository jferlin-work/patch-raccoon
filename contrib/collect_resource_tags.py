"""Capture reviewed AWS resource tag evidence. Never rank or update cloud resources."""

import argparse
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from patchqueue.inputs import AWS_REGION, EC2, ECR, InputError, read_json, reject_nonfinite, unique_keys
from .collect_inspector import PROFILE

REPOSITORY = "AWS_ECR_REPOSITORY"
KINDS = (REPOSITORY, ECR, EC2)
SOURCES = {REPOSITORY: "ecr:ListTagsForResource", EC2: "ec2:DescribeInstances"}
SCOPE_SCHEMA = "patch-raccoon/aws-tag-scope/v1"
MANIFEST_SCHEMA = "patch-raccoon/resource-tags-manifest/v1"
RESOURCES_SCHEMA = "patch-raccoon/resource-tags/v1"
ACCOUNT = re.compile(r"[0-9]{12}")
REPO = re.compile(r"[a-z0-9]+(?:(?:\.|_|__|-+|/)[a-z0-9]+)*")
INSTANCE = re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
PRINCIPAL = re.compile(r"arn:(aws(?:-[a-z0-9-]+)?):(?:sts|iam)::([0-9]{12}):[^\s]+")
MAX_RESOURCES = 1_000
MAX_KEYS = 50
MAX_TAGS = 100
EC2_BATCH = 50
MAX_EC2_PAGES = 100
MAX_REQUESTS = 1_500
MAX_RESPONSE = 8 * 1024 * 1024
MAX_TIMEOUT = 900


class CaptureError(ValueError):
    """A message safe to print without scope, credentials, labels or provider output."""


class Unavailable(Exception):
    """A provider read failed or the request budget ended."""


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid tag capture arguments. See --help.\n")


def repository_name(value):
    return 2 <= len(value) <= 256 and REPO.fullmatch(value)


def review_scope(document):
    if (set(document) != {"schema", "account", "region", "tag_keys", "resources"}
            or document["schema"] != SCOPE_SCHEMA):
        raise CaptureError("Expected an explicit AWS tag scope document. See docs/resource-tags.md.")
    account, region = document["account"], document["region"]
    if (not isinstance(account, str) or not ACCOUNT.fullmatch(account)
            or not isinstance(region, str) or not AWS_REGION.fullmatch(region)):
        raise CaptureError("The scope must name one valid AWS account and region.")
    keys = document["tag_keys"]
    if (not isinstance(keys, list) or not 1 <= len(keys) <= MAX_KEYS
            or any(not isinstance(key, str) or not 1 <= len(key) <= 128 or not key.isprintable() for key in keys)
            or len(set(keys)) != len(keys)):
        raise CaptureError("Provide up to 50 distinct, printable tag keys; use exact case.")
    resources = document["resources"]
    if not isinstance(resources, list) or not 1 <= len(resources) <= MAX_RESOURCES:
        raise CaptureError("List 1 to 1,000 reviewed resource identities.")
    seen = set()
    for row in resources:
        if (not isinstance(row, dict) or set(row) != {"kind", "id"}
                or row["kind"] not in KINDS or not isinstance(row["id"], str)):
            raise CaptureError("Each resource must have only a supported kind and exact ID.")
        kind, identifier = row["kind"], row["id"]
        valid = repository_name(identifier) if kind == REPOSITORY else INSTANCE.fullmatch(identifier)
        if kind == ECR:
            repo, _, digest = identifier.partition("@")
            valid = repository_name(repo) and DIGEST.fullmatch(digest)
        if not valid or (kind, identifier) in seen:
            raise CaptureError("Resource IDs must be exact, valid and unique; wildcards are not allowed.")
        seen.add((kind, identifier))
    return account, region, set(keys), sorted(seen)


def selected_tags(rows, keys):
    if not isinstance(rows, list) or len(rows) > MAX_TAGS:
        raise CaptureError("Provider returned an invalid tag list. Capture discarded.")
    selected, seen = {}, set()
    for row in rows:
        key = row.get("Key") if isinstance(row, dict) else None
        value = row.get("Value") if isinstance(row, dict) else None
        if (not isinstance(key, str) or not 1 <= len(key) <= 128 or key in seen
                or not isinstance(value, str) or len(value) > 256):
            raise CaptureError("Provider returned malformed or duplicate tags. Capture discarded.")
        seen.add(key)
        if key in keys:
            selected[key] = value
    return selected


def api_request(working, profile, region, service, operation, data, timeout, runner):
    request = working / "request.json"
    request.write_text(json.dumps(data), encoding="utf-8")
    command = [
        "aws", service, operation, "--region", region, "--profile", profile,
        "--cli-input-json", f"file://{request}", "--output", "json",
        "--no-paginate", "--no-cli-pager", "--no-cli-auto-prompt",
    ]
    env = dict(os.environ, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
    try:
        with (working / "response.json").open("w+b") as response:
            runner(command, stdout=response, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                   check=True, timeout=timeout, env=env)
            response.seek(0)
            data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise CaptureError("A response exceeded the capture size limit. Capture discarded.")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise Unavailable from None
    except FileNotFoundError:
        raise CaptureError("AWS CLI v2 or the private capture parent is unavailable.") from None
    try:
        body = json.loads(data, object_pairs_hook=unique_keys, parse_constant=reject_nonfinite)
    except (ValueError, RecursionError):
        raise CaptureError("Provider returned an invalid response. Capture discarded.") from None
    if not isinstance(body, dict):
        raise CaptureError("Provider returned an invalid response. Capture discarded.")
    return body


def verify_identity(call, account):
    try:
        data = call("sts", "get-caller-identity", {})
    except Unavailable:
        raise CaptureError("AWS identity verification failed. Check the named profile before retrying.") from None
    arn = data.get("Arn")
    parsed = PRINCIPAL.fullmatch(arn) if isinstance(arn, str) else None
    if data.get("Account") != account or not parsed or parsed[2] != account:
        raise CaptureError("AWS profile identity did not match the reviewed account. No resource reads performed.")
    return parsed[1]


def instance_tags(call, account, identifiers, keys):
    query = {"Filters": [{"Name": "instance-id", "Values": identifiers}], "MaxResults": EC2_BATCH}
    allowed = set(identifiers)
    records, tokens = {}, set()
    for _ in range(MAX_EC2_PAGES):
        page = call("ec2", "describe-instances", query)
        reservations = page.get("Reservations")
        if not isinstance(reservations, list) or len(reservations) > EC2_BATCH:
            raise CaptureError("Provider returned an invalid EC2 page. Capture discarded.")
        for entry in reservations:
            if not isinstance(entry, dict) or entry.get("OwnerId") != account:
                raise CaptureError("EC2 response was outside the reviewed account. Capture discarded.")
            instances = entry.get("Instances")
            if not isinstance(instances, list) or len(instances) > EC2_BATCH:
                raise CaptureError("Provider returned an invalid EC2 page. Capture discarded.")
            for instance in instances:
                identifier = instance.get("InstanceId") if isinstance(instance, dict) else None
                if not isinstance(identifier, str) or identifier not in allowed or identifier in records:
                    raise CaptureError("EC2 response had an unexpected or duplicate instance. Capture discarded.")
                records[identifier] = selected_tags(instance.get("Tags", []), keys)
        token = page.get("NextToken")
        if token is None:
            return records
        if not isinstance(token, str) or not 1 <= len(token) <= 4096 or not token.strip() or token in tokens:
            raise CaptureError("Invalid or repeated EC2 continuation. Capture discarded.")
        tokens.add(token)
        query["NextToken"] = token
    raise Unavailable


def collect_records(call, account, region, resources, keys):
    requested = Counter(kind for kind, _ in resources)
    coverage = {kind: "not_requested" for kind in KINDS}
    if requested[ECR]:
        coverage[ECR] = "unsupported"
    records = {}
    if not requested.keys() & SOURCES.keys():
        return records, requested, coverage
    partition = verify_identity(call, account)
    if requested[REPOSITORY]:
        repositories = [name for kind, name in resources if kind == REPOSITORY]
        coverage[REPOSITORY] = "complete"
        for repository in repositories:
            arn = f"arn:{partition}:ecr:{region}:{account}:repository/{repository}"
            try:
                page = call("ecr", "list-tags-for-resource", {"resourceArn": arn})
            except Unavailable:
                coverage[REPOSITORY] = "partial"
                continue
            if page.get("nextToken") is not None or page.get("NextToken") is not None:
                raise CaptureError("An unexpected ECR continuation was returned. Capture discarded.")
            records[REPOSITORY, repository] = selected_tags(page.get("tags"), keys)
    if requested[EC2]:
        ids = [identifier for kind, identifier in resources if kind == EC2]
        coverage[EC2] = "complete"
        for start in range(0, len(ids), EC2_BATCH):
            batch = ids[start:start + EC2_BATCH]
            try:
                found = instance_tags(call, account, batch, keys)
            except Unavailable:
                coverage[EC2] = "partial"
                continue
            if len(found) != len(batch):
                coverage[EC2] = "partial"
            records.update({(EC2, identifier): tags for identifier, tags in found.items()})
    return records, requested, coverage


def private_bytes(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(data)


def document_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _scope_sha256(account, region, keys, resources):
    reviewed = {
        "schema": SCOPE_SCHEMA, "account": account, "region": region, "tag_keys": sorted(keys),
        "resources": [{"kind": kind, "id": identifier} for kind, identifier in sorted(resources)],
    }
    return sha256(document_bytes(reviewed)).hexdigest()


def reviewed_scope_sha256(document):
    """Return the same fingerprint from a separately reviewed scope, without AWS access."""
    return _scope_sha256(*review_scope(document))


def collect(destination, profile, scope, timeout=300, *, runner=subprocess.run):
    if not PROFILE.fullmatch(profile) or not 1 <= timeout <= MAX_TIMEOUT:
        raise CaptureError("Choose a valid named profile and a timeout of 1 to 900 seconds.")
    account, region, keys, resources = review_scope(scope)
    parent = destination.parent.resolve(strict=True)
    destination = parent / destination.name
    info = parent.stat()
    if not parent.is_dir() or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o022)):
        raise CaptureError("Use an existing output parent owned and writable only by you.")
    if os.path.lexists(destination):
        raise CaptureError("Choose a new capture directory; existing output was not changed.")

    with TemporaryDirectory(dir=parent, prefix=".resource-tags-") as temporary:
        working = Path(temporary)
        stage = working / "capture"
        stage.mkdir(mode=0o700)
        deadline = time.monotonic() + timeout
        observed_at = datetime.now(UTC).isoformat()
        remaining_requests = MAX_REQUESTS

        def call(service, operation, data):
            nonlocal remaining_requests
            remaining = deadline - time.monotonic()
            if remaining <= 0 or remaining_requests <= 0:
                raise Unavailable
            remaining_requests -= 1
            return api_request(working, profile, region, service, operation, data, remaining, runner)

        records, requested, coverage = collect_records(call, account, region, resources, keys)
        rows = [{"kind": kind, "id": identifier, "tags": tags}
                for (kind, identifier), tags in sorted(records.items())]
        payload = document_bytes({"schema": RESOURCES_SCHEMA, "resources": rows})
        complete = all(state in {"complete", "not_requested"} for state in coverage.values())
        manifest = {
            "schema": MANIFEST_SCHEMA, "account": account, "region": region, "observed_at": observed_at,
            "resources_sha256": sha256(payload).hexdigest(), "resource_count": len(rows), "complete": complete,
            "coverage": coverage, "requested": {kind: requested[kind] for kind in KINDS},
            "tag_keys": sorted(keys),
            "scope_sha256": _scope_sha256(account, region, keys, resources),
            "sources": {kind: source for kind, source in SOURCES.items() if requested[kind]},
        }
        private_bytes(stage / "resources.json", payload)
        private_bytes(stage / "manifest.json", document_bytes(manifest))
        if os.path.lexists(destination):
            raise CaptureError("Capture destination appeared during collection. Existing output preserved.")
        stage.rename(destination)
        return complete


def main(argv=None, *, prog=None):
    parser = SafeParser(prog=prog, description=__doc__, allow_abbrev=False)
    parser.add_argument("--scope", type=Path, required=True, help="private, reviewed JSON of exact resources and tag keys")
    parser.add_argument("--profile", required=True, help="named AWS CLI v2 profile for the reviewed account")
    parser.add_argument("--destination", type=Path, required=True, help="new directory under a private existing parent")
    parser.add_argument("--timeout-seconds", type=int, default=300, help="total request time budget (default: 300)")
    args = parser.parse_args(argv)
    try:
        complete = collect(args.destination, args.profile, read_json(args.scope), args.timeout_seconds)
    except CaptureError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (InputError, OSError, UnicodeError):
        print("Could not read the scope or save a private capture. Check the local inputs and permissions.",
              file=sys.stderr)
        return 2
    print("Tag capture saved." if complete else "Tag capture saved with incomplete coverage. Review the private manifest.")
    return 0 if complete else 3


if __name__ == "__main__":
    raise SystemExit(main())
