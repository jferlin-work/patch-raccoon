"""Fetch a private Inspector capture using the operator's AWS CLI v2 session."""

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from patchqueue.inputs import AWS_REGION, InputError, read_json, single_account_inspector_filters
from patchqueue.pages import FORMAT, Capture


MAX_PAGES = 10000
TIMEOUT_SECONDS = 3600
PROFILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


class CollectionError(Exception):
    """A safe message for the operator without service or finding data."""


single_account_filters = single_account_inspector_filters


def aws_cli_env():
    env = {key: value for key, value in os.environ.items()
           if key != "AWS_ENDPOINT_URL" and not key.startswith("AWS_ENDPOINT_URL_")}
    env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] = "true"
    return env


def fetch_page(region, request_path, page_path, timeout, profile=None):
    # Tokens and filters remain in a private file. Never relay AWS output to logs.
    command = [
        "aws", "inspector2", "list-findings", "--region", region,
        "--cli-input-json", f"file://{request_path}", "--no-paginate",
        "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt",
    ]
    if profile is not None:
        command.extend(["--profile", profile])
    with page_path.open("xb") as output:
        try:
            subprocess.run(command, stdout=output, stderr=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL, check=True, timeout=timeout, env=aws_cli_env())
        except subprocess.TimeoutExpired:
            raise CollectionError("AWS request exceeded the collection time budget. Snapshot discarded.") from None
        except FileNotFoundError:
            raise CollectionError("AWS CLI v2 is required on PATH.") from None
        except subprocess.CalledProcessError:
            if profile is not None:
                raise CollectionError("AWS request failed. Refresh the chosen session with aws sso login --profile NAME, "
                                      "then check the region and inspector2:ListFindings permission.") from None
            raise CollectionError("AWS request failed. Check the session, region, filters and read permission.") from None


def collect(destination, region, filters, expected, max_pages=MAX_PAGES, timeout_seconds=TIMEOUT_SECONDS, *, profile=None):
    if not isinstance(region, str) or not AWS_REGION.fullmatch(region):
        raise CollectionError("Choose a valid AWS region identifier.")
    if profile is not None and (not isinstance(profile, str) or not PROFILE.fullmatch(profile)):
        raise CollectionError("Choose a valid AWS CLI profile name.")
    if max_pages < 1 or timeout_seconds < 1:
        raise CollectionError("The page limit and request time budget must be positive.")
    started = time.monotonic()
    if expected < 0:
        raise CollectionError("The independent expected total must be zero or greater.")
    if os.path.lexists(destination):
        raise CollectionError("Choose a new snapshot directory. The destination already exists.")
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".inspector-") as temporary:
        working = Path(temporary).resolve()
        capture = working / "capture"
        capture.mkdir(mode=0o700)
        request_path = working / "request.json"
        request = {"maxResults": 100, "filterCriteria": filters}
        manifest = {
            "format": FORMAT, "region": region, "expectedTotal": expected,
            "filterCriteria": filters, "startedAt": datetime.now(UTC).isoformat(), "pages": [],
        }
        seen_tokens = set()
        request_hash = None
        finding_rows = 0
        while True:
            if len(manifest["pages"]) >= max_pages:
                raise CollectionError("Page limit reached before a terminal response. Snapshot discarded.")
            remaining = timeout_seconds - (time.monotonic() - started)
            if remaining <= 0:
                raise CollectionError("AWS request time budget exhausted. Snapshot discarded.")
            page_name = f"page-{len(manifest['pages']) + 1:06d}.json"
            path = capture / page_name
            request_path.write_text(json.dumps(request), encoding="utf-8")
            fetch_page(region, request_path, path, remaining, profile)
            page = read_json(path)
            batch = page.get("findings")
            if not isinstance(batch, list) or len(batch) > request["maxResults"]:
                raise CollectionError("Malformed service page. Snapshot discarded.")
            finding_rows += len(batch)
            if finding_rows > expected:
                raise CollectionError("More finding rows than the independent expected total. Retry the capture.")
            with path.open("rb") as payload:
                page_hash = hashlib.file_digest(payload, "sha256").hexdigest()
            manifest["pages"].append({
                "file": page_name, "sha256": page_hash, "requestTokenSha256": request_hash,
            })
            token = page.get("nextToken")
            if token is None:
                break
            if not isinstance(token, str) or not token.strip():
                raise CollectionError("Invalid continuation token. Snapshot discarded.")
            request_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            if request_hash in seen_tokens:
                raise CollectionError("Repeated continuation token. Retry the capture.")
            seen_tokens.add(request_hash)
            request["nextToken"] = token
        manifest["completedAt"] = datetime.now(UTC).isoformat()
        (capture / "manifest.json").write_text(json.dumps(manifest) + "\n", encoding="utf-8")
        # Consume every page. The reader verifies scope, continuity, unique IDs and final total.
        for _ in Capture(capture, expect_total=expected).pages():
            pass
        # Another writer may have published while the service requests were running.
        if os.path.lexists(destination):
            raise CollectionError("Destination appeared during collection. Existing snapshot preserved.")
        capture.rename(destination)


def require_sso_profile(profile):
    if not isinstance(profile, str) or not PROFILE.fullmatch(profile):
        raise CollectionError("Choose a valid AWS CLI profile name.")
    # Both current and legacy IAM Identity Center role profiles specify sso_role_name.
    # Ask the CLI for that setting only. Leave profile files and credentials with the CLI.
    try:
        result = subprocess.run(
            ["aws", "configure", "get", "sso_role_name", "--profile", profile],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10, check=False, env=aws_cli_env(),
        )
    except OSError:
        raise CollectionError("Install AWS CLI v2 and make the aws executable available on PATH.") from None
    except subprocess.TimeoutExpired:
        raise CollectionError("AWS CLI profile lookup timed out. Check the named SSO profile.") from None
    if result.returncode:
        raise CollectionError("Choose an existing AWS CLI v2 SSO role profile with read-only Inspector access.")


def collect_selected(destination, profile, region, account, expected):
    require_sso_profile(profile)
    try:
        collect(destination, region, single_account_filters(account), expected, profile=profile)
    except InputError:
        raise CollectionError("Capture verification failed. Check the selected scope and get a fresh "
                              "independent count before retrying. See docs/collection.md.") from None


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, allow_abbrev=False)
    parser.add_argument("--destination", required=True, type=Path, help="a new local directory under an existing parent")
    parser.add_argument("--region", required=True, help="Inspector region to query")
    parser.add_argument("--filters", required=True, type=Path, help="private JSON object in ListFindings filterCriteria shape")
    parser.add_argument("--expect-total", required=True, type=int, help="independent unique-finding count for the same scope")
    parser.add_argument("--profile", help="optional AWS CLI profile name")
    parser.add_argument("--max-pages", type=int, default=MAX_PAGES, help="maximum service pages (default: %(default)s)")
    parser.add_argument("--timeout-seconds", type=int, default=TIMEOUT_SECONDS, help="total time budget for AWS requests (default: %(default)s seconds)")
    args = parser.parse_args(argv)
    previous_mask = os.umask(0o077)
    try:
        collect(args.destination, args.region, read_json(args.filters), args.expect_total,
                args.max_pages, args.timeout_seconds, profile=args.profile)
    except CollectionError as exc:
        print(f"Collection failed. {exc}", file=sys.stderr)
        return 2
    except (InputError, UnicodeError):
        print("Collection failed. Check filter JSON, capture consistency and equivalent-scope expected total.", file=sys.stderr)
        return 2
    except OSError:
        print("Collection failed. Check the private destination parent, free space and permissions.", file=sys.stderr)
        return 2
    finally:
        os.umask(previous_mask)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
