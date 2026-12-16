"""Build a private impact rollup from a local verified Inspector capture index."""

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from .capture_index import save_report
from patchqueue import Policy, diagnose
from patchqueue.capture_index import verify_index
from patchqueue.fleet import GROUPS, MAX_PROJECTED_ROWS, ProjectionLimit, report_projection, summarize_verified_index
from patchqueue.pages import CaptureLimitError
from patchqueue.inputs import ACCOUNT_ID, AWS_REGION, InputError, MAX_JSON_BYTES, read_json, time

CONTEXT = "patch-raccoon/fleet-context/v1"
DIRECT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}[.]json\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def context_scopes(path):
    if path is None:
        return {}
    if path.is_symlink():
        raise InputError("fleet context must be a local regular file")
    document = read_json(path)
    if (set(document) != {"format", "scopes"} or document["format"] != CONTEXT
            or not isinstance(document["scopes"], list) or len(document["scopes"]) > 128):
        raise InputError("invalid fleet context shape")
    output = {}
    for entry in document["scopes"]:
        if (not isinstance(entry, dict) or not {"account", "region"} <= entry.keys()
                or entry.keys() - {"account", "region", "workloads", "digest_map", "team_by_owner"}):
            raise InputError("invalid fleet context scope")
        account, region = entry["account"], entry["region"]
        if (not isinstance(account, str) or not ACCOUNT_ID.fullmatch(account)
                or not isinstance(region, str) or not AWS_REGION.fullmatch(region)
                or (account, region) in output):
            raise InputError("invalid or repeated fleet context identity")
        teams = entry.get("team_by_owner", {})
        if (not isinstance(teams, dict) or len(teams) > 512
                or any(not isinstance(v, str) or not 1 <= len(k) <= 120 or not 1 <= len(v) <= 120
                       or not k.isprintable() or not v.isprintable() for k, v in teams.items())):
            raise InputError("invalid reviewed team map")
        if "digest_map" in entry and "workloads" not in entry:
            raise InputError("a digest map requires workloads")
        snapshots = {}
        for name in ("workloads", "digest_map"):
            if name not in entry:
                continue
            ref = entry[name]
            if (not isinstance(ref, dict) or set(ref) != {"file", "sha256"}
                    or not isinstance(ref["file"], str) or not DIRECT_NAME.fullmatch(ref["file"])
                    or not isinstance(ref["sha256"], str) or not SHA256.fullmatch(ref["sha256"])):
                raise InputError("fleet context references need a direct filename and exact SHA-256")
            source = path.parent / ref["file"]
            if source.is_symlink():
                raise InputError("fleet context references cannot be symlinks")
            snapshots[name] = source, ref["sha256"]
        output[account, region] = snapshots, teams
    return output


def capture_view(account, region, findings, ctx, as_of, kev=None, *, row_limit=MAX_PROJECTED_ROWS):
    snapshots, teams = ctx.get((account, region), ({}, {}))
    with TemporaryDirectory(prefix="raccoon-fleet-") as tmp:
        folder = Path(tmp)
        # All bounded chunks come from the same verified iterator and are
        # diagnosed together after it has validated its terminal page.
        size_limit = MAX_JSON_BYTES - 64
        paths = []
        stream = None
        size = 0
        try:
            for record in findings:
                data = json.dumps(record, separators=(",", ":"), ensure_ascii=False,
                                  allow_nan=False).encode("utf-8")
                if len(data) + 1 > size_limit:
                    raise InputError("an individual finding exceeds the offline projection limit")
                if stream is None or size + len(data) + 1 > size_limit:
                    if stream is not None:
                        stream.write(b"]}")
                        stream.close()
                    destination = folder / f"findings-{len(paths)}.json"
                    paths.append(destination)
                    stream = destination.open("wb")
                    stream.write(b'{"findings":[')
                    size = 0
                stream.write((b"," if size else b"") + data)
                size += len(data) + 1
            if stream is not None:
                stream.write(b"]}")
        finally:
            if stream is not None:
                stream.close()
        if not paths:
            destination = folder / "findings-0.json"
            destination.write_bytes(b'{"findings":[]}')
            paths.append(destination)
        options = {}
        if kev is not None:
            catalog = folder / "kev.json"
            catalog.write_text(kev, encoding="utf-8")
            options["kev"] = catalog
        for key, (original, sha) in snapshots.items():
            dest = folder / f"{key}.json"
            document = read_json(original, expected_sha256=sha)
            members = document.get("workloads" if key == "workloads" else "images")
            if not isinstance(members, list) or any(
                not isinstance(member, dict) or (member.get("account"), member.get("region")) != (account, region)
                for member in members
            ):
                raise InputError("fleet context rows do not match the exact requested scope")
            dest.write_text(json.dumps(document, allow_nan=False), encoding="utf-8")
            options[key] = dest
        report = diagnose(paths, policy=Policy(as_of), **options)
        return report_projection(report, account, region, team_by_owner=teams, row_limit=row_limit)


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, allow_abbrev=False)
    parser.add_argument("--index", required=True, type=Path, help="private native capture index")
    parser.add_argument("--output", required=True, type=Path, help="new owner-only JSON report")
    parser.add_argument("--context", type=Path, help="optional pinned workload context and reviewed owner-team map")
    parser.add_argument("--group-by", choices=sorted(GROUPS), default="account")
    parser.add_argument("--kev", type=Path, help="optional supported offline KEV catalog")
    parser.add_argument("--kev-sha256", help="required SHA-256 when --kev is supplied")
    parser.add_argument("--as-of", help="ISO timestamp with an offset; default current UTC")
    parser.add_argument("--max-age-hours", type=int, default=48)
    args = parser.parse_args(argv)
    try:
        if os.path.lexists(args.output) or not args.output.parent.is_dir():
            raise InputError("fleet report path already exists or parent directory is missing")
        as_of = time(args.as_of, "--as-of") if args.as_of else datetime.now(UTC)
        context = context_scopes(args.context)
        kev = None
        if args.kev is not None or args.kev_sha256 is not None:
            if args.kev is None or not args.kev_sha256 or not SHA256.fullmatch(args.kev_sha256) or args.kev.is_symlink():
                raise InputError("the offline KEV catalog requires its reviewed SHA-256")
            kev = json.dumps(read_json(args.kev, expected_sha256=args.kev_sha256), allow_nan=False)
        remaining = MAX_PROJECTED_ROWS

        def project(account, region, findings):
            nonlocal remaining
            try:
                result = capture_view(account, region, findings, context, as_of, kev, row_limit=remaining)
            except ProjectionLimit as exc:
                raise CaptureLimitError("fleet join exceeds the remaining projected evidence budget") from exc
            remaining -= len(result)
            return result

        verified = verify_index(args.index, as_of=as_of, max_age_hours=args.max_age_hours, project_scope=project)
        allowed = {(scope["account"], scope["region"]) for scope in verified["scopes"]}
        if context.keys() - allowed:
            raise InputError("context entries were not in the explicitly requested scope")
        report = summarize_verified_index(verified, args.group_by)
        save_report(args.output, report)
    except (InputError, OSError, ValueError):
        print("Could not build the private fleet rollup. Check input receipts, context and output path.",
              file=sys.stderr)
        return 2
    if not report["all_requested_scopes_complete"]:
        print("Some requested scopes are unverified; counts describe verified scopes only.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
