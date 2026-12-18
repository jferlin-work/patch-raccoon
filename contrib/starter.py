"""Start with a fictional demo, a local file, or an Inspector collection plan."""

import sys
import argparse
from contextlib import redirect_stderr
import os
from pathlib import Path

from .private_files import staged_run
from patchqueue.inputs import ACCOUNT_ID, AWS_REGION, InputError


def write_brief(source, output, workloads):
    from patchqueue.__main__ import main as rank

    command = [*source, *(["--workloads", str(workloads)] if workloads is not None else []),
               "--format", "brief", "--output", str(output)]
    # Native validation can name the source finding. Keep onboarding errors safe for terminal logs.
    with open(os.devnull, "w") as sink, redirect_stderr(sink):
        try:
            return rank(command)
        except SystemExit as exc:
            if exc.code != 2:
                raise
    raise InputError("Could not rank the input. Supply complete Inspector list-findings, Trivy v2 JSON, "
                     "or patch-raccoon/v1 JSON. Check any workload inventory against docs/inputs.md. "
                     "For private diagnostics see docs/collection.md#start-from-a-checkout.")


def main(argv=None, *, prog=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["connect"]:
        from .connections import main as connect
        return connect(argv[1:])
    if argv[:1] == ["tickets"]:
        from .tickets import main as tickets
        return tickets(argv[1:])
    if argv[:1] == ["run"]:
        from .connections import run_saved
        return run_saved(argv[1:])
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="source")
    modes.add_parser("tickets", help="preview or explicitly sync issue observations")
    modes.add_parser("connect", help="set up a findings source and your choice of issue destinations")
    modes.add_parser("run", help="prepare work from a saved setup")
    local = modes.add_parser("local", help="read a local Inspector, Trivy or portable JSON file", allow_abbrev=False)
    local.add_argument("findings", type=Path)
    aws = modes.add_parser("aws", help="preview single-account Inspector collection", allow_abbrev=False)
    aws.add_argument("--profile", help="existing read-only AWS CLI v2 SSO role profile")
    aws.add_argument("--region", help="one Inspector region")
    aws.add_argument("--account", help="one 12-digit target AWS account ID")
    aws.add_argument("--expect-total", type=int, help="independent same-scope distinct finding count")
    aws.add_argument("--run", action="store_true", help="explicitly collect and verify before ranking")
    for mode in (local, aws):
        mode.add_argument("--workloads", type=Path, help="optional local deployment inventory JSON")
        mode.add_argument("--package-graph", type=Path, help="optional private image dependency graph receipts")
    args = parser.parse_args(argv)
    if args.source is None:
        from patchqueue.__main__ import main as rank
        return rank(["--demo", "--top", "2"])
    if args.source == "aws":
        if not args.run:
            print("Plan only. No AWS calls or run output.\n"
                  "Count distinct ACTIVE package findings across all severities and resources for one account "
                  "and region, using an identity with equivalent scope and visibility. See docs/collection.md.\n"
                  "Once you have the independent count, run:\n"
                  f"{prog or 'python3 start.py'} aws --run --profile NAME --region REGION --account ACCOUNT --expect-total N")
            return 0
        if not (args.profile and args.profile.strip() and not args.profile.startswith("-")
                and AWS_REGION.fullmatch(args.region or "")
                and ACCOUNT_ID.fullmatch(args.account or "")):
            aws.error("--run requires an explicit --profile, --region and one 12-digit --account")
        if args.expect_total is None or args.expect_total < 0:
            aws.error("--run requires --expect-total from an independent count for the same scope (zero is valid)")
    if args.source == "local" and not args.findings.is_file():
        local.error("supply a local findings JSON file. For a verified capture directory, use patch-raccoon rank --findings-dir.")
    if args.package_graph is not None and not args.package_graph.is_file():
        parser.error("Package graph receipt file missing. Supply a local receipt file or omit --package-graph.")
    if args.workloads is not None and not args.workloads.is_file():
        parser.error("workload inventory file missing. Supply a local JSON file or omit --workloads.")

    # Stage both the verified capture and the brief. A failed rank must leave neither published.
    from .collect_inspector import CollectionError, collect_selected
    try:
        with staged_run() as (run, destination):
            if args.source == "aws":
                collect_selected(run / "capture", args.profile, args.region, args.account, args.expect_total)
                source = ["--findings-dir", str(run / "capture"), "--expect-total", str(args.expect_total)]
            else:
                source = ["--findings", str(args.findings)]
            if args.package_graph:
                source.extend(["--package-graph", str(args.package_graph)])
            rc = write_brief(source, run / "brief.txt", args.workloads)
            if rc:
                raise InputError("Could not finish the report.")
    except CollectionError as exc:
        from patchqueue.__main__ import error_detail
        print(f"Collection failed. {error_detail(exc)}", file=sys.stderr)
        return 2
    except InputError as exc:
        from patchqueue.__main__ import error_detail
        print(error_detail(exc), file=sys.stderr)
        return 2
    except OSError:
        print("Could not write the private run. Check local directory permissions and free space.", file=sys.stderr)
        return 2
    print(f"Read your private report at {destination / 'brief.txt'}")
    if args.workloads is None:
        if args.source == "aws":
            print("Workload inventory omitted. Check deployment later using the saved capture offline:\n"
                  f"{'patch-raccoon rank' if prog else 'python3 -m patchqueue'} --findings-dir {destination / 'capture'} --workloads PATH "
                  f"--format brief --output {destination / 'workload-brief.txt'}")
        else:
            print("Workload inventory omitted. To check deployment, rerun with --workloads PATH.")
    return 0
