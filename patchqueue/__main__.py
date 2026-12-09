"""Offline command-line entrypoint."""

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

from . import __version__
from .inputs import InputError, number, time
from .triage import Policy, run


def positive_int(raw):
    try:
        value = int(raw)
        if value > 0:
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a positive integer")


def atomic_json(path, report):
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                prefix=f".{path.name}.", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Turn local Inspector v2 exports into a patch queue.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--findings", type=Path, action="append", required=True,
                        help="complete Inspector list-findings JSON per region or snapshot; repeatable")
    parser.add_argument("--workloads", type=Path, help="local workload and ownership evidence JSON")
    parser.add_argument("--kev", type=Path, help="local CISA KEV JSON catalog")
    parser.add_argument("--epss", type=Path, help="local FIRST daily EPSS CSV or CSV.GZ")
    parser.add_argument("--coverage", type=Path, action="append", default=[],
                        help="complete Inspector list-coverage JSON; repeatable")
    parser.add_argument("--as-of", help="ISO timestamp with offset (default: current time in UTC)")
    parser.add_argument("--max-context-age-hours", type=positive_int, default=48)
    parser.add_argument("--max-runtime-age-hours", type=positive_int, default=48)
    parser.add_argument("--max-epss-age-days", type=positive_int, default=7)
    parser.add_argument("--high-epss", default="0.10", help="EPSS escalation threshold, 0–1")
    parser.add_argument("--top", type=positive_int, default=20, help="severity-baseline comparison size")
    parser.add_argument("--output", type=Path, help="write JSON atomically; default: stdout")
    args = parser.parse_args(argv)
    try:
        inputs = [*args.findings, *args.coverage, args.workloads, args.kev, args.epss]
        if args.output and args.output.resolve() in {p.resolve() for p in inputs if p}:
            raise InputError("output is also an input file")
        report = run(
            findings=args.findings, workloads=args.workloads, kev_path=args.kev, epss_path=args.epss,
            coverage=args.coverage,
            policy=Policy(
                as_of=time(args.as_of, "--as-of") if args.as_of else datetime.now(UTC),
                max_context_age_hours=args.max_context_age_hours,
                max_runtime_age_hours=args.max_runtime_age_hours,
                max_epss_age_days=args.max_epss_age_days,
                high_epss=number(args.high_epss, 0, 1, "--high-epss"),
                top=args.top,
            ),
        )
        if args.output:
            atomic_json(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, allow_nan=False)
            sys.stdout.write("\n")
    except BrokenPipeError:
        return 1
    except (ValueError, OSError) as exc:
        parser.exit(2, f"patchqueue: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
