"""Offline command-line entrypoint."""

import argparse
from datetime import UTC, datetime
import csv
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

from . import __version__
from .inputs import InputError, number, time
from .output import render
from .pages import Capture
from .triage import Policy, run


def positive_int(raw):
    try:
        value = int(raw)
        if value > 0:
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a positive integer")


def atomic_output(path, report, format_):
    if not path.parent.is_dir():
        raise InputError(f"output directory does not exist: {path.parent}")
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                prefix=f".{path.name}.", delete=False) as stream:
            temporary = Path(stream.name)
            render(report, format_, stream)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Turn local vulnerability reports into a patch queue.")
    parser.add_argument("--version", action="version", version=__version__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--findings", type=Path, action="append",
                        help="Inspector v2, Trivy v2 JSON, or Patch Raccoon v1; repeatable")
    source.add_argument("--findings-dir", type=Path, help="verified local Inspector page capture directory")
    source.add_argument("--demo", action="store_true", help="run synthetic examples from this checkout")
    parser.add_argument("--expect-total", type=int, help="expected distinct Inspector findings before filtering")
    parser.add_argument("--workloads", type=Path, help="local workload and ownership evidence JSON")
    parser.add_argument("--digest-map", type=Path, help="local ECR index/tag to child manifest map")
    parser.add_argument("--kev", type=Path, help="local CISA KEV JSON catalog")
    parser.add_argument("--epss", type=Path, help="local FIRST daily EPSS CSV or CSV.GZ")
    parser.add_argument("--coverage", type=Path, action="append", default=[],
                        help="complete Inspector list-coverage JSON; repeatable")
    parser.add_argument("--as-of", help="ISO timestamp with offset (default: current time in UTC)")
    parser.add_argument("--max-finding-age-hours", type=positive_int,
                        help="warn on old Inspector updates or old capture timestamps")
    parser.add_argument("--max-context-age-hours", type=positive_int, default=48)
    parser.add_argument("--max-runtime-age-hours", type=positive_int, default=48)
    parser.add_argument("--max-epss-age-days", type=positive_int, default=7)
    parser.add_argument("--high-epss", default="0.10", help="EPSS escalation threshold, 0–1")
    parser.add_argument("--top", type=positive_int, default=20, help="severity-baseline comparison size")
    parser.add_argument("--format", choices=("json", "text", "metrics-jsonl"),
                        help="detailed JSON (default), local text summary, or aggregate-only JSONL")
    parser.add_argument("--output", type=Path, help="write atomically to a local file; default: stdout")
    args = parser.parse_args(argv)
    if args.digest_map and not args.workloads:
        parser.error("--digest-map requires --workloads")
    if args.expect_total is not None and (args.expect_total < 0 or args.demo):
        parser.error("--expect-total requires Inspector input and a nonnegative count")
    if args.demo:
        if args.workloads or args.kev or args.epss or args.coverage or args.as_of:
            parser.error("--demo uses fixed synthetic inputs; do not mix it with external files or --as-of")
        demo = Path(__file__).resolve().parent.parent / "examples"
        args.findings = [demo / "inspector.json", demo / "portable.json"]
        args.workloads = demo / "workloads.json"
        args.kev = demo / "kev.json"
        args.epss = demo / "epss.csv"
        args.coverage = [demo / "coverage.json"]
    format_ = args.format or ("text" if args.demo else "json")
    try:
        if args.demo:
            args.as_of = (demo / "as-of.txt").read_text(encoding="ascii").strip()
        inputs = [*(args.findings or []), *args.coverage, args.workloads, args.kev, args.epss, args.digest_map]
        if args.findings_dir and args.output:
            output = args.output.resolve()
            if output.parent == args.findings_dir.resolve() and (
                output.name == "manifest.json" or output.match("page-*.json")
            ):
                raise InputError("output would overwrite a capture input")
        if args.output and args.output.resolve() in {p.resolve() for p in inputs if p}:
            raise InputError("output is also an input file")
        report = run(
            findings=Capture(args.findings_dir, args.expect_total) if args.findings_dir else args.findings,
            workloads=args.workloads, kev_path=args.kev, epss_path=args.epss,
            digest_map=args.digest_map, coverage=args.coverage, max_finding_age_hours=args.max_finding_age_hours,
            policy=Policy(
                as_of=time(args.as_of, "--as-of") if args.as_of else datetime.now(UTC),
                max_context_age_hours=args.max_context_age_hours,
                max_runtime_age_hours=args.max_runtime_age_hours,
                max_epss_age_days=args.max_epss_age_days,
                high_epss=number(args.high_epss, 0, 1, "--high-epss"),
                top=args.top,
            ),
        )
        if args.expect_total is not None and not args.findings_dir:
            if set(report["sources"]["finding_files"]) != {"inspector"}:
                raise InputError("--expect-total requires Inspector findings only")
            diagnostics = report["diagnostics"]
            distinct = diagnostics.get("input_findings", 0) - diagnostics.get("duplicate_finding_rows", 0)
            if distinct != args.expect_total:
                raise InputError(f"distinct finding count {distinct} differs from expected {args.expect_total}")
        warnings = report["diagnostics"].get("finding_freshness_warnings", [])
        if warnings:
            print("patchqueue: finding freshness warning: " + ", ".join(warnings), file=sys.stderr)
        if args.output:
            atomic_output(args.output, report, format_)
        else:
            render(report, format_, sys.stdout)
    except BrokenPipeError:
        return 1
    except (ValueError, OSError, EOFError, csv.Error) as exc:
        if format_ == "metrics-jsonl":
            parser.exit(2, "patchqueue: run failed; rerun locally with --format text for details.\n")
        parser.exit(2, f"patchqueue: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
