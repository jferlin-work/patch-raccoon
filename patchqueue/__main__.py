"""Offline command-line entrypoint."""

import argparse
from datetime import UTC, datetime
import csv
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

from . import Capture, Policy, __version__, diagnose
from .age import parse_sla
from .gate import PRESET, run_gate
from .inputs import InputError, number, time, validate_output_parent
from .output import render, terminal


def error_detail(value):
    """Keep the start and reason of private diagnostics on one printable line."""
    text = str(value)
    if len(text) > 512:
        text = text[:252] + " ... " + text[-252:]
    return terminal(text, limit=None)


class QueueParser(argparse.ArgumentParser):
    def error(self, message):
        super().error(error_detail(message))


def positive_int(raw):
    try:
        value = int(raw)
        if value > 0:
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a positive integer")


def atomic_output(path, report, format_, route_filter=None):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise InputError(f"output must be a regular file path: {path}")
    if not path.parent.is_dir():
        raise InputError(f"output directory does not exist: {path.parent}")
    validate_output_parent(path)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=path.parent,
                                prefix=f".{path.name}.", delete=False) as stream:
            temporary = Path(stream.name)
            render(report, format_, stream, route_filter=route_filter)
        if path.is_symlink():
            raise InputError(f"output must be a regular file path: {path}")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def rank_parser(prog, routing):
    description = ("Write a private routing preview. Requires findings, --routing-policy and --output."
                   if routing else "Turn local vulnerability reports into a patch queue.")
    parser = QueueParser(prog=prog, description=description)
    parser.add_argument("--version", action="version", version=__version__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--findings", type=Path, action="append",
                        help="Inspector v2, Trivy v2 JSON, or Patch Raccoon v1; repeatable")
    source.add_argument("--findings-dir", type=Path, help="verified local Inspector page capture directory")
    source.add_argument("--demo", action="store_true", help="run the bundled synthetic examples")
    parser.add_argument("--suppression-review", type=Path, help="local reviewed Inspector suppression metadata")
    parser.add_argument("--previous", type=Path, help="compare a previous private Inspector capture queue")
    parser.add_argument("--expected-finding-drop", type=int,
                        help="explicit expected net drop in active findings (requires --previous and a verified capture)")
    parser.add_argument("--expect-total", type=int, help="expected distinct Inspector findings before filtering")
    parser.add_argument("--ecr-image-evidence", type=Path,
                        help="local ECR facts; private JSON, brief, text, Markdown or flat CSV only")
    parser.add_argument("--workloads", type=Path, help="local workload and ownership evidence JSON")
    parser.add_argument("--routing-policy", type=Path, help="local rules for a private routing preview")
    parser.add_argument("--resource-tags-dir", type=Path, help="verified private AWS resource tag receipt")
    parser.add_argument("--resource-tag-scope-sha256", help="independently reviewed resource tag roster SHA-256")
    parser.add_argument("--retirement-scope", type=Path, help="private reviewed ECR digest allowlist bound to the workload inventory")
    parser.add_argument("--package-graph", type=Path, help="local reviewed image and installed dependency graph receipts")
    parser.add_argument("--base-lineage", type=Path, help="local immutable ECR image-layer to base build bindings")
    parser.add_argument("--digest-map", type=Path, help="local ECR index/tag to child manifest map")
    parser.add_argument("--kev", type=Path, help="local CISA KEV JSON catalog")
    parser.add_argument("--epss", type=Path, help="local FIRST daily EPSS CSV or CSV.GZ")
    parser.add_argument("--coverage", type=Path, action="append", default=[],
                        help="complete Inspector list-coverage JSON; repeatable")
    parser.add_argument("--as-of", help="ISO timestamp with offset (default: current time in UTC)")
    parser.add_argument("--sla", metavar="SEVERITY=DAYS,...",
                        help="report findings past elapsed-day limits, e.g. critical=15,high=30")
    parser.add_argument("--observation-history", type=Path,
                        help="private local observation history JSON (read-only during rank)")
    parser.add_argument("--observation-scope",
                        help="expected scope label pinned in --observation-history")
    parser.add_argument("--max-finding-age-hours", type=positive_int,
                        help="warn on old Inspector updates or old capture timestamps")
    parser.add_argument("--max-context-age-hours", type=positive_int, default=48)
    parser.add_argument("--max-runtime-age-hours", type=positive_int, default=48)
    parser.add_argument("--max-epss-age-days", type=positive_int, default=7)
    parser.add_argument("--high-epss", default="0.10", help="EPSS escalation threshold, 0–1")
    parser.add_argument("--top", type=positive_int, default=20,
                        help="limit brief cards, text action rows, and the severity-baseline comparison")
    if routing:
        parser.set_defaults(format="routing-json")  # No --format override on the route command.
    else:
        parser.add_argument("--format", choices=("json", "brief", "text", "metrics-jsonl", "markdown", "csv",
                                                "csv-detail", "summary-csv", "snapshot-json", "routing-json"),
                            help="private brief, JSON, text, Markdown, action CSV, summary-csv or routing-json preview")
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--handoff-owner", help="export only actions for this exact owner (Markdown or CSV)")
    route.add_argument("--handoff-target", help="export only actions for this exact change target (Markdown or CSV)")
    parser.add_argument("--output", type=Path, help="write atomically to a local file; default: stdout")
    parser.add_argument("--gate", choices=(PRESET,), help="opt-in offline CI decision; stdout is aggregate only")
    parser.add_argument("--gate-max-kev-age-hours", type=positive_int,
                        help="maximum KEV release age for gate decisions (default: 168)")
    return parser


def validate_options(parser, args):
    """Evaluate the option contract in the original first-error order, before reading files."""
    routing = args.format == "routing-json"
    route_filter = next(((field, value) for field, value in
                         (("owner", args.handoff_owner), ("change_target", args.handoff_target))
                         if value is not None), None)
    checks = (
        (args.gate and (args.format or args.output or route_filter),
         "--gate emits its own aggregate result; run a separate command for a report"),
        (args.gate_max_kev_age_hours is not None and not args.gate,
         "--gate-max-kev-age-hours requires --gate"),
        (routing and (not args.routing_policy or not args.output or args.demo),
         "routing-json requires explicit findings, --routing-policy and private --output PATH"),
        (not routing and (args.routing_policy or args.resource_tags_dir or args.resource_tag_scope_sha256 is not None),
         "routing policy and tag receipt options require --format routing-json"),
        (args.resource_tag_scope_sha256 is not None and not args.resource_tags_dir,
         "--resource-tag-scope-sha256 requires --resource-tags-dir"),
        (args.format == "snapshot-json" and (not args.findings_dir or not args.output),
         "private snapshot-json requires --findings-dir CAPTURE and --output FILE; "
         "a single export cannot establish capture scope or completeness. "
         "For a verified capture, run patch-raccoon collect --help or python3 -m contrib.collect_inspector --help "
         "from a checkout; see docs/collection.md and docs/history.md."),
        (route_filter and (args.format not in {"markdown", "csv", "csv-detail", "summary-csv"}
                           or not route_filter[1].strip()),
         "handoff filters require a nonempty value and --format markdown, csv, summary-csv or csv-detail"),
        (args.format in {"brief", "markdown", "csv", "csv-detail", "summary-csv"} and not args.demo and not args.output,
         f"private {args.format} output requires --output PATH"),
        (args.digest_map and not args.workloads, "--digest-map requires --workloads"),
        ((args.observation_history is None) != (args.observation_scope is None),
         "--observation-history and --observation-scope must be used together"),
        (args.suppression_review and (args.demo or not args.output or args.format not in (None, "json", "brief", "text")),
         "--suppression-review requires explicit findings and a private --output with json, brief or text"),
        (args.retirement_scope and (args.demo or not args.workloads),
         "--retirement-scope requires explicit --workloads and finding inputs"),
        (args.expect_total is not None and (args.expect_total < 0 or args.demo),
         "--expect-total requires Inspector input and a nonnegative count"),
        (args.ecr_image_evidence and (args.demo or not args.output or
                                     args.format not in {None, "json", "brief", "text", "markdown", "csv", "routing-json"}),
         "--ecr-image-evidence requires explicit findings and private --output PATH "
         "with json, brief, text, markdown, csv or routing-json"),
        (args.demo and any((args.workloads, args.kev, args.epss, args.coverage, args.as_of,
                            args.base_lineage, args.package_graph, args.observation_history,
                            args.observation_scope)),
         "--demo uses fixed synthetic inputs; do not mix it with external files or --as-of"),
    )
    for invalid, message in checks:
        if invalid:
            parser.error(message)
    return route_filter


def load_demo(args):
    package_dir = Path(__file__).resolve().parent
    demo = package_dir / "examples"
    if not demo.is_dir():
        demo = package_dir.parent / "examples"  # Source checkout.
    args.findings = [demo / "inspector.json", demo / "portable.json"]
    args.workloads = demo / "workloads.json"
    args.kev = demo / "kev.json"
    args.epss = demo / "epss.csv"
    args.coverage = [demo / "coverage.json"]
    args.as_of = (demo / "as-of.txt").read_text(encoding="ascii").strip()


def check_output_path(args):
    """Do not let an atomic replacement consume any of its own evidence."""
    inputs = [*(args.findings or []), *args.coverage, args.workloads, args.kev, args.epss,
              args.digest_map, args.base_lineage, args.package_graph, args.previous, args.retirement_scope,
              args.ecr_image_evidence, args.suppression_review, args.routing_policy, args.observation_history]
    if args.resource_tags_dir:
        inputs.extend(args.resource_tags_dir / name for name in ("manifest.json", "resources.json"))
    if args.package_graph and args.output and args.output.resolve().is_relative_to(
            (args.package_graph.parent / "sha256").resolve()):
        raise InputError("output would overwrite the graph evidence directory")
    if args.findings_dir and args.output:
        output = args.output.resolve()
        if output.parent == args.findings_dir.resolve() and (
            output.name == "manifest.json" or output.match("page-*.json")
        ):
            raise InputError("output would overwrite a capture input")
    if args.output and args.output.resolve() in {p.resolve() for p in inputs if p}:
        raise InputError("output is also an input file")


def build_report(args):
    return diagnose(
        findings=Capture(args.findings_dir) if args.findings_dir else args.findings,
        workloads=args.workloads, kev=args.kev, epss=args.epss, expect_total=args.expect_total,
        ecr_image_evidence=args.ecr_image_evidence,
        retirement_scope=args.retirement_scope, package_graph=args.package_graph,
        suppression_review=args.suppression_review,
        observation_history=args.observation_history, observation_scope=args.observation_scope,
        previous=args.previous, expected_finding_drop=args.expected_finding_drop,
        base_lineage=args.base_lineage, digest_map=args.digest_map,
        coverage=args.coverage, max_finding_age_hours=args.max_finding_age_hours,
        policy=Policy(
            as_of=time(args.as_of, "--as-of") if args.as_of else datetime.now(UTC),
            max_context_age_hours=args.max_context_age_hours,
            max_runtime_age_hours=args.max_runtime_age_hours,
            max_epss_age_days=args.max_epss_age_days,
            high_epss=number(args.high_epss, 0, 1, "--high-epss"),
            sla_days=parse_sla(args.sla),
            top=args.top,
        ),
    )


def main(argv=None, *, prog=None, routing=False):
    parser = rank_parser(prog, routing)
    args = parser.parse_args(argv)
    route_filter = validate_options(parser, args)
    format_ = args.format or ("brief" if args.demo else "json")
    try:
        if args.demo:
            load_demo(args)
        check_output_path(args)
        report = build_report(args)
        if args.gate:
            return run_gate(report, args.gate_max_kev_age_hours or 168, sys.stdout)
        warnings = report["diagnostics"].get("finding_freshness_warnings", [])
        if warnings:
            print("patchqueue: finding freshness warning: " + ", ".join(warnings), file=sys.stderr)
        if args.output:
            if format_ == "routing-json":
                from .routing import preview as routing_preview
                patch_plan = routing_preview(report, args.routing_policy, args.resource_tags_dir,
                                             expected_scope_sha256=args.resource_tag_scope_sha256)
                atomic_output(args.output, patch_plan, "json")
            else:
                atomic_output(args.output, report, format_, route_filter)
        else:
            render(report, format_, sys.stdout, route_filter=route_filter)
    except BrokenPipeError:
        return 1
    except (ValueError, OSError, EOFError, csv.Error) as exc:
        if args.gate:
            parser.exit(2, "patchqueue: gate input failed; rerun without --gate locally for details.\n")
        if format_ == "metrics-jsonl":
            parser.exit(2, "patchqueue: run failed; rerun locally with --format text for details.\n")
        parser.exit(2, f"patchqueue: {error_detail(exc)}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
