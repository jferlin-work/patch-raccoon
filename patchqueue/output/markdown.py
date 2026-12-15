"""Private Markdown handoff for the selected actions."""

from ..diagnostics import BUNDLED_TOOL
from .common import (
    FINDING_OVERLAP_NOTE, INFERRED_CHILD_CHECK, REBUILD_GUIDANCE, action_diagnostics, action_reasons,
    action_surfaces, asset_key, asset_locations, counted_groups, coverage_label, print_rebuilds,
    rebuild_index, rebuild_scope, scope_advisories, terminal, workload_evidence,
)
from .overview import print_impact, print_protected_image_findings, print_run_trends


def _markdown(report, groups, stream, *, filtered):
    by_component = rebuild_index(report)
    locations = asset_locations(groups)
    print("# Patch queue\n", file=stream)
    print_impact(report, stream, groups=groups, markdown=True, filtered=filtered)
    if not filtered:
        print_run_trends(report, stream)
    print_protected_image_findings(report, stream, groups)
    if groups:
        grouped = counted_groups(groups)
        noun = "change" if grouped == 1 else "changes"
        print(f"    {grouped} grouped {noun} of {len(groups)} proposed.", file=stream, end="\n\n")
        if len(groups) > 1:
            print(FINDING_OVERLAP_NOTE, file=stream, end="\n\n")
    if by_component:
        print(REBUILD_GUIDANCE, file=stream, end="\n\n")
    if not groups:
        print("No proposed changes match this handoff filter." if filtered else
              "No supported active package findings in these inputs.", file=stream)

    for group in groups:
        reasons = action_reasons(group)
        diagnostics = action_diagnostics(group)
        surfaces, surface_basis = action_surfaces(group)
        paths = sorted({row["path"] for row in group["evidence"] if row["path"]})
        rebuilds = rebuild_scope(group["evidence"], by_component)
        reported = group["evidence"][0]["reported_version"]
        # The heading contains only policy enums. Literal, single-line values cannot add markup.
        print(f"## {group['priority']} {group['action']}\n", file=stream)
        print(f"    {coverage_label(group)}", file=stream)
        for label, value in (("Package", group["package"]), ("Reported version", reported),
                             ("Scanner-reported component fix" if BUNDLED_TOOL in diagnostics else "Candidate fix",
                              group["fixed_version"]), ("Owner", group["owner"]),
                             ("Change target", group["change_target"]), ("Evidence", group["evidence_kind"]),
                             ("Remediation surface", surfaces), ("Surface evidence", surface_basis),
                             ("Reasons", ", ".join(reasons)), ("Action ID", group["id"])):
            if value:
                print(f"    {label}: {terminal(value, limit=None)}", file=stream)
        if group.get("overdue_findings"):
            print(f"    Findings past your SLA in this change: {group['overdue_findings']}", file=stream)
        if diagnostics:
            print(f"    Diagnostics: {', '.join(diagnostics)}", file=stream)
        for entry, members in workload_evidence(group):
            print(f"    Asset: {locations[asset_key(entry['asset'])]}", file=stream)
            if entry["workload"] is None:
                print(f"    Workload unconfirmed: {entry['verification']}", file=stream)
            else:
                inferred = entry["verification"] == INFERRED_CHILD_CHECK
                label = "Platform-inferred workload" if inferred else "Confirmed workload"
                print(f"    {label}: {terminal(entry['workload'], limit=None)}", file=stream)
                if entry["verification"]:
                    print(f"    Verify: {entry['verification']}", file=stream)
            print(f"    Scope priority: {min(row['priority'] for row in members)}", file=stream)
            print(f"    Advisories: {terminal(scope_advisories(members), limit=None)}", file=stream)
        print_rebuilds(rebuilds, locations, stream)
        for step in group["verification_steps"]:
            print(f"    Verify: {step}", file=stream)
        for path in paths:
            print(f"    Path: {terminal(path, limit=None)}", file=stream)
        print(file=stream)
