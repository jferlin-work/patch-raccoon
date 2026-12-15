"""Spreadsheet-safe scope, work-summary and legacy detail exports."""

import csv
import json
import unicodedata

from ..diagnostics import verification_steps
from ..impact import PATCH_LIMIT, impact
from ..work_summary import work_summary
from .common import (
    action_diagnostics, action_reasons, action_surfaces, asset_key, asset_locations, counted_groups,
    image_parts, rebuild_index, rebuild_scope, scope_advisories, scope_surfaces, scoped_assets,
    short_digest, workload_evidence, workload_scope,
)
from .overview import work_breakdown, work_closing


def spreadsheet_cell(value):
    # CSV quoting keeps cells separate. A literal prefix also protects formula-like text.
    if isinstance(value, str):
        probe = unicodedata.normalize("NFKC", value)
        first = next((c for c in probe if c.isprintable() and not c.isspace()), "")
        if first in {"=", "+", "-", "@"} or value.startswith(("\t", "\r", "\n")):
            return "'" + value
    return value


def summary_csv(groups, has_inventory, stream, *, report=None):
    scopes, patches = impact(groups, has_inventory)
    columns = ("row_type", "asset_kind", "account", "region", "repository", "identity", "assets",
               "observed_workloads", "inferred_only_workloads", "findings", "critical", "untriaged",
               "known_exploited", "kev_unknown", "queue_position", "action_id", "package", "fixed_version",
               "work_category", "actions", "distinct_findings", "reviewed_retirement_candidates",
               "mitigations_for_exception_review", "fix_checks", "host_patches")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(columns)
    report = report or {}
    work = work_summary(groups, has_inventory, report.get("inventory_matching"))
    for item in work["categories"]:
        row = {"row_type": "work", "work_category": item["category"], "actions": item["actions"],
               "distinct_findings": item["distinct_findings"]}
        writer.writerow([spreadsheet_cell(row.get(key)) for key in columns])
    if groups:
        reviewed, potential = work_closing(report, groups, work)
        changes, checks, host = work_breakdown(work)
        closing = {"row_type": "work_closing", "reviewed_retirement_candidates": reviewed,
                   "mitigations_for_exception_review": potential,
                   "actions": changes, "fix_checks": checks, "host_patches": host,
                   "distinct_findings": work["distinct_findings"]}
        writer.writerow([spreadsheet_cell(closing.get(key)) for key in columns])
    for row in scopes:
        writer.writerow(["scope", *(spreadsheet_cell(row.get(key)) for key in columns[1:])])
    for row in patches[:PATCH_LIMIT]:
        writer.writerow([spreadsheet_cell(row.get(key)) for key in columns])


def flat_csv(groups, stream, protected=None):
    """One filterable row per action and scoped workload/asset; refer to JSON for nested evidence."""
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\n")
    optional = ("protected_kev_findings_in_export", "protected_kev_findings_in_action") if protected is not None else ()
    protected_total = len(set().union(*protected.values())) if protected else None
    writer.writerow(("action_id", "action_priority", "action", "package", "reported_version", "fixed_version",
                     "owner", "change_target", "evidence_kind", "scope_row", "findings", "assets",
                     "grouped_changes_in_export", "asset_kind", "repository", "short_digest",
                     "digest", "asset_id", "account", "region", "display_asset", "workload", "workload_status",
                     "workload_verification", "remediation_surfaces", "remediation_evidence",
                     "action_reasons", "scope_priority", "scope_reasons", "scope_diagnostic_codes",
                     "paths", "verification_steps", "scope_advisories", *optional))
    grouped, locations = counted_groups(groups), asset_locations(groups)
    for group in groups:
        reasons = ", ".join(action_reasons(group))
        for index, (scope, members) in enumerate(workload_evidence(group)):
            primary = index == 0
            surfaces, basis = scope_surfaces(members)
            asset = scope["asset"]
            repository, digest = image_parts(asset["id"])
            if asset["kind"] not in {"AWS_ECR_CONTAINER_IMAGE", "CONTAINER_IMAGE"}:
                repository, digest = "", ""
            priority = min(row["priority"] for row in members)
            local = {"priority": priority, "evidence": members}
            values = (group["id"], group["priority"], group["action"], group["package"],
                      group["evidence"][0]["reported_version"], group["fixed_version"],
                      group["owner"], group["change_target"], group["evidence_kind"],
                      "primary" if primary else "additional", group["findings"] if primary else "",
                      group["assets"] if primary else "", grouped, asset["kind"], repository,
                      short_digest(digest), digest, asset["id"], asset["account"], asset["region"],
                      locations[asset_key(asset)], scope["workload"], scope["status"], scope["verification"],
                      surfaces, basis, reasons, priority, ", ".join(action_reasons(local)),
                      ", ".join(action_diagnostics(local)),
                      " | ".join(sorted({row["path"] for row in members if row["path"]})),
                      " | ".join(verification_steps(members)), scope_advisories(members))
            if protected is not None:
                matched = protected.get(group["id"])
                values += (protected_total, len(matched) if primary and matched else None)
            writer.writerow(spreadsheet_cell(value) for value in values)


def _detail_csv(report, groups, stream):
    """One row per action. Keep nested evidence columns for existing CSV readers."""
    by_component = rebuild_index(report)
    columns = ("action_id", "priority", "action", "package", "reported_version", "fixed_version",
               "owner", "change_target", "evidence_kind", "reasons", "diagnostic_codes", "paths", "assets",
               "remediation_surfaces", "remediation_evidence", "verification_steps", "workload_scope", "base_rebuilds")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(columns)
    for group in groups:
        reasons = action_reasons(group)
        diagnostics = action_diagnostics(group)
        surfaces, surface_basis = action_surfaces(group)
        paths = sorted({row["path"] for row in group["evidence"] if row["path"]})
        rebuilds = rebuild_scope(group["evidence"], by_component)
        reported = group["evidence"][0]["reported_version"]
        values = (group["id"], group["priority"], group["action"], group["package"], reported,
                  group["fixed_version"], group["owner"], group["change_target"], group["evidence_kind"],
                  ", ".join(reasons), ", ".join(diagnostics), json.dumps(paths), json.dumps(scoped_assets(group)),
                  surfaces, surface_basis, json.dumps(group["verification_steps"]), json.dumps(workload_scope(group)),
                  json.dumps(rebuilds))
        writer.writerow(spreadsheet_cell(value) for value in values)
