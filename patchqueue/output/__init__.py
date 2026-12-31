"""Output entry points and compatibility exports.

Use render() to write one format. Filtering happens once before handoff
rendering, and decision_units() follows the same selection as the reader.
"""

import json

from ..impact import impact
from ..inputs import InputError
from .brief_view import (
    BRIEF_SHARED_CHECKS, CHECK_BASE_LINEAGE, MISSING_INVENTORY, TIMING, brief, brief_capture, brief_fixes,
    brief_locations, brief_rebuilds, print_section_summary, shared_brief_checks, workload_sample,
)
from .cards import (
    BRIEF_FIX_LIMIT, action_scope_keys, brief_card, brief_card_actions, brief_card_sets, brief_fix_urgency,
    brief_sections, brief_selection, ec2_card, image_copy, no_fix_card_key, package_guidance,
    package_labels, patch_card_key, unmatched_patch_key,
)
from .common import (
    ASSET_FIELDS, BRIEF_LIMIT, CARD_RULE_TEXT, CATALOG_REASON, CONFIRM_DEPLOYMENT, FINDING_OVERLAP_NOTE,
    GAP_TEXT, IMAGE_DIGEST, INFERRED_CHILD_CHECK, PACKAGE_EXECUTION_CHECK, REBUILD_GUIDANCE, RULE_TEXT,
    SCOPE_GAPS, STATUS_GAP_CODES, USAGE_ONLY, action_diagnostics, action_reasons, action_surfaces,
    asset_key, asset_location, asset_locations, brief_why, component_key, counted_groups, coverage_label,
    image_deployment_note, image_parts, print_rebuilds, protected_findings, rebuild_index, rebuild_scope,
    sample_labels, scope_advisories, scope_surfaces, scoped_assets, short_digest, terminal,
    workload_evidence, workload_scope,
)
from .csv_export import _detail_csv, flat_csv, spreadsheet_cell, summary_csv
from .markdown import _markdown
from .overview import (
    COVERAGE_REASONS, MARKDOWN_ENTITIES, SCOPE_NAMES, markdown_table, metrics, print_capture_summary,
    print_coverage_gaps, print_impact, print_protected_image_findings, print_run_trends,
    print_suppression_review, print_work_summary, report_action_history, report_layer_advisories,
    scope_label, scope_rows, work_breakdown, work_closing,
)
from .text import summary, text_rows

__all__ = [
    "ASSET_FIELDS", "BRIEF_FIX_LIMIT", "BRIEF_LIMIT", "BRIEF_SHARED_CHECKS", "CARD_RULE_TEXT",
    "CATALOG_REASON", "CHECK_BASE_LINEAGE", "CONFIRM_DEPLOYMENT", "COVERAGE_REASONS",
    "FINDING_OVERLAP_NOTE", "GAP_TEXT", "IMAGE_DIGEST", "INFERRED_CHILD_CHECK", "MARKDOWN_ENTITIES",
    "MISSING_INVENTORY", "PACKAGE_EXECUTION_CHECK", "REBUILD_GUIDANCE", "RULE_TEXT", "SCOPE_GAPS",
    "SCOPE_NAMES", "STATUS_GAP_CODES", "TIMING", "USAGE_ONLY", "action_diagnostics", "action_reasons",
    "action_scope_keys", "action_surfaces", "asset_key", "asset_location", "asset_locations", "brief",
    "brief_capture", "brief_card", "brief_card_actions", "brief_card_sets", "brief_fix_urgency",
    "brief_fixes", "brief_locations", "brief_rebuilds", "brief_sections", "brief_selection", "brief_why",
    "component_key", "counted_groups", "coverage_label", "decision_units", "ec2_card", "flat_csv",
    "handoff", "handoff_groups", "image_copy", "image_deployment_note", "image_parts", "impact",
    "markdown_table", "metrics", "no_fix_card_key", "package_guidance", "package_labels", "patch_card_key",
    "print_capture_summary", "print_coverage_gaps", "print_impact", "print_protected_image_findings",
    "print_rebuilds", "print_run_trends", "print_section_summary", "print_suppression_review",
    "print_work_summary", "protected_findings", "rebuild_index", "rebuild_scope", "render",
    "report_action_history", "report_layer_advisories", "sample_labels", "scope_advisories", "scope_label",
    "scope_rows", "scope_surfaces", "scoped_assets", "shared_brief_checks", "short_digest",
    "spreadsheet_cell", "summary", "summary_csv", "terminal", "text_rows", "unmatched_patch_key",
    "work_breakdown", "work_closing", "workload_evidence", "workload_sample", "workload_scope",
]


def handoff_groups(report, route_filter):
    if route_filter is None:
        return report["queue"]
    field, value = route_filter
    return [group for group in report["queue"] if group[field] == value]


def handoff(report, format_, stream, route_filter=None):
    groups = handoff_groups(report, route_filter)
    if format_ == "csv":
        protected = protected_findings(report, groups) if "ecr_image_evidence" in report else None
        flat_csv(groups, stream, protected)
    elif format_ == "summary-csv":
        summary_csv(groups, report["sources"]["inventory"] == "provided", stream, report=report)
    elif format_ == "csv-detail":
        _detail_csv(report, groups, stream)
    else:
        _markdown(report, groups, stream, filtered=route_filter is not None)


def decision_units(report, format_, *, route_filter=None):
    """Private scoring keys: action IDs attached to visible decisions, not summary references."""
    if format_ == "brief":
        _, _, selected, _ = brief_selection(report)
        units = []
        for siblings in selected:
            shown = [action["id"] for action in brief_card_actions(brief_card(siblings), siblings)]
            units.append({
                "action_ids": shown,
                "hidden_sibling_action_ids": [action["id"] for action in siblings if action["id"] not in shown],
            })
        return units
    if format_ == "text":
        groups = text_rows(report)
    elif format_ == "csv":
        groups = handoff_groups(report, route_filter)
    else:
        raise ValueError("Reader trial decisions support brief, text and flat CSV.")
    return [{"action_ids": [group["id"]], "hidden_sibling_action_ids": []} for group in groups]


MAX_JSON_OUTPUT_BYTES = 128 * 1024 * 1024


def _write_json(payload, stream, **options):
    # JSONEncoder escapes non-ASCII text, so character counts equal UTF-8 bytes.
    # Count the complete report before producing even the first byte on stdout.
    encoder = json.JSONEncoder(ensure_ascii=True, allow_nan=False, **options)
    remaining = MAX_JSON_OUTPUT_BYTES - 1  # trailing newline
    for chunk in encoder.iterencode(payload):
        remaining -= len(chunk)
        if remaining < 0:
            raise InputError("JSON report exceeds the output byte limit")
    for chunk in encoder.iterencode(payload):
        stream.write(chunk)
    stream.write("\n")


def render(report, format_, stream, *, route_filter=None):
    if format_ == "brief":
        brief(report, stream)
    elif format_ == "text":
        summary(report, stream)
    elif format_ == "snapshot-json":
        _write_json(report["finding_snapshot"], stream, separators=(",", ":"))
    elif format_ in {"markdown", "csv", "csv-detail", "summary-csv"}:
        handoff(report, format_, stream, route_filter)
    else:
        payload = report if format_ == "json" else metrics(report)
        _write_json(payload, stream, indent=2 if format_ == "json" else None)
