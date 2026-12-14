"""Work-first counts for the selected ranked queue, before any display cap."""

from collections import Counter, defaultdict

from .impact import BOUND_BASES, IMAGE_KINDS, observed, platform_inferred

WORK_CATEGORIES = {
    "observed_image_patch": "Image patches with an observed workload match",
    "inferred_image_patch": "Image patches with platform-inferred matches only; verify the running digest",
    "mixed_image_patch": "Image patches with mixed deployment evidence",
    "host_patch": "Host patches",
    "mitigation_no_fix": "Mitigate: scanner reports no fix; review exception separately",
    "verify_fix": "Verify whether a fix applies",
    "unmatched_image_review": "Image patches without a workload match; investigate retirement eligibility only",
    "unknown_image_patch": "Image patches with unknown workload status",
    "other_review": "Other changes and reviews",
}
HOST_SURFACES = {"ec2_instance_package", "host_package"}


def asset_key(asset):
    return tuple(asset[key] for key in ("kind", "account", "region", "id"))


def category_for(group, has_inventory, unmatched=()):
    rows = group["evidence"]
    action = group["action"]
    if action == "VERIFY_FIX":
        return "verify_fix"
    if action == "MITIGATE" and rows and all(
        "package_fix_reported_unavailable" in row["reasons"] and "conflicting_fix_reports" not in row["reasons"]
        for row in rows
    ):
        return "mitigation_no_fix"
    if action != "PATCH" or not rows:
        return "other_review"
    if all(row["remediation_surface"] in HOST_SURFACES for row in rows):
        return "host_patch"
    if not all(row["asset"]["kind"] in IMAGE_KINDS for row in rows):
        return "other_review"
    if not has_inventory:
        return "unknown_image_patch"
    bound = [row for row in rows if "unverified_resource" not in row
             and row["remediation_evidence"]["basis"] in BOUND_BASES]
    if len(bound) == len(rows) and all(observed(row) for row in bound):
        return "observed_image_patch"
    if len(bound) == len(rows) and all(platform_inferred(row) for row in bound):
        return "inferred_image_patch"
    if any(observed(row) or platform_inferred(row) for row in bound):
        return "mixed_image_patch"
    # A match that is stale, conflicting, or otherwise not confirmed is not a
    # candidate for unused-image review, nor is an unbound artifact.
    if len(bound) == len(rows) and all(
        asset_key(row["asset"]) in unmatched and row.get("context_state") == "missing"
        and not row.get("workload") and not row.get("asset_live_positive") for row in bound
    ):
        return "unmatched_image_review"
    return "unknown_image_patch"


def work_summary(groups, has_inventory, inventory_matching=None):
    """Partition action IDs; the same scanner reference may span several categories."""
    unmatched = {asset_key(row["asset"]) for row in (inventory_matching or {}).get("unmatched_finding_assets", ())
                 if row["reason"] == "no_workload_row"}
    by_category, references = Counter(), defaultdict(set)
    all_refs, action_ids = set(), set()
    for group in groups:
        if group["id"] in action_ids:
            continue
        action_ids.add(group["id"])
        category = category_for(group, has_inventory, unmatched)
        by_category[category] += 1
        refs = {row["finding_ref"] for row in group["evidence"]}
        references[category].update(refs)
        all_refs.update(refs)
    count = len(action_ids)
    return {
        "categories": [{"category": key, "actions": by_category[key], "distinct_findings": len(references[key])}
                       for key in WORK_CATEGORIES if by_category[key]],
        "distinct_findings": len(all_refs),
        "distinct_actions": count,
        "findings_per_distinct_change": len(all_refs) / count if count else None,
        "inventory_provided": has_inventory,
    }
