"""Shared scope, evidence and display rules. Short labels are never identity keys."""

import json
import re
from collections import Counter, defaultdict

from ..ecr import registry_host
from ..inventory import scoped_image
from ..triage import P0, P2, REVIEW_SEVERITIES, p2_action_reasons


def terminal(value, limit=72):
    if value is None:
        return "unknown"
    text = (value if isinstance(value, str) else str(value))[:limit]
    if text.isascii() and text.isprintable() and '"' not in text and "\\" not in text:
        return text
    return json.dumps(text, ensure_ascii=True)[1:-1]


def protected_findings(report, groups):
    """Only associate exact Inspector findings and KEV IDs in the selected handoff."""
    matches = defaultdict(set)
    for row in report["ecr_image_evidence"]["diagnostics"]:
        if row["code"] != "known_exploited_on_protected_ecr_image":
            continue
        asset = asset_key(scoped_image(row, row["repository"], row["digest"]).to_dict())
        for finding in row["findings"]:
            matches[asset, finding["finding_ref"]].add(finding["cve"])
    by_action = defaultdict(set)
    for group in groups:
        for row in group["evidence"]:
            if (row["scanner"] == "inspector" and
                    row["remediation_evidence"]["basis"] == "inspector_repository_digest" and
                    any(cve in matches.get((asset_key(row["asset"]), row["finding_ref"]), ())
                        for cve in row["kev_cves"])):
                by_action[group["id"]].add(row["finding_ref"])
    return by_action


def action_reasons(group):
    # Only members at the group's priority explain why it holds that position.
    return list(dict.fromkeys(reason for row in group["evidence"]
                              if row["priority"] == group["priority"] for reason in row["reasons"]))


def action_diagnostics(group):
    return sorted({code for row in group["evidence"] for code in row.get("diagnostic_codes", ())})


def action_surfaces(group):
    return scope_surfaces(group["evidence"])


def scope_surfaces(rows):
    surfaces, evidence = set(), set()
    for row in rows:
        surfaces.add(row["remediation_surface"])
        context = row["remediation_evidence"]
        evidence.add(context["basis"])
        if "ec2_launch_ami" in context:
            evidence.add("launch_ami_reported")
        if "rollout_observation" in context:
            evidence.add(context["rollout_observation"])
    return ", ".join(sorted(surfaces)), ", ".join(sorted(evidence))


ASSET_FIELDS = ("kind", "id", "account", "region")
SCOPE_GAPS = {
    "inventory_missing": "No matching workload inventory.",
    "inventory_stale": "The workload observation is stale.",
    "inventory_future": "The workload observation is after the analysis time.",
    "deployment_inactive": "Inventory reports the workload inactive.",
    "deployment_unknown": "Inventory does not establish deployment.",
}


def scoped_assets(group):
    refs = {asset_key(row["asset"]) for row in group["evidence"]}
    return [dict(zip(ASSET_FIELDS, values, strict=True)) for values in sorted(refs)]


IMAGE_DIGEST = re.compile(r"(?:([^@]+)@)?(sha256:[0-9a-f]{64})\Z", re.IGNORECASE)


def image_parts(asset_id):
    match = IMAGE_DIGEST.fullmatch(asset_id)
    return match.groups("") if match else ("", "")


def short_digest(digest):
    return digest[:19] if IMAGE_DIGEST.fullmatch(digest) and digest.lower().startswith("sha256:") else digest


def asset_location(asset):
    repository, digest = image_parts(asset["id"])
    registry, separator, repo_path = repository.partition("/")
    if separator and registry_host(registry):
        repository = repo_path
    label = "@".join(filter(None, (repository, short_digest(digest)))) if digest else asset["id"]
    return " / ".join(terminal(part, limit=None) for part in (asset["region"], label) if part)


def asset_key(asset):
    return (asset["kind"], asset["id"], asset["account"], asset["region"])


def asset_locations(groups):
    """Short labels are for reading, not identity; number any exact scopes that look alike."""
    assets = {}
    for group in groups:
        for row in group["evidence"]:
            asset = row["asset"]
            key = asset_key(asset)
            if key not in assets:
                assets[key] = asset_location(asset)
    totals = Counter(assets.values())
    used = Counter()
    for key in sorted(assets):
        label = assets[key]
        if totals[label] > 1:
            used[label] += 1
            assets[key] = f"{label} [asset {used[label]} of {totals[label]}]"
    return assets


FINDING_OVERLAP_NOTE = (
    "One finding can cover several packages and appear in multiple changes. "
    "Do not add per-change finding counts to get the distinct total."
)


def coverage_label(group, unit="asset"):
    findings, assets = group["findings"], group["assets"]
    return f"{findings} finding{'s' if findings != 1 else ''} across {assets} {unit}{'s' if assets != 1 else ''}"


def counted_groups(groups):
    return sum(group["findings"] > 1 or group["assets"] > 1 for group in groups)


def overdue_line(group, unit="change"):
    by_ref = {row["finding_ref"]: row for row in group["evidence"]}
    scanner_overdue = sum(1 for row in by_ref.values()
                          if row.get("sla_overdue") is True and row.get("age_source") != "local_history")
    local_overdue = sum(1 for row in by_ref.values()
                        if row.get("sla_overdue") is True and row.get("age_source") == "local_history")
    total = group["overdue_findings"]
    if local_overdue == 0:
        return f"Findings past your SLA in this {unit}: {total}"
    if scanner_overdue == 0:
        return f"Findings past your SLA in this {unit} (local observation history, not scanner first-observed): {total}"
    return (f"Findings past your SLA in this {unit}: {total} "
            f"({scanner_overdue} scanner first-observed, {local_overdue} local observation history)")


INFERRED_CHILD_CHECK = "The child digest was inferred from the platform. Verify it on the running workload."
PACKAGE_EXECUTION_CHECK = "Package execution is unconfirmed."
CONFIRM_DEPLOYMENT = " Confirm whether and where this artifact is deployed"
USAGE_ONLY = " Image usage alone cannot identify the running workload."


def workload_evidence(group):
    """Pair deployment evidence with the specific asset and keep image usage separate."""
    scopes = {}
    for row in group["evidence"]:
        asset = {key: row["asset"][key] for key in ASSET_FIELDS}
        name, check = None, None
        if row["workload_live_confirmed"]:
            name, status = row["workload"], "confirmed"
            if row.get("image_identity_basis") == "platform_child":
                check = INFERRED_CHILD_CHECK
        else:
            if row["context_state"] != "fresh":
                status = "inventory_" + row["context_state"]
            elif "deployment_reported_inactive" in row["reasons"]:
                status = "deployment_inactive"
            else:
                status = "deployment_unknown"
            check = SCOPE_GAPS[status]
            if row["asset_live_positive"] and row["remediation_surface"] == "ecr_image_build":
                check += USAGE_ONLY
            check += CONFIRM_DEPLOYMENT
            check += " before checking a workload control." if group["action"] == "MITIGATE" else "."
        key = (*asset.values(), name or "", status, check or "")
        entry = {"asset": asset, "workload": name, "status": status, "verification": check}
        scopes.setdefault(key, (entry, []))[1].append(row)
    return [scopes[key] for key in sorted(scopes)]


def image_deployment_note(scope, members):
    if scope["status"] == "confirmed" and any(row["remediation_surface"] in {"container_image_build", "ecr_image_build"}
                                              for row in members):
        if scope["verification"] == INFERRED_CHILD_CHECK:
            return PACKAGE_EXECUTION_CHECK
        return "Inventory confirms image deployment. " + PACKAGE_EXECUTION_CHECK
    return None


def workload_scope(group):
    return [scope for scope, _ in workload_evidence(group)]


def scope_advisories(members):
    # A shared patch can cover different advisories on each workload.
    return ", ".join(sorted({row["advisory"] for row in members}))


def component_key(row, layer):
    # One finding may contain more than one installed copy, only some of which are covered.
    fields = ("asset", "finding_ref", "advisory", "package", "reported_version", "arch",
              "epoch", "release", "path", "fixed_version")
    return json.dumps([layer, *(row[key] for key in fields)], sort_keys=True)


def rebuild_index(report):
    by_component = {}
    for rebuild in report.get("base_layers", {}).get("rebuild_recommendations", ()):
        build = {key: rebuild[key] for key in ("action", "base_target", "base_owner", "base_manifest_digest")}
        for part in rebuild["components"]:
            by_component[component_key(part, rebuild["source_layer_hash"])] = build
    return by_component


def rebuild_scope(members, by_component):
    entries = {}
    for row in members:
        layer = row.get("source_layer_hash")
        if (not layer or row["scanner"] != "inspector" or row["manager"] != "OS"
                or row["remediation_surface"] != "ecr_image_build"):
            continue
        build = None
        if by_component and row["remediation_evidence"]["basis"] == "inspector_repository_digest":
            build = by_component.get(component_key(row, layer))
        entry = {"asset": row["asset"], "source_layer_hash": layer, "path": row["path"], "rebuild": build}
        entries[json.dumps(entry, sort_keys=True)] = entry
    return [entries[key] for key in sorted(entries)]


REBUILD_GUIDANCE = "Package actions can share one base rebuild. Verify each downstream rollout separately."


def print_rebuilds(entries, locations, stream):
    for entry in entries:
        build = entry["rebuild"]
        if build:
            detail = (f"REBUILD_BASE {terminal(build['base_target'], limit=None)} "
                      f"(owner {terminal(build['base_owner'], limit=None)}, "
                      f"base {short_digest(build['base_manifest_digest'])})")
        else:
            detail = "No verified base rebuild for this component. Check its build lineage and package evidence."
        path = f" | path {terminal(entry['path'], limit=None)}" if entry["path"] else ""
        print(f"    {detail} | image {locations[asset_key(entry['asset'])]}"
              f" | layer {short_digest(entry['source_layer_hash'])}{path}", file=stream)


BRIEF_LIMIT = 3


def sample_labels(values):
    values = list(dict.fromkeys(values))
    label = ", ".join(values[:BRIEF_LIMIT])
    omitted = len(values) - BRIEF_LIMIT
    return f"{label} (+{omitted} more)" if omitted > 0 else label


CATALOG_REASON = ("The supplied catalog lists this vulnerability as exploited in the wild. "
                  "Whether an attack occurred on this workload is unknown.")
RULE_TEXT = {
    "known_exploitation": CATALOG_REASON,
    "critical_on_live_priority_workload": "The scanner rates this Critical on a confirmed production or high-impact workload.",
    "high_epss_on_live_priority_workload": "The exploitation forecast is elevated for a confirmed production or high-impact workload.",
    "no_urgent_signal_in_supplied_evidence": "The supplied evidence shows no urgent signal.",
}
CARD_RULE_TEXT = {
    **RULE_TEXT,
    "known_exploitation": ("The supplied catalog lists at least one advisory on this card as exploited in the wild. "
                           "Whether an attack occurred on this workload is unknown."),
}
GAP_TEXT = {
    "environment_unknown": "Confirm whether this workload is in production to settle its urgency.",
    "privilege_unknown": "Check what privileges the workload has.",
    "exposure_unknown": "Check who can reach the workload.",
    "criticality_unknown": "Check how important the workload is to the business.",
    "owner_unknown": "Identify who owns this work.",
    "context_missing": "There is no matching workload inventory.",
    "context_stale": "The workload inventory is out of date.",
    "context_future": "The inventory observation is later than this report.",
    "deployment_unconfirmed": "The inventory leaves deployment unknown.",
    "deployment_reported_inactive": "Inventory reports the workload inactive.",
    "declaration_needs_verification": "This finding comes from a declaration.",
    "manifest_provenance_unknown": "Check whether the scanner read an installed copy or a declaration.",
    "asset_usage_seen_while_workload_reported_inactive": "Asset use was reported while inventory marked this workload inactive.",
    "image_digest_mapping_unavailable": "Match the scanned image to its platform digest.",
    "resource_identity_unverified": "Confirm which resource was scanned.",
    "scanner_asset_not_bound_to_inventory": "Match the scan to a specific asset.",
    "kev_catalog_missing": "The known-exploited advisory catalog was unavailable.",
    "advisory_not_keyed_by_cve": "This advisory lacks a CVE identifier for checking threat feeds.",
    "epss_unknown": "The exploitation forecast is unavailable.",
}


STATUS_GAP_CODES = {
    "inventory_missing": "context_missing",
    "inventory_stale": "context_stale",
    "inventory_future": "context_future",
    "deployment_inactive": "deployment_reported_inactive",
    "deployment_unknown": "deployment_unconfirmed",
}


def brief_why(priority, members, *, omit_gaps=(), rules=RULE_TEXT):
    local_priority = min(row["priority"] for row in members)
    if local_priority != priority:
        return "Another location sets the timing for this shared change. " + brief_why(
            local_priority, members, omit_gaps=omit_gaps, rules=rules)
    members = [row for row in members if row["priority"] == priority]
    if priority == P0:
        impacts = [label for field, value, label in (
            ("exposure", "public", "public-facing"),
            ("criticality", "crown_jewel", "business-critical"),
            ("privileged", True, "running with elevated privileges"),
        ) if any(row[field] == value for row in members)]
        return rules["known_exploitation"] + " This deployed workload is " + " and ".join(impacts) + "."
    if priority != P2:
        return " ".join(dict.fromkeys(rules[row["reasons"][0]] for row in members))
    reasons = p2_action_reasons(members).difference(omit_gaps)
    lines = []
    if "severity_needs_review" in reasons:
        levels = sorted({row["severity"].title() for row in members if row["severity"] in REVIEW_SEVERITIES})
        lines.append("The scanner severity warrants review (" + ", ".join(levels) + ").")
    lines.extend(GAP_TEXT[code] for code in sorted(reasons - {"severity_needs_review"}))
    return " ".join(lines)
