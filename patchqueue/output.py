"""Private evidence output and an allowlisted operational metrics projection."""

from collections import Counter, defaultdict
from dataclasses import asdict
import csv
import json
import re
import unicodedata

from .adapters import UNKNOWN_VALUE, file_locator_parts, inspector_language_label
from .age import age_summary
from .diagnostics import BUNDLED_TOOL, BUNDLED_TOOL_NEXT, GUIDANCE, SURFACE_CHECKS, verification_steps
from .ecr import registry_host
from .impact import BOUND_BASES, IMAGE_KINDS, PATCH_LIMIT, SCOPE_LIMIT, impact, observed
from .work_summary import WORK_CATEGORIES, asset_key as work_asset_key, work_summary
from .inputs import EC2, ECR
from .inventory import scoped_image
from .triage import P0, P1, P2, P3, REVIEW_SEVERITIES, p2_action_reasons


def metrics(report):
    diagnostics = report["diagnostics"]
    # All output keys are project-defined. Do not forward data-derived labels or IDs.
    by_action = Counter(group["action"] for group in report["queue"])
    return {
        "schema": "patch-raccoon.metrics.v1",
        "as_of": report["policy"]["as_of"],
        "findings_ranked": diagnostics["distinct_findings_ranked"],
        "actions_total": len(report["queue"]),
        "actions_by_priority": {key: report["action_counts"].get(key, 0) for key in (
            "P0_NOW", "P1_NEXT", "P2_VERIFY", "P3_PLAN",
        )},
        "actions_by_type": {key: by_action[key] for key in ("PATCH", "MITIGATE", "VERIFY_FIX")},
        "urgent_findings_outside_severity_top": len(report["baseline"]["urgent_findings_outside_severity_top"]),
        "comparison_size": report["policy"]["top"],
        "evidence_without_fresh_context": diagnostics["evidence_context_not_fresh"],
        "evidence_without_owner": diagnostics["evidence_owner_unknown"],
        "evidence_without_epss": diagnostics["evidence_epss_unknown"],
    }


def terminal(value, limit=72):
    if value is None:
        return "unknown"
    return json.dumps(str(value)[:limit], ensure_ascii=True)[1:-1]


def print_suppression_review(report, stream):
    if "suppression_review" not in report:
        return
    counts = report["suppression_review"]["counts"]
    print(f"Local suppression review: {counts['matched']} matched; {counts['missing_metadata']} missing metadata; "
          f"{counts['explicit_no_reason']} explicitly blank reason; {counts['past_review']} past review-by. "
          f"{counts['reason_unknown']} reason unknown; {counts['review_by_unknown']} review-by unknown; "
          f"{counts['not_matched']} sidecar entries did not match a supplied suppressed finding.", file=stream)


def protected_findings(report, groups):
    """Only associate exact Inspector findings and KEV IDs in the selected handoff."""
    matches = defaultdict(set)
    for row in report["ecr_image_evidence"]["diagnostics"]:
        if row["code"] != "known_exploited_on_protected_ecr_image":
            continue
        asset = asset_key(asdict(scoped_image(row, row["repository"], row["digest"])))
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


def print_protected_image_findings(report, stream, groups=None):
    if "ecr_image_evidence" not in report:
        return
    selected = protected_findings(report, report["queue"] if groups is None else groups)
    if not selected:
        return
    refs = set().union(*selected.values())
    noun = "finding" if len(refs) == 1 else "findings"
    print(f"{len(refs)} known-exploited {noun} on protected images. "
          f"Action IDs: {sample_labels(selected)}. See private JSON for details.", file=stream)


COVERAGE_REASONS = {
    "UNSUPPORTED_MEDIA_TYPE": "Unsupported media type",
    "SCAN_ELIGIBILITY_EXPIRED": "Scan eligibility expired",
    "UNSUPPORTED_RUNTIME": "Unsupported runtime",
    "STALE_INVENTORY": "Stale inventory",
    "EXCLUDED_BY_TAG": "Excluded by tag",
    "UNSUPPORTED_OS": "Unsupported OS",
    "IMAGE_ARCHIVED": "Image archived",
    "PENDING_INITIAL_SCAN": "Pending initial scan",
    "SCAN_IN_PROGRESS": "Scan in progress",
    "SCAN_FREQUENCY_SCAN_ON_PUSH": "Scan on push only",
    "SCAN_FREQUENCY_MANUAL": "Manual scan frequency",
    "EC2_INSTANCE_STOPPED": "Instance stopped",
    "ACCESS_DENIED": "Access denied",
}


def print_coverage_gaps(report, stream):
    coverage = report["sources"]["coverage"]
    if coverage["state"] != "scan_rows_only":
        return
    counts = coverage["scan_scope_counts"]
    gaps = sum(count for name, count in counts.items() if name != "fresh_active")
    identified = coverage["identified_scan_scopes"]
    if identified:
        inactive = 0
        gap_reasons = Counter()
        for scope in coverage["scan_scope_evidence"]:
            observations = scope["observations"]
            # Status and review category are independent. Conflicting observations can overlap.
            inactive += any(row["status_code"] == "INACTIVE" for row in observations)
            if scope["state"] == "fresh_active":
                continue
            reasons = {row["status_reason"] for row in observations}
            gap_reasons.update(COVERAGE_REASONS[reason] for reason in reasons if reason in COVERAGE_REASONS)
            if reasons - COVERAGE_REASONS.keys() - {"SUCCESSFUL"}:
                gap_reasons["Unclassified reason"] += 1
        print(f"Scanner coverage: {gaps} of {identified} identified scan scopes need review "
              f"({counts['not_scanned_reported']} explicitly reported not scanned; "
              f"{inactive} report INACTIVE in at least one observation).", file=stream)
        if gap_reasons:
            breakdown = "; ".join(f"{reason} {count}" for reason, count in sorted(
                gap_reasons.items(), key=lambda item: (-item[1], item[0])))
            print("Reported gap reasons by exact scope (can overlap): " + breakdown + ".", file=stream)
            if gap_reasons["Unclassified reason"]:
                print("Unclassified means Inspector supplied no reason or one not summarized here; "
                      "check the private coverage observations.", file=stream)
        timestamp_gaps = [(label, counts[key]) for key, label in (
            ("stale_active", "stale successful scan"), ("future_active", "future scan time"),
            ("unknown_active", "missing scan time"), ("unknown_status", "unknown status"),
            ("conflicting_observations", "conflicting observations"),
        ) if counts[key]]
        if timestamp_gaps:
            print("Other scope review signals: " +
                  "; ".join(f"{label} {count}" for label, count in timestamp_gaps) + ".", file=stream)
    else:
        print("Scanner coverage: no exact scan scopes identified in the supplied rows.", file=stream)
    unbound = coverage["unidentified_scan_rows"]
    if unbound:
        reported = coverage["unidentified_scan_row_counts"]["not_scanned_reported"]
        print(f"Coverage rows without exact scope: {unbound} ({reported} report a scan gap; rows, not unique scopes).",
              file=stream)
    print("Coverage evidence is not a CVE count or a fleet coverage rate.", file=stream)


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
    refs = {tuple(row["asset"][key] for key in ASSET_FIELDS) for row in group["evidence"]}
    return [dict(zip(ASSET_FIELDS, values)) for values in sorted(refs)]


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
    return tuple(asset[field] for field in ASSET_FIELDS)


def asset_locations(groups):
    """Short labels are for reading, not identity; number any exact scopes that look alike."""
    assets = {asset_key(row["asset"]): asset_location(row["asset"])
              for group in groups for row in group["evidence"]}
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


def spreadsheet_cell(value):
    # CSV quoting keeps cells separate. A literal prefix also protects formula-like text.
    if isinstance(value, str):
        probe = unicodedata.normalize("NFKC", value)
        first = next((c for c in probe if c.isprintable() and not c.isspace()), "")
        if first in {"=", "+", "-", "@"} or value.startswith(("\t", "\r", "\n")):
            return "'" + value
    return value


SCOPE_NAMES = {ECR: "ECR", "CONTAINER_IMAGE": "Images", EC2: "EC2 hosts", "HOST": "Hosts",
               "APPLICATION": "Apps", "FILESYSTEM": "Filesystems"}


def scope_label(row):
    name = SCOPE_NAMES[row["asset_kind"]]
    repo = row["repository"]
    registry, separator, path = repo.partition("/")
    if separator and registry_host(registry):
        repo = path
    if row["identity"] == "unverified":
        name += " (unverified)"
    return " / ".join(terminal(s, limit=44) + ("..." if len(s) > 44 else "")
                      for s in (name, row["region"], repo) if s)


def scope_rows(scopes):
    collisions = Counter(scope_label(row) for row in scopes)
    used = Counter()
    for row in scopes[:SCOPE_LIMIT]:
        name = scope_label(row)
        if collisions[name] > 1:
            used[name] += 1
            name += f" [scope {used[name]} of {collisions[name]}]"
        assets = row["assets"] if row["assets"] is not None else "?"
        workloads = ("? / ?" if row["observed_workloads"] is None else
                     f"{row['observed_workloads']} / {row['inferred_only_workloads']}")
        critical = str(row["critical"])
        if row["untriaged"]:
            critical += f" (+{row['untriaged']} untriaged)"
        kev = "?" if row["known_exploited"] is None else str(row["known_exploited"])
        if row["kev_unknown"] and row["known_exploited"] is not None:
            kev += f" (+{row['kev_unknown']} unknown)"
        yield name, assets, workloads, critical, kev


# Escape markup punctuation before loading untrusted labels into Markdown table cells.
MARKDOWN_ENTITIES = str.maketrans({c: f"&#{ord(c)};" for c in "\\|[]()<>!&*_\x60~:"})


def markdown_table(headers, rows, stream):
    def line(cells):
        return "| " + " | ".join(str(cell).translate(MARKDOWN_ENTITIES) for cell in cells) + " |"

    print(line(headers), line(("---",) * len(headers)), *(line(row) for row in rows), "", sep="\n", file=stream)


def work_closing(report, groups, work):
    retirement = report.get("retirement_review")
    scoped_assets = {work_asset_key(row["asset"]) for group in groups for row in group["evidence"]}
    reviewed = (None if retirement is None else len({
        work_asset_key(row["asset"]) for row in retirement["candidates"]
        if work_asset_key(row["asset"]) in scoped_assets
    }))
    potential = next((row["actions"] for row in work["categories"]
                      if row["category"] == "mitigation_no_fix"), 0)
    return reviewed, potential


def work_breakdown(work):
    categories = {row["category"]: row["actions"] for row in work["categories"]}
    hosts = categories.get("host_patch", 0)
    checks = categories.get("verify_fix", 0)
    potential = categories.get("mitigation_no_fix", 0)
    return work["distinct_actions"] - hosts - potential - checks, checks, hosts


def print_capture_summary(capture, stream):
    state = capture["state"]
    if state != "reported":
        reason = "not supplied" if state == "not_reported" else "could not be verified against the supplied rows"
        print(f"Inventory capture scope: {reason}. A missing match is not a confirmed absence.", file=stream)
        print("Pass ECS or Kubernetes converter output to --workloads; see docs/workload-inventory.md.",
              file=stream)
        return
    scope = {
        "listed_tasks_reconciled": "supplied ECS task listing reconciled",
        "described_tasks_only": "supplied ECS task descriptions only",
        "supplied_pods_only": "supplied Kubernetes Pods only",
    }[capture["scope"]]
    print(f"Inventory capture reports: {scope} ({capture['freshness']}); "
          f"{capture['objects_observed']} {'tasks' if capture['provider'] == 'ecs' else 'Pods'} recorded, "
          f"{capture['workload_rows']} workload rows, "
          f"{capture['unusable_digest_rows']} running container observations skipped for missing or unusable digests. "
          "Coverage beyond the supplied scope was not assessed.", file=stream)


def print_work_summary(report, groups, has_inventory, patches, stream, *, markdown=False, include_capture=True):
    work = work_summary(groups, has_inventory, report.get("inventory_matching"))
    if not work["categories"]:
        return
    title = "Work to review"
    rows = [(WORK_CATEGORIES[row["category"]], row["actions"], row["distinct_findings"])
            for row in work["categories"]]
    if markdown:
        print(f"**{title}**\n", file=stream)
        markdown_table(("Work", "Changes", "Distinct scanner findings"), rows, stream)
    else:
        print(title + ": changes | distinct scanner findings", file=stream)
        for label, actions, findings in rows:
            print(f"  {label}: {actions} | {findings}", file=stream)
    print("Each change is counted once. A scanner finding can cover several packages and appear in more than one row. "
          "A workload match does not prove package execution; a missing match does not prove an image is unused.",
          file=stream)
    categories = {row["category"]: row["actions"] for row in work["categories"]}
    if categories.get("unknown_image_patch"):
        if has_inventory:
            print("For unknown workloads, refresh the inventory and verify the running image digest before rerunning.",
                  file=stream)
        else:
            print("For unknown workloads, rerun with --workloads and a fresh inventory of running image digests.",
                  file=stream)
    if categories.get("inferred_image_patch"):
        print("For inferred matches, verify the running image digest.", file=stream)
    ordered = sorted(work["categories"], key=lambda row: -row["distinct_findings"])
    if ordered[0]["category"] == "unmatched_image_review":
        print("Next for unmatched images: supply a reviewed retirement scope and fresh evidence for the same image digest. "
              "A missing workload match is not a reason to delete an image.", file=stream)

    if patches:
        patch = patches[0]
        match = "platform-inferred; verify the running digest" if patch["row_type"] == "platform_inferred_patch" else "observed"
        # Use the stable position here. Package/version evidence is in the following detail table.
        print(f"Largest grouped patch candidate: queue #{patch['queue_position']}, "
              f"{coverage_label(patch)} ({match}).", file=stream)
    else:
        print("No grouped patch candidate has enough observed or platform-inferred workload evidence.", file=stream)
    reviewed, potential = work_closing(report, groups, work)
    def count(number, noun, plural=None):
        return f"{number} {noun if number == 1 else plural or noun + 's'}"

    print(f"Closing review: {count(work['distinct_findings'], 'distinct scanner finding')} total.", file=stream)
    for row in ordered:
        print(f"  {WORK_CATEGORIES[row['category']]}: {count(row['actions'], 'change')}, "
              f"{count(row['distinct_findings'], 'finding')}.", file=stream)
    if reviewed is None:
        print("Retirement is unknown: no reviewed retirement scope was supplied.", file=stream)
    else:
        print(f"Separate retirement review: {count(reviewed, 'reviewed candidate')}.", file=stream)
    if potential:
        print("Exception reviews are not approvals.", file=stream)
    if include_capture:
        print_capture_summary(report.get("inventory_capture", {"state": "not_reported"}), stream)
    if markdown:
        print(file=stream)


def print_impact(report, stream, *, groups=None, markdown=False, filtered=False):
    selected = report["queue"] if groups is None else groups
    if not selected:
        if not filtered:
            print_capture_summary(report.get("inventory_capture", {"state": "not_reported"}), stream)
        return
    has_inventory = report["sources"]["inventory"] == "provided"
    scopes, patches = impact(selected, has_inventory)
    print_work_summary(report, selected, has_inventory, patches, stream, markdown=markdown,
                       include_capture=not filtered)
    shown = min(len(scopes), SCOPE_LIMIT)
    title = f"Impact in ranked inputs ({shown} of {len(scopes)} scopes; ? = unknown)"
    headers = ("Assets", "Observed / inferred-only workload matches", "Critical", "Known-exploited")
    if markdown:
        print(f"**{title}**\n", file=stream)
        markdown_table(("Scope", *headers), scope_rows(scopes), stream)
    else:
        print(f"{title}: {' | '.join(label.lower() if label != 'Critical' else label for label in headers)}",
              file=stream)
        for name, *counts in scope_rows(scopes):
            print(f"  {name}: {' | '.join(map(str, counts))}", file=stream)
    if shown < len(scopes):
        suffix = " with the same handoff filter" if filtered else ""
        print(f"  {len(scopes) - shown} more scopes. Use --format summary-csv{suffix} for all scopes.", file=stream)
        if markdown:
            print(file=stream)
    inferred = bool(patches and patches[0]["row_type"] == "platform_inferred_patch")
    kind = "platform-inferred workloads" if inferred else "observed workloads"
    title = (f"Largest grouped patches on {kind} "
             f"({min(len(patches), PATCH_LIMIT)} of {len(patches)}, by distinct findings covered)")
    print(f"**{title}**\n" if markdown else title + ":", file=stream)
    if not patches:
        print("  No grouped patches supported by observed deployments in these inputs.", file=stream)
    if inferred:
        print("  No observed grouped patches in this selection. These candidates use platform inference only. "
              "Verify the running digest before relying on them.", file=stream)
        if markdown:
            print(file=stream)
    rows = []
    for patch in patches[:PATCH_LIMIT]:
        package = terminal(patch["package"]) if len(patch["package"]) <= 72 else "[long name in JSON]"
        version = terminal(patch["fixed_version"]) if len(patch["fixed_version"]) <= 72 else "[see JSON]"
        rows.append((package, version, coverage_label(patch), patch["queue_position"]))
    if markdown:
        if rows:
            markdown_table(("Package", "Candidate fix", "Finding coverage", "Queue #"), rows, stream)
        else:
            print(file=stream)
    else:
        for package, version, coverage, position in rows:
            print(f"  {package} -> {version}: {coverage} | queue #{position}", file=stream)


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


def print_run_trends(report, stream):
    trend = report.get("delta", {}).get("run_metrics")
    if trend is None:
        return
    if trend["state"] != "compared":
        print("Work trends not compared: " + trend["state"].replace("_", " ") + ".", file=stream)
        return

    def value(metrics, key):
        n = metrics[key]
        if n is None:
            return "unknown"
        return f"{n:.2%}" if key == "unmatched_image_share" else f"{n:.2f}"

    before, after = trend["previous"], trend["current"]
    print("Findings per distinct change: " +
          " -> ".join(value(row, "findings_per_distinct_change") for row in (before, after)) + ".",
          file=stream)
    counts = " -> ".join("unknown" if row["assessed_image_findings"] is None else
                         f"{row['assessed_image_findings']} of {row['bound_image_findings']}"
                         for row in (before, after))
    print("Unmatched share of assessed image findings: " +
          " -> ".join(value(row, "unmatched_image_share") for row in (before, after)) +
          f" (assessed out of bound image findings: {counts}). Changes can reflect inventory coverage; "
          "they do not verify cleanup or rollout.", file=stream)


def report_action_history(report, stream):
    print_run_trends(report, stream)
    history = report.get("delta", {}).get("actions")
    if history is None:
        return {}
    observed = history["observed_net_active_finding_drop"]
    expected = history["expected_finding_drop"]
    expectation = "not supplied" if expected is None else str(expected)
    if observed is None:
        print("Net active-finding drop unavailable: the capture filters do not establish ACTIVE coverage.", file=stream)
    else:
        print(f"Net active-finding drop in comparable captures: {observed}; expected: {expectation}. "
              "This does not verify a rollout.", file=stream)
    if history["state"] != "compared":
        print("Exact action comparison unavailable: " + history["state"].replace("_", " ") + ".", file=stream)
        return {}
    changes = history["changes"]
    counts = Counter(change["state"] for change in changes.values())
    if counts:
        print("Actions since prior capture: " + ", ".join(f"{state.replace('_', ' ')}={count}"
                                                         for state, count in sorted(counts.items())) + ".", file=stream)
    return changes


def report_layer_advisories(report, stream):
    count = len(report.get("base_layers", {}).get("unbound_shared_layers", ()))
    if count:
        print(f"Unverified shared source layers: {count}. See private JSON; not proven common bases or rebuilds.",
              file=stream)


def text_rows(report):
    return report["queue"][:report["policy"]["top"]]


def summary(report, out):
    print_impact(report, out)
    if "delta" in report:
        changes = report["delta"]["counts"]
        print("Finding changes: " + ", ".join(f"{key}={count}" for key, count in changes.items()), file=out)
        if report["delta"]["priority_comparison"] == "policy_changed":
            print("Priority comparison skipped because the ranking policy changed.", file=out)
    activity = report_action_history(report, out)
    report_layer_advisories(report, out)
    counts = metrics(report)
    print(f"{counts['findings_ranked']} distinct findings | {counts['actions_total']} proposed actions",
          file=out)
    print("  ".join(f"{key}: {count}" for key, count in counts["actions_by_priority"].items()), file=out)
    print(f"{counts['urgent_findings_outside_severity_top']} urgent findings outside the severity top "
          f"{counts['comparison_size']}; {counts['evidence_without_fresh_context']} evidence rows "
          "without fresh workload context.", file=out)
    print(f"KEV snapshot: {report['sources']['kev']['state']}; "
          f"EPSS snapshot: {report['sources']['epss']['state']}; "
          f"coverage: {report['sources']['coverage']['state']}.", file=out)
    print_coverage_gaps(report, out)
    print_suppression_review(report, out)
    print_protected_image_findings(report, out)
    print("Package evidence before workload matching: " + ", ".join(
        f"{kind}={count}" for kind, count in report["package_evidence_counts"].items()
    ), file=out)
    for code, detail in report["package_diagnostics"].items():
        print(f"{code} ({detail['package_observations']} package observations): {detail['next_check']}", file=out)
    layers = report.get("base_layers")
    if layers and layers["layers"]:
        print(f"ECR OS packages: {len(layers['layers'])} distinct source layers, "
              f"{len(layers['rebuild_recommendations'])} base rebuild recommendations.", file=out)
        if layers["rebuild_recommendations"]:
            print(REBUILD_GUIDANCE, file=out)
    sla = report["finding_age"].get("sla")
    if sla is not None:
        print(f"SLA: {sla['overdue_findings']} overdue of {sla['applicable_findings']} applicable "
              f"ranked findings; {sla['unknown_age_findings']} with unknown age.", file=out)
    reasons = report["p2_review_reasons"]
    if reasons:
        print("P2 review reasons (actions can overlap): " + ", ".join(
            f"{key}={count}" for key, count in reasons.items()
        ), file=out)
    exclusions = report["diagnostics"]
    if "finding_assets_without_workload_match" in exclusions:
        print(f"{exclusions['finding_assets_without_workload_match']} ranked assets without a matching workload row.", file=out)
    if "retirement_review" in report:
        review = report["retirement_review"]
        print(f"ECR retirement review found {len(review['candidates'])} candidates and withheld "
              f"{len(review['withheld'])} reviewed images.", file=out)
    for key, unit in (("excluded_closed", "findings"), ("excluded_suppressed", "findings"),
                      ("excluded_finding_type", "findings"), ("excluded_code_vulnerability", "findings"),
                      ("excluded_network_reachability", "findings"), ("excluded_other_finding_type", "findings"),
                      ("excluded_resource_type", "resources"), ("excluded_lambda_package_resource", "resources"),
                      ("excluded_other_package_resource", "resources")):
        if exclusions.get(key):
            print(f"{key}={exclusions[key]} ({unit})", file=out)
    if not report["queue"]:
        print("No supported active package findings in these inputs. Fleet coverage is not implied.", file=out)
        return
    displayed = text_rows(report)
    labels = asset_locations(displayed)
    by_component = rebuild_index(report)
    for group in displayed:
        why = ", ".join(action_reasons(group))
        codes = action_diagnostics(group)
        diagnostic_text = " | diagnostics=" + ", ".join(codes) if codes else ""
        fix = f" -> {terminal(group['fixed_version'])}" if group["fixed_version"] else ""
        if fix and BUNDLED_TOOL in codes:
            fix = f" | scanner-reported component fix={terminal(group['fixed_version'])}"
        surfaces, surface_basis = action_surfaces(group)
        owner = f" | owner={terminal(group['owner'])}" if group["owner"] else ""
        print(f"{group['priority']} {group['action']} {terminal(group['package'])}{fix}"
              f" | evidence={group['evidence_kind']} | reported_version={terminal(group['evidence'][0]['reported_version'])}"
              f"{owner} | {coverage_label(group)}"
              f" | {surfaces} ({surface_basis}) | {why}{diagnostic_text} | {group['id']}", file=out)
        if change := activity.get(group["id"]):
            print("  Since prior capture: " + change["state"].replace("_", " ") + ".", file=out)
        locations = workload_evidence(group)
        for scope, members in locations:
            name = terminal(scope["workload"], limit=None) if scope["status"] == "confirmed" else "unconfirmed"
            asset = scope["asset"]
            locator = f" | {asset['kind']} {labels[asset_key(asset)]}"
            reason = brief_why(group["priority"], members)
            print(f"  workload={name} | {scope['status']}{locator} | {reason}"
                  f" | advisories={terminal(scope_advisories(members), limit=None)}", file=out)
            if scope["verification"]:
                print("    " + scope["verification"], file=out)
            if note := image_deployment_note(scope, members):
                print("    " + note, file=out)
        print_rebuilds(rebuild_scope(group["evidence"], by_component), labels, out)
        for step in group["verification_steps"]:
            print("  - " + step, file=out)


TIMING = {P0: "Act now (P0)", P1: "Next (P1)", P2: "Review (P2)", P3: "Plan (P3)"}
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


def package_labels(nodes):
    labels = set()
    for node in nodes:
        name = terminal(node["name"], limit=None)
        if "version" in node:
            name += "@" + terminal(node["version"], limit=None)
        labels.add(name)
    names = sorted(labels)
    listed = ", ".join(names[:4])
    return f"{listed} (+{len(names) - 4} more in the private JSON output)" if len(names) > 4 else listed


def package_guidance(row):
    context = row.get("package_context", {})
    if options := context.get("reported_fix_versions"):
        advisory = terminal(row["advisory"], limit=None)
        path = f" at {terminal(row['path'], limit=None)}" if row["path"] else ""
        conflict = " The finding also reports no fix available." if context.get("scanner_also_reports_no_fix") else ""
        yield (f"The scanner lists {', '.join(options)} for {advisory}{path}.{conflict} "
               "Check the vendor advisory for your installed release to see whether any applies.")
    if os := context.get("os_support"):
        yield (f"Trivy flags {terminal(os['family'])} {terminal(os['release'])} as past its support window. "
               "Check vendor or extended-support coverage. If coverage has ended, plan a move to a supported release.")
    if dep := context.get("dependency"):
        target = terminal(dep["target"], limit=None)
        source = "Trivy"
        if context.get("build_graph_match") == "exact_installed_copy":
            source = "The image build graph"
            yield "The build graph matches this installed path and version in the same platform image."
        if parents := dep.get("parents"):
            yield f"In {target}, these packages depend on this copy: {package_labels(parents)}."
        if dep["package"].get("relationship") == "direct":
            yield (f"{source} marks this as a direct dependency in {target}. "
                   "Check its version range in the project or workspace manifest.")
        if direct := dep.get("direct_introducers"):
            yield (f"From {target}, trace this copy to {package_labels(direct)}. "
                   "Check the allowed ranges in the project or workspace manifest.")
        elif dep["package"].get("relationship") != "direct":
            yield f"Use the project dependency tree for {target} to locate the declaration you control."
        if dep.get("search_limited"):
            yield f"Check the full dependency tree for {target}. The report exceeded the lookup limit."
    elif row["evidence_kind"] == "declared_manifest":
        yield "Check the source manifest and lockfile to see which dependency selects this version."
    elif context.get("build_graph_match") == "unconfirmed":
        yield "The supplied build evidence could not identify a parent for this installed copy. Check its source declaration."
    elif row["evidence_kind"] == "installed":
        yield "Trace this installed copy to the dependency declaration or build that supplied it."
    elif row["evidence_kind"] == "binary":
        yield "Locate the build or upstream distribution that supplied this binary."


CHECK_BASE_LINEAGE = "Check build lineage for copies without a verified base build."
MISSING_INVENTORY = SCOPE_GAPS["inventory_missing"]
BRIEF_SHARED_CHECKS = {
    MISSING_INVENTORY + CONFIRM_DEPLOYMENT + ".": "inventory",
    MISSING_INVENTORY + CONFIRM_DEPLOYMENT + " before checking a workload control.": "mitigation inventory",
    MISSING_INVENTORY + USAGE_ONLY + CONFIRM_DEPLOYMENT + ".": "image usage without inventory",
    MISSING_INVENTORY + USAGE_ONLY + CONFIRM_DEPLOYMENT + " before checking a workload control.":
        "mitigation image usage without inventory",
    SURFACE_CHECKS["ecr_image_build"]: "image rebuild",
    SURFACE_CHECKS["container_image_build"]: "container rebuild",
    CHECK_BASE_LINEAGE: "base lineage",
    GUIDANCE["image_kernel_package_scope"]: "image kernel packages",
    INFERRED_CHILD_CHECK: "platform-inferred digest",
    PACKAGE_EXECUTION_CHECK: "package execution",
}


def shared_brief_checks(cards):
    counts = Counter()
    for group, scopes, rebuilds in cards:
        checks = set(group["verification_steps"])
        checks.update(scope["verification"] for scope, _ in scopes)
        if any(image_deployment_note(scope, members) for scope, members in scopes):
            checks.add(PACKAGE_EXECUTION_CHECK)
        if any(not part["rebuild"] for part in rebuilds):
            checks.add(CHECK_BASE_LINEAGE)
        counts.update(check for check in checks if check in BRIEF_SHARED_CHECKS)
    return {check: counts[check] for check in BRIEF_SHARED_CHECKS if counts[check] > 1}


BRIEF_LIMIT = 3


def sample_labels(values):
    values = list(dict.fromkeys(values))
    label = ", ".join(values[:BRIEF_LIMIT])
    omitted = len(values) - BRIEF_LIMIT
    return f"{label} (+{omitted} more)" if omitted > 0 else label


def workload_sample(workloads):
    ordered = sorted(workloads, key=lambda item: (item[2], *item[:2]))
    labels = [terminal(name) for _, _, name in ordered[:BRIEF_LIMIT]]
    omitted = len(ordered) - len(labels)
    return ", ".join(labels) + (f" (+{omitted} more)" if omitted else "")


def brief_capture(members, confirmed, stream):
    counts = {(row["context_observed_at"], row["observed_running_tasks"]) for row in members
              if "observed_running_tasks" in row}
    for observed_at, count in sorted(counts)[:BRIEF_LIMIT]:
        unit = "task" if count == 1 else "tasks"
        suffix = "" if confirmed else " This count cannot establish current deployment."
        print(f"    Capture: {count} running {unit} observed at {observed_at}.{suffix}", file=stream)
    if confirmed and "observed_running_tasks" in members[0]:
        revisions = members[0].get("task_definition_counts", {})
        parts = [f"{terminal(name)} ({n})" for name, n in sorted(revisions.items())]
        missing = members[0]["observed_running_tasks"] - sum(revisions.values())
        if missing:
            parts.append(f"revision unreported ({missing})")
        print("    Tasks by definition at capture: " + sample_labels(parts) + ".", file=stream)


def brief_locations(group, scopes, shared, labels, stream, *, pooled_patch=False):
    # Keep materially different scope evidence separate, but collapse the same facts on the same artifact.
    locations = {}
    live, inferred, uncertain, checks, notes = set(), set(), set(), set(), set()
    for scope, members in scopes:
        asset = scope["asset"]
        verification = scope["verification"]
        name, status = scope["workload"], scope["status"]
        confirmed = status == "confirmed"
        if confirmed:
            observed = inferred if verification == INFERRED_CHILD_CHECK else live
            observed.add((asset["account"], asset["region"], name))
        else:
            uncertain.add(asset_key(asset))
        if verification:
            checks.add(verification)
        if note := image_deployment_note(scope, members):
            notes.add(note)
        omit = (STATUS_GAP_CODES[status],) if verification and status in STATUS_GAP_CODES else ()
        rules = CARD_RULE_TEXT if group.get("multiple_fixes") else RULE_TEXT
        reason = brief_why(group["priority"], members, omit_gaps=omit, rules=rules)
        paths = tuple(sorted({row["path"] for row in members if row["path"] and row["path"].strip()}))
        hints = tuple(dict.fromkeys(hint for row in members for hint in package_guidance(row)))
        local_priority = min(row["priority"] for row in members)
        key = (local_priority, asset_key(asset), status, verification, reason, paths, hints)
        locations.setdefault(key, []).append((name, members))

    if len(live) > 1 or (live and inferred):
        print(f"  Deployed on {len(live)} workload{'s' if len(live) != 1 else ''}: "
              + workload_sample(live), file=stream)
    if inferred:
        print(f"  Possible child-digest match on {len(inferred)} workload{'s' if len(inferred) != 1 else ''}: "
              + workload_sample(inferred), file=stream)
    if (live or inferred) and uncertain:
        print(f"  Deployment also unresolved for {len(uncertain)} asset(s) in this change.", file=stream)
    elif not (live or inferred) and len(locations) > BRIEF_LIMIT:
        print("  Workload deployment is unconfirmed.", file=stream)

    samples = sorted(locations.items(), key=lambda item: item[0][0])[:BRIEF_LIMIT]
    why_groups, hint_groups = defaultdict(list), defaultdict(list)
    for index, ((_, _, _, _, reason, _, hints), _) in enumerate(samples, 1):
        if reason:
            why_groups[reason].append(index)
        for hint in hints[:BRIEF_LIMIT]:
            hint_groups[hint].append(index)
    repeated = [(label, wording, indices)
                for label, groups in (("Why", why_groups), ("Where to look", hint_groups))
                for wording, indices in groups.items() if len(indices) > 1]
    referenced = {index for _, _, indices in repeated for index in indices}
    for index, ((_, asset, status, verification, reason, paths, hints), entries) in enumerate(samples, 1):
        names = sample_labels(terminal(name) for name, _ in entries if name is not None)
        if len(entries) > 1 and len(locations) == 1 and (len(live) > 1 or inferred):
            names = "affected asset"
        marker = ""
        if verification == INFERRED_CHILD_CHECK:
            marker = " [platform-inferred digest]"
        elif verification:
            marker = " [" + status.replace("_", " ") + "]"
        elif PACKAGE_EXECUTION_CHECK in shared and any(
            image_deployment_note({"status": status, "verification": None}, members) for _, members in entries
        ):
            marker = " [deployment observed]"
        scope_label = f" [scope {index}]" if index in referenced else ""
        print(f"  Where: {names or 'Workload unconfirmed'} ({labels[asset]}){marker}{scope_label}", file=stream)
        if reason and len(why_groups[reason]) == 1:
            print(f"    Why: {reason}", file=stream)
        if paths:
            print("    Reported path: " + sample_labels(terminal(path, limit=None) for path in paths), file=stream)
        if pooled_patch:
            advisories = sorted({row["advisory"] for _, members in entries for row in members})
            names = ", ".join(
                terminal(advisory, limit=None) if len(advisory) <= 128 else "[see private JSON]"
                for advisory in advisories[:BRIEF_LIMIT])
            if len(advisories) > BRIEF_LIMIT:
                names += f" (+{len(advisories) - BRIEF_LIMIT} more in private JSON)"
            print("    Advisories: " + names, file=stream)
        for hint in hints[:BRIEF_LIMIT]:
            if len(hint_groups[hint]) == 1:
                print(f"    Where to look: {hint}", file=stream)
        if len(hints) > BRIEF_LIMIT:
            print(f"    {len(hints) - BRIEF_LIMIT} more package checks in private JSON.", file=stream)
        if len(entries) == 1:
            brief_capture(entries[0][1], status == "confirmed", stream)
        elif any("observed_running_tasks" in row for _, members in entries for row in members):
            print("    Per-workload captures and task revisions are in private JSON.", file=stream)

    for label, wording, indices in repeated:
        scopes_label = ", ".join(map(str, indices))
        print(f"  {label}: {wording} [scopes {scopes_label}]", file=stream)

    if len(locations) > BRIEF_LIMIT:
        print(f"  {len(locations) - BRIEF_LIMIT} more scope groups in private JSON; match the action ID.", file=stream)
    for check in sorted(checks - shared.keys()):
        print(f"    {check}", file=stream)
    if PACKAGE_EXECUTION_CHECK in shared:
        notes.clear()
    if len(notes) > 1:
        notes.discard(PACKAGE_EXECUTION_CHECK)
    for note in sorted(notes):
        print(f"    {note}", file=stream)


def brief_rebuilds(parts, labels, shared, stream):
    builds, unconfirmed = {}, set()
    for part in parts:
        location = labels[asset_key(part["asset"])]
        if build := part["rebuild"]:
            key = (build["base_target"], build["base_owner"], build["base_manifest_digest"], part["path"] or "")
            builds.setdefault(key, set()).add(location)
        else:
            unconfirmed.add(location)
    for target, owner, digest, path in sorted(builds)[:BRIEF_LIMIT]:
        label = f" for {terminal(path, limit=None)}" if path.strip() else ""
        covered = sample_labels(sorted(builds[(target, owner, digest, path)]))
        print(f"    Base build{label}: {terminal(target, limit=None)} "
              f"(owner {terminal(owner, limit=None)}, base {short_digest(digest)}). "
              f"Covers {covered}. Verify the covered image(s) after rebuilding.", file=stream)
    if len(builds) > BRIEF_LIMIT:
        print(f"    {len(builds) - BRIEF_LIMIT} more verified base build entries in private JSON.", file=stream)
    if unconfirmed:
        locations = sample_labels(sorted(unconfirmed))
        check = "" if CHECK_BASE_LINEAGE in shared else " " + CHECK_BASE_LINEAGE
        print(f"    Unconfirmed base copies on {locations}.{check}", file=stream)


def no_fix_card_key(group, history_state):
    """A presentation key only; never imply a shared operational change without routing evidence."""
    if (group["action"] not in {"MITIGATE", "VERIFY_FIX"} or group["change_target"]
            or group["fixed_version"] is not None or len(group["advisories"]) != 1
            or any("fix_observation" in row or "unverified_resource" in row for row in group["evidence"])):
        return ("action", group["id"])
    evidence = frozenset(
        (row["scanner"], row["asset"]["kind"], row["manager"], row["arch"], row["epoch"], row["release"],
         row["reported_version"], row["path"], row["remediation_surface"], row["severity"], row["priority"],
         row.get("affected_cpe"), tuple(row["reasons"]), tuple(package_guidance(row)),
         bool(row.get("source_layer_hash")), row["remediation_evidence"]["basis"],
         row["workload_live_confirmed"], row["asset_live_positive"], row.get("image_identity_basis"),
         row["exposure"], row["criticality"], row["privileged"])
        for row in group["evidence"]
    )
    return (group["action"], group["priority"], group["owner"], group["package"], group["evidence_kind"],
            group["advisories"][0], group["overdue_findings"], group["sla_unknown_age_findings"],
            history_state, tuple(group["verification_steps"]), evidence)


def image_copy(row, *, allow_installed_python=False):
    """Comparable copy coordinates, without conflating different scanner or path evidence."""
    if (row["remediation_surface"] not in {"container_image_build", "ecr_image_build"}
            or row["remediation_evidence"]["basis"] not in BOUND_BASES or "unverified_resource" in row):
        return None
    manager, arch = row["manager"], row["arch"]
    installed_python = (
        allow_installed_python and row["scanner"] == "inspector" and row["evidence_kind"] == "installed"
        and inspector_language_label(manager, "installed") == "PYTHON"
    )
    if any(not value or value.lower() in UNKNOWN_VALUE for value in
           (row["package"], manager, row["reported_version"], row["advisory"])):
        return None
    if not (installed_python and arch is None) and (not arch or arch.lower() in UNKNOWN_VALUE):
        return None
    if (row["path"] is not None and not file_locator_parts(row["path"])
            or row["epoch"] is not None and type(row["epoch"]) is not int
            or row["release"] is not None and not isinstance(row["release"], str)):
        return None
    # The installed metadata, not the scanner's Python alias, identifies this copy.
    return (row["scanner"], row["package"], "PYTHON" if installed_python else manager, arch,
            row["epoch"], row["reported_version"],
            row["release"], row["path"], row["evidence_kind"], row.get("source_layer_hash"), row.get("affected_cpe"))


def patch_card_key(group, history_state):
    """Only compare reports for one OS package on one digest, never a whole build target."""
    separate = ("action", group["id"])
    if group["assets"] != 1:
        return separate
    copies = set()
    workloads = set()
    for row in group["evidence"]:
        copy = image_copy(row)
        if not copy or (row["evidence_kind"] != "os_database"
                        and not (row["scanner"] == "inspector" and row["manager"] == "OS")):
            return separate
        copies.add((asset_key(row["asset"]), copy))
        workloads.add((row["workload"], row["owner"], row["change_target"], row.get("image_identity_basis")))
    if len(copies) != 1:
        return separate
    return ("image_package", copies.pop(), frozenset(workloads), history_state)


def unmatched_patch_key(group, history_state):
    """Match a candidate, not a build. A stale, inferred or inactive mapping is not a missing mapping."""
    if group["assets"] != 1 or group["owner"] or group["change_target"]:
        return None
    evidence = set()
    for row in group["evidence"]:
        if (row["context_state"] != "missing" or row["workload"] or row["workload_live_confirmed"]
                or row.get("image_identity_basis") or "fix_observation" in row):
            return None
        copy = image_copy(row, allow_installed_python=True)
        if not copy:
            return None
        asset = row["asset"]
        repository, digest = image_parts(asset["id"])
        if not repository or not digest:
            return None
        evidence.add((asset["kind"], asset["account"], asset["region"], repository, copy,
                      row["remediation_evidence"]["basis"],
                      row["severity"], row["priority"], row["kev"], tuple(row["reasons"]), row["asset_live_positive"],
                      tuple(package_guidance(row))))
    return (group["fixed_version"], group["priority"], history_state, group["overdue_findings"],
            group["sla_unknown_age_findings"], tuple(group["verification_steps"]), frozenset(evidence))


def brief_card(siblings):
    first = siblings[0]
    if len(siblings) == 1 or first["action"] != "PATCH":
        return first
    # Queue order supplies the most urgent timing, not a preferred fix. Keep all IDs and
    # count each finding once even if several workloads or targets reference it.
    rows = [row for group in siblings for row in group["evidence"]]
    findings = {row["finding_ref"]: row for row in rows}
    age = age_summary(findings.values(), first["overdue_findings"] is not None)
    sla = age.get("sla", {})
    assets = {asset_key(row["asset"]) for row in rows}
    multiple_fixes = len(assets) == 1
    return dict(first, fixed_version=None if multiple_fixes else first["fixed_version"],
                multiple_fixes=multiple_fixes, evidence=rows, findings=len(findings), assets=len(assets),
                overdue_findings=sla.get("overdue_findings"), sla_unknown_age_findings=sla.get("unknown_age_findings"),
                verification_steps=verification_steps(rows))


BRIEF_FIX_LIMIT = 8


def brief_fix_urgency(row):
    return row["priority"], row["kev"] is not True


def brief_card_actions(group, siblings):
    """The original actions whose IDs are printed on this card, in display order."""
    if group.get("multiple_fixes"):
        ordered = sorted(siblings, key=lambda item: min(map(brief_fix_urgency, item["evidence"])))
        return ordered[:BRIEF_FIX_LIMIT]
    if group["action"] == "PATCH":
        return siblings[:BRIEF_FIX_LIMIT]
    return siblings[:1]


def brief_fixes(shown, total, stream):
    """List candidates in urgency order, not version order. Never print a truncated pin."""
    def label(value):
        return terminal(value, limit=None) if len(value) <= 128 else "[see action in private JSON]"

    print("  Scanner-reported fixes by advisory:", file=stream)
    for item in shown:
        ranks = {}
        for row in item["evidence"]:
            name = row["advisory"]
            rank = brief_fix_urgency(row)
            if name not in ranks or rank < ranks[name]:
                ranks[name] = rank
        names = sorted(ranks, key=lambda name: (ranks[name], name))
        advisories = ", ".join(f"{label(name)} [{ranks[name][0][:2]}]" for name in names[:BRIEF_LIMIT])
        if len(names) > BRIEF_LIMIT:
            advisories += f" (+{len(names) - BRIEF_LIMIT} more in private JSON)"
        print(f"    {advisories}: {label(item['fixed_version'])} "
              f"(action {item['priority'][:2]}; Action ID: {item['id']})", file=stream)
    if total > len(shown):
        print(f"    {total - len(shown)} more fixes in private JSON; use the first action ID "
              "to match the full asset, package copy and workload scope.", file=stream)


def brief_card_sets(queue, history):
    cards = {}
    for group in queue:
        state = history.get(group["id"], {}).get("state")
        key = patch_card_key(group, state) if group["action"] == "PATCH" else no_fix_card_key(group, state)
        cards.setdefault(key, []).append(group)
    # Keep a multi-fix card intact. Only pool single candidates after that first pass.
    combined, result = {}, []
    for siblings in cards.values():
        group = siblings[0]
        if len(siblings) == 1 and group["action"] == "PATCH":
            key = unmatched_patch_key(group, history.get(group["id"], {}).get("state"))
            if key is not None:
                if key in combined:
                    combined[key].append(group)
                    continue
                combined[key] = siblings
        result.append(siblings)
    return result


def action_scope_keys(group):
    # Display scopes omit stale workload names; count underlying identities instead.
    return {(asset_key(row["asset"]), row["workload"]) for row in group["evidence"]}


def ec2_card(group):
    return all(row["asset"]["kind"] == EC2 for row in group["evidence"])


def brief_sections(card_sets, inventory):
    """Urgency wins before either the deployment partition or the card limit."""
    now, next_up, primary, hosts, inferred, unconfirmed = [], [], [], [], [], []
    for siblings in card_sets:
        first = siblings[0]
        if first["priority"] == P0:
            now.append(siblings)
        elif first["priority"] == P1:
            next_up.append(siblings)
        elif ec2_card(first):
            hosts.append(siblings)
        elif inventory != "provided" or any(
            row["asset"]["kind"] not in IMAGE_KINDS or observed(row) for row in first["evidence"]
        ):
            primary.append(siblings)
        elif any(row["workload_live_confirmed"] for row in first["evidence"]):
            inferred.append(siblings)
        else:
            unconfirmed.append(siblings)
    return [(None, now + next_up), (None, primary), ("EC2 host changes", hosts),
            ("Images with only platform-inferred matches", inferred),
            ("Images without a confirmed workload", unconfirmed)]


def print_section_summary(sections, limit, stream):
    """Count changes separately from cards, including urgent cards outside the cutoff."""
    omitted = sections[0][1][limit:]
    if omitted:
        urgent = [group for siblings in omitted for group in siblings if group["priority"] in {P0, P1}]
        tiers = Counter(group["priority"] for group in urgent)
        ids = sample_labels(group["id"] for group in urgent)
        print(f"Urgent changes beyond the card limit: {tiers[P0]} P0, {tiers[P1]} P1. "
              f"Check these action IDs in private JSON: {ids}.", file=stream)
    for title, section in sections:
        shown = min(limit, len(section))
        limit -= shown
        if not title or not section:
            continue
        changes = sum(map(len, section))
        noun = "change" if changes == 1 else "changes"
        unit = "card" if len(section) == 1 else "cards"
        print(f"{title} (P2/P3): {changes} proposed {noun}. Showing {shown} of {len(section)} {unit}.", file=stream)


def brief_selection(report):
    history = report.get("delta", {}).get("actions")
    changes = history["changes"] if history and history["state"] == "compared" else {}
    card_sets = brief_card_sets(report["queue"], changes)
    sections = brief_sections(card_sets, report["sources"]["inventory"])
    selected, headings = [], {}
    limit = report["policy"]["top"]
    for title, section in sections:
        if title and section:
            headings[len(selected)] = title
        selected.extend(section[:limit - len(selected)])
        if len(selected) == limit:
            break
    return card_sets, sections, selected, headings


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


def brief(report, stream):
    print_impact(report, stream)
    actions = len(report["queue"])
    action_noun = "change" if actions == 1 else "changes"
    card_sets, sections, selected, headings = brief_selection(report)
    groups = [brief_card(siblings) for siblings in selected]
    if len(card_sets) != actions:
        unit = "card" if len(card_sets) == 1 else "cards"
        print(f"Showing {len(groups)} of {len(card_sets)} brief {unit} for {actions} proposed {action_noun}. "
              "Some checks share a card. The JSON keeps each change separately.", file=stream)
    elif groups:
        print(f"Showing {len(groups)} of {actions} proposed {action_noun}.", file=stream)
    findings = report["diagnostics"]["distinct_findings_ranked"]
    ratio = f"{findings / actions:.2f}" if actions else "not applicable (no proposed changes)"
    print(f"Full queue: {findings} distinct ranked finding{'s' if findings != 1 else ''} / {actions} proposed {action_noun}. "
          f"Findings per proposed change: {ratio}.", file=stream)
    if actions > 1:
        print(FINDING_OVERLAP_NOTE, file=stream)
    suppressed = report["diagnostics"].get("excluded_suppressed", 0)
    print(f"Suppressed finding records excluded from these inputs: {suppressed}.", file=stream)
    if suppressed:
        print("These inputs do not establish suppression reasons or review dates.", file=stream)
    print_suppression_review(report, stream)
    print_protected_image_findings(report, stream)
    print_coverage_gaps(report, stream)
    activity = report_action_history(report, stream)
    report_layer_advisories(report, stream)
    if not groups:
        print("No supported active package findings in these inputs.", file=stream)
        return
    by_component = rebuild_index(report)
    if by_component:
        count = len(report["base_layers"]["rebuild_recommendations"])
        unit = "rebuild" if count == 1 else "rebuilds"
        print(f"Verified base {unit} covering package changes in the full queue: {count}.", file=stream)
    print(f"Grouped changes in the full queue: {counted_groups(report['queue'])}.", file=stream)
    print_section_summary(sections, report["policy"]["top"], stream)
    labels_by_asset = asset_locations(groups)
    cards = [(group, workload_evidence(group), rebuild_scope(group["evidence"], by_component))
             for group in groups]
    shared = shared_brief_checks(cards)
    if shared:
        print("Shared checks for the cards below:", file=stream)
        for check, count in shared.items():
            print(f"  {BRIEF_SHARED_CHECKS[check]} ({count} cards): {check}", file=stream)
    for index, ((group, scopes, rebuilds), siblings) in enumerate(zip(cards, selected, strict=True)):
        if heading := headings.get(index):
            print(f"\n{heading}:", file=stream, end="")
        package = terminal(group["package"], limit=None)
        version = terminal(group["evidence"][0]["reported_version"], limit=None)
        multiple_fixes = group.get("multiple_fixes")
        bundled_tool = BUNDLED_TOOL in action_diagnostics(group)
        if bundled_tool:
            action = BUNDLED_TOOL_NEXT
        elif multiple_fixes:
            action = "Check which vendor release covers every advisory. A higher version alone is not proof"
        elif group["action"] == "PATCH":
            action = "Review the update to " + terminal(group["fixed_version"], limit=None)
        elif group["action"] == "MITIGATE":
            action = "Check whether temporary protection is available"
        else:
            action = "Verify whether a fixed version applies"
        host = " [EC2 host]" if group["priority"] in {P0, P1} and ec2_card(group) else ""
        print(f"\n{TIMING[group['priority']]} | {package} (reported {version}){host}", file=stream)
        pooled = group["action"] == "PATCH" and len(siblings) > 1 and not multiple_fixes
        if pooled:
            print(f"  {coverage_label(group, 'image')}. Same candidate, separate changes. "
                  "No shared change target was established.", file=stream)
            if any(row["arch"] is None for row in group["evidence"]):
                print("  Architecture not reported. Check the build for each image.", file=stream)
        else:
            print(f"  {coverage_label(group)}", file=stream)
        if change := activity.get(group["id"]):
            print("  Since prior capture: " + change["state"].replace("_", " ") + ".", file=stream)
        print(f"  Next step: {action}.", file=stream)
        # A sampled scope may omit version guidance, so the advisory always belongs on the card.
        if multiple_fixes:
            brief_fixes(brief_card_actions(group, siblings), len(siblings), stream)
        elif group["action"] != "PATCH":
            print(f"  Advisory: {terminal(group['advisories'][0], limit=None)}", file=stream)
        if group.get("overdue_findings"):
            unit = "card" if multiple_fixes or pooled else "change"
            print(f"  Findings past your SLA in this {unit}: {group['overdue_findings']}", file=stream)
        if unknown := group.get("sla_unknown_age_findings"):
            noun = "finding" if unknown == 1 else "findings"
            print(f"  Cannot check the SLA for {unknown} {noun} with unknown age. "
                  "Verify the scanner's first observation time.", file=stream)
        if group["change_target"]:
            print(f"  Change target: {terminal(group['change_target'], limit=None)}", file=stream)
        brief_locations(group, scopes, shared, labels_by_asset, stream, pooled_patch=pooled)
        brief_rebuilds(rebuilds, labels_by_asset, shared, stream)
        if bundled_tool:
            print("  Evidence: Likely bundled binary; the executable path is an unverified clue.", file=stream)
        elif group["evidence_kind"] == "declared_manifest":
            print("  Evidence: A manifest declares this version. The installed version is unconfirmed.", file=stream)
        elif group["evidence_kind"] in {"installed", "os_database"}:
            print("  Evidence: The scanner identified this version as installed.", file=stream)
        for step in group["verification_steps"]:
            if step not in shared and not (bundled_tool and step == GUIDANCE[BUNDLED_TOOL]):
                print(f"  Verify: {step}", file=stream)
        if multiple_fixes:
            continue  # Each fixed version above carries its own action ID.
        shown = brief_card_actions(group, siblings)
        if pooled:
            ids = ", ".join(item["id"] for item in shown)
            more = len(siblings) - len(shown)
            suffix = f" (+{more} more in private JSON)" if more > 0 else ""
            print(f"  Action IDs: {ids}{suffix}", file=stream)
            continue
        if len(siblings) > 1:
            shown_scopes = action_scope_keys(group)
            other_scopes = set().union(*(action_scope_keys(sibling) for sibling in siblings[1:]))
            remaining = len(other_scopes - shown_scopes)
            more = (f"{remaining} more scope{'s' if remaining != 1 else ''} in private JSON; "
                    if remaining else "Same scope; ")
            print(f"  {more}{len(siblings)} separate action IDs. No shared change target was established.", file=stream)
        print(f"  Action ID: {shown[0]['id']}", file=stream)


def render(report, format_, stream, *, route_filter=None):
    if format_ == "brief":
        brief(report, stream)
    elif format_ == "text":
        summary(report, stream)
    elif format_ == "snapshot-json":
        json.dump(report["finding_snapshot"], stream, separators=(",", ":"), allow_nan=False)
        stream.write("\n")
    elif format_ in {"markdown", "csv", "csv-detail", "summary-csv"}:
        handoff(report, format_, stream, route_filter)
    else:
        payload = report if format_ == "json" else metrics(report)
        json.dump(payload, stream, indent=2 if format_ == "json" else None, allow_nan=False)
        stream.write("\n")
