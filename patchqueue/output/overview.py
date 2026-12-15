"""Work, impact and coverage summaries. Only metrics() is aggregate-only."""

from collections import Counter

from ..ecr import registry_host
from ..impact import PATCH_LIMIT, SCOPE_LIMIT, impact
from ..inputs import EC2, ECR
from ..work_summary import WORK_CATEGORIES, asset_key as work_asset_key, work_summary
from .common import coverage_label, protected_findings, sample_labels, terminal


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


def print_suppression_review(report, stream):
    if "suppression_review" not in report:
        return
    counts = report["suppression_review"]["counts"]
    print(f"Local suppression review: {counts['matched']} matched; {counts['missing_metadata']} missing metadata; "
          f"{counts['explicit_no_reason']} explicitly blank reason; {counts['past_review']} past review-by. "
          f"{counts['reason_unknown']} reason unknown; {counts['review_by_unknown']} review-by unknown; "
          f"{counts['not_matched']} sidecar entries did not match a supplied suppressed finding.", file=stream)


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
        print("Pass ECS or Kubernetes converter output to --workloads; see docs/ecs.md or docs/kubernetes.md.",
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
