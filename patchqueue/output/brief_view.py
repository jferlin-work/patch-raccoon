"""Human-readable cards with sampled scopes and shared checks."""

from collections import Counter, defaultdict
from typing import NamedTuple

from ..diagnostics import BUNDLED_TOOL, BUNDLED_TOOL_NEXT, GUIDANCE, SURFACE_CHECKS
from ..triage import P0, P1, P2, P3
from .cards import (
    action_scope_keys, brief_card, brief_card_actions, brief_fix_urgency, brief_selection, ec2_card,
    package_guidance,
)
from .common import (
    BRIEF_LIMIT, CARD_RULE_TEXT, CONFIRM_DEPLOYMENT, FINDING_OVERLAP_NOTE, INFERRED_CHILD_CHECK,
    PACKAGE_EXECUTION_CHECK, RULE_TEXT, SCOPE_GAPS, STATUS_GAP_CODES, USAGE_ONLY, action_diagnostics,
    asset_key, asset_locations, brief_why, counted_groups, coverage_label, image_deployment_note,
    overdue_line, rebuild_index, rebuild_scope, sample_labels, short_digest, terminal, workload_evidence,
)
from .overview import (
    print_coverage_gaps, print_impact, print_protected_image_findings, print_suppression_review,
    report_action_history, report_layer_advisories,
)


TIMING = {P0: "Act now (P0)", P1: "Next (P1)", P2: "Review (P2)", P3: "Plan (P3)"}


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


class _Location(NamedTuple):
    """Merge workloads in the brief only when all displayed evidence agrees."""

    priority: str
    asset: tuple[str, ...]
    status: str
    verification: str | None
    reason: str
    paths: tuple[str, ...]
    hints: tuple[str, ...]


def _location_key(group, scope, members):
    status, verification = scope["status"], scope["verification"]
    omit = (STATUS_GAP_CODES[status],) if verification and status in STATUS_GAP_CODES else ()
    rules = CARD_RULE_TEXT if group.get("multiple_fixes") else RULE_TEXT
    reason = brief_why(group["priority"], members, omit_gaps=omit, rules=rules)
    paths = tuple(sorted({row["path"] for row in members if row["path"] and row["path"].strip()}))
    hints = tuple(dict.fromkeys(hint for row in members for hint in package_guidance(row)))
    local_priority = min(row["priority"] for row in members)
    return _Location(local_priority, asset_key(scope["asset"]), status, verification, reason, paths, hints)


def _print_deployment(live, inferred, uncertain, location_count, stream):
    if len(live) > 1 or (live and inferred):
        print(f"  Deployed on {len(live)} workload{'s' if len(live) != 1 else ''}: "
              + workload_sample(live), file=stream)
    if inferred:
        print(f"  Possible child-digest match on {len(inferred)} workload{'s' if len(inferred) != 1 else ''}: "
              + workload_sample(inferred), file=stream)
    if (live or inferred) and uncertain:
        print(f"  Deployment also unresolved for {len(uncertain)} asset(s) in this change.", file=stream)
    elif not (live or inferred) and location_count > BRIEF_LIMIT:
        print("  Workload deployment is unconfirmed.", file=stream)


def _print_location_sample(locations, shared, labels, stream, *, summarize_names, pooled_patch):
    # Deduplicate only within the visible sample; hidden rows cannot explain a printed scope marker.
    samples = sorted(locations.items(), key=lambda item: item[0].priority)[:BRIEF_LIMIT]
    why_groups, hint_groups = defaultdict(list), defaultdict(list)
    for index, (place, _) in enumerate(samples, 1):
        if place.reason:
            why_groups[place.reason].append(index)
        for hint in place.hints[:BRIEF_LIMIT]:
            hint_groups[hint].append(index)
    repeated = [(label, wording, indices)
                for label, groups in (("Why", why_groups), ("Where to look", hint_groups))
                for wording, indices in groups.items() if len(indices) > 1]
    referenced = {index for _, _, indices in repeated for index in indices}
    for index, (place, entries) in enumerate(samples, 1):
        names = sample_labels(terminal(name) for name, _ in entries if name is not None)
        if len(entries) > 1 and summarize_names:
            names = "affected asset"
        marker = ""
        if place.verification == INFERRED_CHILD_CHECK:
            marker = " [platform-inferred digest]"
        elif place.verification:
            marker = " [" + place.status.replace("_", " ") + "]"
        elif PACKAGE_EXECUTION_CHECK in shared and any(
            image_deployment_note({"status": place.status, "verification": None}, members) for _, members in entries
        ):
            marker = " [deployment observed]"
        scope_label = f" [scope {index}]" if index in referenced else ""
        print(f"  Where: {names or 'Workload unconfirmed'} ({labels[place.asset]}){marker}{scope_label}", file=stream)
        if place.reason and len(why_groups[place.reason]) == 1:
            print(f"    Why: {place.reason}", file=stream)
        if place.paths:
            print("    Reported path: " + sample_labels(terminal(path, limit=None) for path in place.paths), file=stream)
        if pooled_patch:
            advisories = sorted({row["advisory"] for _, members in entries for row in members})
            names = ", ".join(
                terminal(advisory, limit=None) if len(advisory) <= 128 else "[see private JSON]"
                for advisory in advisories[:BRIEF_LIMIT])
            if len(advisories) > BRIEF_LIMIT:
                names += f" (+{len(advisories) - BRIEF_LIMIT} more in private JSON)"
            print("    Advisories: " + names, file=stream)
        for hint in place.hints[:BRIEF_LIMIT]:
            if len(hint_groups[hint]) == 1:
                print(f"    Where to look: {hint}", file=stream)
        if len(place.hints) > BRIEF_LIMIT:
            print(f"    {len(place.hints) - BRIEF_LIMIT} more package checks in private JSON.", file=stream)
        if len(entries) == 1:
            brief_capture(entries[0][1], place.status == "confirmed", stream)
        elif any("observed_running_tasks" in row for _, members in entries for row in members):
            print("    Per-workload captures and task revisions are in private JSON.", file=stream)

    for label, wording, indices in repeated:
        scopes_label = ", ".join(map(str, indices))
        print(f"  {label}: {wording} [scopes {scopes_label}]", file=stream)

    if len(locations) > BRIEF_LIMIT:
        print(f"  {len(locations) - BRIEF_LIMIT} more scope groups in private JSON; match the action ID.", file=stream)


def brief_locations(group, scopes, shared, labels, stream, *, pooled_patch=False):
    locations = {}
    live, inferred, uncertain, checks, notes = set(), set(), set(), set(), set()
    for scope, members in scopes:
        asset = scope["asset"]
        verification = scope["verification"]
        name, status = scope["workload"], scope["status"]
        if status == "confirmed":
            observed = inferred if verification == INFERRED_CHILD_CHECK else live
            observed.add((asset["account"], asset["region"], name))
        else:
            uncertain.add(asset_key(asset))
        if verification:
            checks.add(verification)
        if note := image_deployment_note(scope, members):
            notes.add(note)
        locations.setdefault(_location_key(group, scope, members), []).append((name, members))

    _print_deployment(live, inferred, uncertain, len(locations), stream)
    summarize_names = len(locations) == 1 and (len(live) > 1 or bool(inferred))
    _print_location_sample(locations, shared, labels, stream, summarize_names=summarize_names,
                           pooled_patch=pooled_patch)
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


def _next_step(group, bundled_tool):
    if bundled_tool:
        return BUNDLED_TOOL_NEXT
    if group.get("multiple_fixes"):
        return "Check which vendor release covers every advisory. A higher version alone is not proof"
    if group["action"] == "PATCH":
        return "Review the update to " + terminal(group["fixed_version"], limit=None)
    if group["action"] == "MITIGATE":
        return "Check whether temporary protection is available"
    return "Verify whether a fixed version applies"


def _print_action_ids(group, siblings, pooled, stream):
    shown = brief_card_actions(group, siblings)
    if pooled:
        ids = ", ".join(item["id"] for item in shown)
        more = len(siblings) - len(shown)
        suffix = f" (+{more} more in private JSON)" if more > 0 else ""
        print(f"  Action IDs: {ids}{suffix}", file=stream)
        return
    if len(siblings) > 1:
        shown_scopes = action_scope_keys(group)
        other_scopes = set().union(*(action_scope_keys(sibling) for sibling in siblings[1:]))
        remaining = len(other_scopes - shown_scopes)
        more = (f"{remaining} more scope{'s' if remaining != 1 else ''} in private JSON; "
                if remaining else "Same scope; ")
        print(f"  {more}{len(siblings)} separate action IDs. No shared change target was established.", file=stream)
    print(f"  Action ID: {shown[0]['id']}", file=stream)


def _print_card(card, siblings, change, shared, labels, stream):
    group, scopes, rebuilds = card
    package = terminal(group["package"], limit=None)
    version = terminal(group["evidence"][0]["reported_version"], limit=None)
    multiple_fixes = group.get("multiple_fixes")
    bundled_tool = BUNDLED_TOOL in action_diagnostics(group)
    action = _next_step(group, bundled_tool)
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
    if change:
        print("  Since prior capture: " + change["state"].replace("_", " ") + ".", file=stream)
    print(f"  Next step: {action}.", file=stream)
    # A sampled scope may omit version guidance, so the advisory always belongs on the card.
    if multiple_fixes:
        brief_fixes(brief_card_actions(group, siblings), len(siblings), stream)
    elif group["action"] != "PATCH":
        print(f"  Advisory: {terminal(group['advisories'][0], limit=None)}", file=stream)
    if group.get("overdue_findings"):
        unit = "card" if multiple_fixes or pooled else "change"
        print(f"  {overdue_line(group, unit)}", file=stream)
    if unknown := group.get("sla_unknown_age_findings"):
        noun = "finding" if unknown == 1 else "findings"
        detail = ("Neither scanner first-observed time nor prior local history applies."
                  if any("age_source" in row for row in group["evidence"])
                  else "Verify the scanner's first observation time.")
        print(f"  Cannot check the SLA for {unknown} {noun} with unknown age. {detail}", file=stream)
    if group["change_target"]:
        print(f"  Change target: {terminal(group['change_target'], limit=None)}", file=stream)
    brief_locations(group, scopes, shared, labels, stream, pooled_patch=pooled)
    brief_rebuilds(rebuilds, labels, shared, stream)
    if bundled_tool:
        print("  Evidence: Likely bundled binary; the executable path is an unverified clue.", file=stream)
    elif group["evidence_kind"] == "declared_manifest":
        print("  Evidence: A manifest declares this version. The installed version is unconfirmed.", file=stream)
    elif group["evidence_kind"] in {"installed", "os_database"}:
        print("  Evidence: The scanner identified this version as installed.", file=stream)
    for step in group["verification_steps"]:
        if step not in shared and not (bundled_tool and step == GUIDANCE[BUNDLED_TOOL]):
            print(f"  Verify: {step}", file=stream)
    if not multiple_fixes:  # Each fixed version above already carries its own action ID.
        _print_action_ids(group, siblings, pooled, stream)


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
    for index, (card, siblings) in enumerate(zip(cards, selected, strict=True)):
        if heading := headings.get(index):
            print(f"\n{heading}:", file=stream, end="")
        group, _, _ = card
        _print_card(card, siblings, activity.get(group["id"]), shared, labels_by_asset, stream)
