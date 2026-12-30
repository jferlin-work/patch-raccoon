"""Build and verify exact, disclosure-filtered drafts without delivering them."""

import re

from patchqueue.history import TIERS
from patchqueue.inputs import InputError, rows, time
from ..connections import SetupError, target_name, target_spec
from .lifecycle import REVIEW, fingerprint
from .observations import STEPS
from .plan import REVIEWED_OWNER_SOURCES, known
from .privacy import OPAQUE_PROVIDERS, label, opaque_title, ticket_detail_lines
from .providers.api import DeliveryError, checked_provider_assignees, integer_id

APPROVAL = "patch-raccoon/group-ticket-approval/v1"
ID = re.compile("[0-9a-f]{20}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}")
SLA = {"unconfigured", "past limit", "none confirmed overdue"}
KINDS = {"change": "Review remediation", "retirement": "Review artifact retirement",
         "exception": "Review patch exception", "verify_base_image": "Verify base image"}
MAX_WRITES = 50
MAX_ISSUE_LABELS = 16
MAX_BATCH_LABELS = MAX_WRITES * 4
MAX_GROUP_SUMMARIES = 3


def checked_labels(values, *, limit=MAX_ISSUE_LABELS):
    if (not isinstance(values, list) or len(values) > limit or
            any(not label(item, LABEL) for item in values) or len(set(values)) != len(values)):
        raise InputError("Invalid or duplicate approved labels.")
    return sorted(values)


def checked_assignees(dest, values):
    if not isinstance(values, list) or len(values) > MAX_WRITES or len(set(values)) != len(values):
        raise InputError("Invalid or duplicate approved assignees.")
    if not values:
        return []
    jira_local = dest["type"] == "jira" and dest.get("edition") == "self-managed"
    try:
        return sorted({checked_provider_assignees(dest["type"], jira_local, [item])[0] for item in values})
    except DeliveryError as exc:
        raise InputError(str(exc)) from None


def group_display_settings(dest, value):
    if (not isinstance(value, dict) or set(value) - {"actions", "distinct_findings"}
            or any(type(v) is not int or not 1 <= v <= 10_000_000 for v in value.values())):
        raise InputError("Group display thresholds must be integers from 1 through 10,000,000.")
    if value and (dest["type"] != "github" or dest.get("detail", "reference-only") == "reference-only"):
        raise InputError("Group display thresholds require elevated private GitHub detail.")
    return value


def group_summary_lines(dest, issue, actions, *, legacy=False, display=None):
    display = display or {}
    action_count = len(actions)
    finding_count = len(set(issue["finding_refs"])) if "distinct_findings" in display else None
    large = (action_count >= display.get("actions", MAX_GROUP_SUMMARIES + 1)
             or (finding_count is not None and finding_count >= display["distinct_findings"]))
    if legacy or (not large and action_count <= MAX_GROUP_SUMMARIES):
        summaries = list(dict.fromkeys(tuple(ticket_detail_lines(dest, action)) for action in actions))
        return [line for summary in summaries[:5] for line in summary] + (
            ["Additional change details remain in the private plan."] if len(summaries) > 5 else [])
    # Summaries are already disclosure-filtered. Rank a repeated summary once,
    # using its highest-ranked constituent, rather than adding overlapping counts.
    summary_ranks = {}
    for action in actions:
        summary = tuple(ticket_detail_lines(dest, action))
        rank = (action["priority"], -action["evidence"]["findings"], summary)
        summary_ranks[summary] = min(rank, summary_ranks.get(summary, rank))
    summaries = sorted(summary_ranks, key=summary_ranks.get)
    lines = []
    if large:
        lines.append(f"Grouped actions: {action_count}.")
        if dest["detail"] == "full-evidence":
            lines.append(f"Distinct input findings across this group: {len(set(issue['finding_refs']))}.")
    shown = min(MAX_GROUP_SUMMARIES, len(summaries))
    lines.append(f"Showing {shown} of {len(summaries)} distinct action summaries; full group in the private plan.")
    for i, summary in enumerate(summaries[:shown], 1):
        lines.append(f"Action summary {i}:")
        lines.extend(summary)
    return lines


def draft(dest, issue, approved_labels, as_of, *, approved_assignees=(), legacy=False, display=None):
    kind = issue["kind"]
    if kind not in KINDS or issue["priority"] not in TIERS:
        raise InputError("Unknown issue kind or priority.")
    ids = issue["action_ids"]
    regex = r"retire:[0-9a-f]{20}" if kind == "retirement" else ID
    if (not isinstance(ids, list) or not ids or len(set(ids)) != len(ids) or
            any(not re.fullmatch(regex, key) for key in ids)):
        raise InputError("Draft requires distinct underlying actions.")
    actions = list(rows(issue["actions"], "issue actions"))
    if kind == "retirement":
        if actions or len(ids) != 1 or issue["action"] != "RETIRE_REVIEW" or issue["priority"] != "P3_PLAN":
            raise InputError("Retirement proposals are single review-only items.")
    elif ([a["id"] for a in actions] != ids or any(
            a["action"] not in STEPS or a["priority"] not in TIERS or a["sla"] not in SLA for a in actions
    ) or min(a["priority"] for a in actions) != issue["priority"]):
        raise InputError("Underlying actions do not agree with selected draft.")

    verify_base = kind == "verify_base_image"
    if verify_base and (legacy or issue.get("basis") != kind or issue.get("action") != "VERIFY_BASE_IMAGE"
                        or issue.get("lineage_verified") is not False or issue.get("review_only") is not True
                        or issue.get("exception") is not None or len(actions) != 1
                        or any(a["action"] != "PATCH" or a["priority"] not in TIERS[:2] for a in actions)):
        raise InputError("Base image verification requires urgent PATCH evidence and explicitly unverified lineage.")
    if not verify_base and (issue.get("basis") == "verify_base_image" or issue.get("action") == "VERIFY_BASE_IMAGE"
                            or "lineage_verified" in issue or "review_only" in issue):
        raise InputError("Base image verification evidence cannot be delivered as remediation.")

    route = issue["route"]
    if not route or not known(issue["owner"]) or issue.get("owner_source") not in REVIEWED_OWNER_SOURCES:
        raise SetupError("Grouped writes require a resolved, non-default owner and exact routing rule.")
    allowed_destinations = {
        target_name(dest).casefold(),
        target_spec(dest).casefold(),
        target_spec(dest).partition(";")[0].casefold(),
    }
    if (set(route) - {"assignees"} != {"destination", "labels", "issue_type"}
            or not isinstance(route["destination"], str)
            or route["destination"].casefold() not in allowed_destinations):
        raise InputError("Issue route does not match the approved destination.")
    requested_labels = checked_labels(route["labels"])
    if verify_base:
        requested_labels = []  # Verification never emits labels that could trigger remediation automation.
    if set(requested_labels) - set(approved_labels):
        raise InputError("Required route label was not explicitly approved.")
    jira_local = dest["type"] == "jira" and dest.get("edition") == "self-managed"
    try:
        requested_assignees = checked_provider_assignees(dest["type"], jira_local, route.get("assignees", []))
    except DeliveryError as exc:
        raise InputError(str(exc)) from None
    if set(requested_assignees) - set(approved_assignees):
        raise InputError("Required route assignee was not explicitly approved.")
    key = issue["id"]
    marker = "Patch Raccoon reference: group-" + key
    body = [marker, f"Priority: {issue['priority']}"]
    detail = dest.get("detail", "reference-only") != "reference-only"
    if verify_base:
        body.extend(("Verify which base image and build supplied the reported package.",
                     "Build lineage is unverified. This is a verification request only."))
    elif kind == "retirement":
        body.append("Review consumers, rollback and retention. This issue does not authorize deletion.")
        if detail:
            for field_, display in (("last_pushed", "Last push"), ("last_recorded_pull", "Last recorded pull")):
                value = issue["retirement"][field_]["age_days"]
                if value is not None and (type(value) is not int or not 0 <= value <= 365000):
                    raise InputError("Invalid retirement age.")
                body.append(f"{display} age: " + ("unknown" if value is None else f"{value} days"))
            lifecycle = issue["retirement"]["lifecycle_policy"]["state"]
            if lifecycle not in {"present", "absent", "unknown"}:
                raise InputError("Invalid retirement lifecycle evidence.")
            body.append("Lifecycle policy: " + lifecycle)
    else:
        body.extend(STEPS[k] for k in sorted({a["action"] for a in actions}))
        sla = {a["sla"] for a in actions}
        body.append("Team SLA: " + ("past limit" if "past limit" in sla else
                    "none confirmed overdue" if "none confirmed overdue" in sla else "unconfigured"))
        if kind == "exception":
            exception = issue["exception"]
            if (not exception["owner"] or exception["owner"] != issue["owner"] or
                    any(a["action"] == "PATCH" for a in actions)):
                raise InputError("Exception needs one reviewed owner and no patch action.")
            due = time(exception["review_by"], "review by")
            if exception["overdue"] is not (as_of > due):
                raise InputError("Exception review state disagrees with the evaluation time.")
            body.append(f"Review by: {due.isoformat()}")
            if exception["overdue"]:
                body.append("Review due date has passed.")
            if detail:
                owner = label(exception["owner"], LABEL)
                if not owner:
                    raise InputError("Use an approved team code for the exception owner.")
                body.append(f"Review owner code: {owner}")
            body.append("Review only; this issue does not grant a risk exception or suppress a finding.")
        if detail:
            body.extend(group_summary_lines(dest, issue, actions, legacy=legacy, display=display))
    body.append("Use the group reference to find the detailed evidence in the approved private plan.")
    version_parts = [body, requested_labels, sorted(ids), issue["finding_refs"]]
    if requested_assignees:
        version_parts.append(requested_assignees)
    version = fingerprint(version_parts)
    intent = {"verify_base_image": True} if verify_base else {}
    assignee_meta = {"assignees": requested_assignees} if requested_assignees else {}
    if dest["type"] in OPAQUE_PROVIDERS:
        if requested_labels:
            raise SetupError("GitLab and Jira group writes do not send labels. Remove route labels to use opaque delivery.")
        ref = fingerprint(["group", key])[:24]
        return {"id": key, "marker": "Patch Raccoon reference: " + ref, "title": opaque_title(ref),
                "version": version, "labels": [], "action_ids": ids, "body": "Patch Raccoon reference: " + ref,
                **assignee_meta, **intent}
    return {"id": key, "marker": marker, "title": f"{KINDS[kind]} · group-{key}", "version": version,
            "labels": requested_labels, "action_ids": ids, "body": "\n".join([*body, "Observation: " + version]),
            **assignee_meta, **intent}


def require_urgent_coverage(plan):
    if plan.get("schema") != REVIEW:
        raise InputError("Only a deliverable ticket plan can be applied.")
    if plan.get("urgent_blockers") != {}:
        raise InputError("Regenerate the ticket plan to verify urgent coverage before approving or applying.")


def make_approval(plan, dest, project, selected, labels, *, assignees=(), legacy=False, recovery=False, display=None):
    display = group_display_settings(dest, {} if display is None else display)
    if dest["type"] not in {"github", *OPAQUE_PROVIDERS} or dest.get("visibility", "confidential") != "confidential":
        raise SetupError("Grouped writes require a confidential issue destination.")
    if dest["type"] in OPAQUE_PROVIDERS and dest.get("detail", "reference-only") != "reference-only":
        raise SetupError("GitLab and Jira grouped writes are reference-only.")
    if dest["type"] == "jira" and not (dest.get("issue_type_id") and dest.get("security_level_id")):
        raise SetupError("Grouped Jira delivery requires explicit issue type and security level IDs.")
    if (plan.get("schema") != REVIEW or plan["destination"] != dest or plan["notes"]
            or type(plan["cap"]) is not int or plan["cap"] < 0 or len(plan["issues"]) > plan["cap"]):
        raise InputError("Expected matching confidential destination plan without closure notes.")
    if not recovery:
        require_urgent_coverage(plan)
    index = {}
    for item in rows(plan["issues"], "plan issues"):
        key = item["id"]
        if not ID.fullmatch(key) or key in index:
            raise InputError("Invalid or duplicate group identifier.")
        if item["kind"] == "verify_base_image" and plan.get("verify_base_image_opt_in") is not True:
            raise InputError("Base image verification requires an explicitly opted-in ticket plan.")
        index[key] = item
    if (not 1 <= len(selected) <= MAX_WRITES or len(set(selected)) != len(selected)
            or not set(selected) <= index.keys()):
        raise InputError("Select one to 50 issues within the plan cap.")
    labels = checked_labels(labels, limit=MAX_BATCH_LABELS)
    approved_assignees = checked_assignees(dest, list(assignees))
    stamp = time(plan["as_of"], "as_of")
    writes = [draft(dest, item, labels, stamp, approved_assignees=approved_assignees, legacy=legacy, display=display)
              for key, item in index.items() if key in selected]
    membership = [x for item in writes for x in item["action_ids"]]
    if len(membership) != len(set(membership)):
        raise InputError("Selected drafts contain overlapping actions.")
    result = {"schema": APPROVAL, "plan_sha256": fingerprint(plan), "destination": dest,
              "project_id": integer_id(project), "issue_ids": selected, "approved_labels": labels, "writes": writes}
    if approved_assignees:
        result["approved_assignees"] = approved_assignees
    if display:
        result["group_display"] = display
    return result


def verify_approval(plan, dest, approved, sha256, command):
    if sha256 != fingerprint(approved):
        raise InputError("Approval does not match the exact plan, scope or selection.")
    inputs = (plan, dest, approved["project_id"], approved["issue_ids"], approved["approved_labels"])
    recovery = command in {"reconcile", "receipts"}
    display = approved.get("group_display", {})
    assignees = approved.get("approved_assignees", ())
    if approved == make_approval(*inputs, assignees=assignees, recovery=recovery, display=display):
        return
    # Read-only recovery may verify an already approved old body. Apply never
    # changes the user's approved payload, retries it, or skips pending state.
    if recovery and not display and not assignees and approved == make_approval(*inputs, legacy=True, recovery=True):
        return
    raise InputError("Approval does not match the current payload. Re-prepare and review before applying.")
