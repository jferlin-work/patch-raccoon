"""Compare Inspector observations from two count-verified, explicitly scoped captures."""

import json
import re

from . import __version__
from .inputs import InputError, obj, read_json, time
from .history_metrics import compare_metrics, validate_metrics

SCHEMA = "patch-raccoon.finding-snapshot.v1"
TIERS = ("P0_NOW", "P1_NEXT", "P2_VERIFY", "P3_PLAN")
STATUSES = ("ACTIVE", "SUPPRESSED", "CLOSED")
POLICY_FIELDS = ("max_context_age_hours", "max_runtime_age_hours", "max_epss_age_days", "high_epss")


def attach_priorities(snapshot, items, policy):
    snapshot["schema"] = SCHEMA
    snapshot["ranked_as_of"] = policy.as_of.isoformat()
    snapshot["ranking_policy"] = {
        "engine": __version__, **{key: getattr(policy, key) for key in POLICY_FIELDS}
    }
    for item in items:
        row = snapshot["findings"][item["finding_ref"]]
        # Report the rule for the most urgent supported observation on this finding.
        decision = item["priority"], item["reasons"][0]
        if row["priority"] is None or decision < (row["priority"], row["reason"]):
            row["priority"], row["reason"] = decision


def attach_actions(snapshot, queue):
    """Record exact action matches without copying private package/workload details."""
    snapshot["actions"] = {
        action["id"]: sorted({row["finding_ref"] for row in action["evidence"]})
        for action in queue
    }
    if len(snapshot["actions"]) != len(queue):
        raise InputError("snapshot contains colliding action IDs")


def validate_actions(snapshot):
    if "actions" not in snapshot:
        return
    actions = obj(snapshot["actions"], "snapshot.actions")
    ranked = {ref for ref, row in snapshot["findings"].items() if row["priority"] is not None}
    represented = set()
    for action_id, refs in actions.items():
        if not re.fullmatch(r"[0-9a-f]{20}", action_id) or not isinstance(refs, list) or not refs:
            raise InputError("invalid snapshot action membership")
        if (any(not isinstance(ref, str) or ref not in ranked for ref in refs)
                or refs != sorted(set(refs))):
            raise InputError("snapshot action references must be distinct, ranked findings in scope")
        represented.update(refs)
    if represented != ranked:
        raise InputError("snapshot actions do not account for every ranked finding")


def includes_active_status(filters):
    rules = filters.get("findingStatus")
    if rules is None:
        return True
    # Only establish inclusion from the explicit EQUALS form. Ambiguous filters
    # can still compare memberships but cannot measure an active-finding drop.
    return isinstance(rules, list) and bool(rules) and all(
        isinstance(rule, dict) and rule.get("comparison") == "EQUALS" and rule.get("value") in STATUSES
        for rule in rules
    ) and any(rule["value"] == "ACTIVE" for rule in rules)


def compare_actions(previous, current, same_policy):
    before, after = previous.get("actions"), current.get("actions")
    before_active, after_active = (
        sum(row["status"] == "ACTIVE" for row in snapshot["findings"].values())
        for snapshot in (previous, current)
    )
    active_visible = includes_active_status(current["filter_criteria"])
    result = {
        "active_findings_before": before_active if active_visible else None,
        "active_findings_after": after_active if active_visible else None,
        "observed_net_active_finding_drop": before_active - after_active if active_visible else None,
        "expected_finding_drop": None,
    }
    if before is None or after is None or not same_policy:
        result["state"] = "legacy_snapshot" if before is None or after is None else "policy_changed"
        return result

    actions = {}
    for action_id in sorted(before.keys() | after.keys()):
        old, new = set(before.get(action_id, ())), set(after.get(action_id, ()))
        removed = old - new
        closed = sorted(ref for ref in removed
                        if current["findings"].get(ref, {}).get("status") == "CLOSED")
        absent = sorted(removed - current["findings"].keys())
        if not old:
            state = "new"
        elif not new:
            state = "scanner_closed" if len(closed) == len(old) else "absent_unverified"
        elif old == new:
            state = "unchanged"
        elif len(new) < len(old):
            state = "reduced"
        elif len(new) > len(old):
            state = "expanded"
        else:
            state = "membership_changed"
        actions[action_id] = {
            "state": state, "prior_findings": len(old), "current_findings": len(new),
            "scanner_closed": closed, "absent_unverified": absent,
            "still_observed_not_in_action": sorted(removed - set(closed) - set(absent)),
            "new_to_action": sorted(new - old),
        }
    return {**result, "state": "compared", "changes": actions}


def validate_snapshot(snapshot):
    if not isinstance(snapshot, dict) or snapshot.get("schema") != SCHEMA:
        raise InputError("comparison requires a queue with a verified Inspector finding snapshot")
    filters = obj(snapshot.get("filter_criteria"), "snapshot.filter_criteria")
    rules = filters.get("awsAccountId")
    if not isinstance(rules, list) or not rules or not all(
        isinstance(rule, dict) and rule.get("comparison") == "EQUALS"
        and isinstance(rule.get("value"), str) and re.fullmatch("[0-9]{12}", rule["value"])
        for rule in rules
    ):
        raise InputError("comparison needs explicit EQUALS account filters in both captures")
    accounts = {rule["value"] for rule in rules}
    region = snapshot.get("region")
    if not isinstance(region, str) or not region:
        raise InputError("snapshot lacks a region")
    findings = obj(snapshot.get("findings"), "snapshot.findings")
    count = snapshot.get("expected_total")
    if type(count) is not int or count != len(findings):
        raise InputError("comparison requires a matching independent expected count in both captures")
    policy = obj(snapshot.get("ranking_policy"), "snapshot.ranking_policy")
    if not isinstance(policy.get("engine"), str) or any(key not in policy for key in POLICY_FIELDS):
        raise InputError("snapshot lacks ranking policy provenance")
    start = time(snapshot.get("started_at"), "snapshot.started_at")
    end = time(snapshot.get("completed_at"), "snapshot.completed_at")
    as_of = time(snapshot.get("ranked_as_of"), "snapshot.ranked_as_of")
    if end > as_of:
        raise InputError("capture completed after ranking time")
    if end < start:
        raise InputError("invalid snapshot capture interval")
    for ref, value in findings.items():
        row = obj(value, "snapshot finding")
        parts = ref.split(":", 5)
        if (len(parts) != 6 or parts[0] != "arn" or parts[2] != "inspector2" or parts[3] != region
                or parts[4] not in accounts or not parts[5].startswith("finding/")):
            raise InputError("snapshot finding outside capture scope")
        if row.get("status") not in STATUSES or "priority" not in row or "reason" not in row:
            raise InputError("invalid snapshot lifecycle record")
        if row["priority"] is None and row["reason"] is None:
            continue
        if (row["status"] != "ACTIVE" or row["priority"] not in TIERS
                or not isinstance(row["reason"], str) or not row["reason"]):
            raise InputError("invalid snapshot priority record")
    validate_actions(snapshot)
    if "run_metrics" in snapshot:
        validate_metrics(snapshot["run_metrics"], snapshot)
    return start, end, as_of


def compare(current, previous_path):
    started, _, as_of = validate_snapshot(current)
    source = read_json(previous_path)
    if source.get("schema") == SCHEMA:
        previous = source
    elif source.get("schema_version") == 3:
        previous = source.get("finding_snapshot")
    else:
        raise InputError("unsupported previous queue or snapshot schema")
    _, ended, previous_as_of = validate_snapshot(previous)
    if as_of < previous_as_of:
        raise InputError("current ranking clock precedes previous ranking clock")
    if started <= ended:
        raise InputError("current capture must start after the previous capture completed")
    # Preserve filter array order. Reject an unclear equivalence rather than inferring it.
    if (current["region"] != previous["region"]
            or json.dumps(current["filter_criteria"], sort_keys=True)
            != json.dumps(previous["filter_criteria"], sort_keys=True)):
        raise InputError("capture region or filters differ")
    before, after = previous["findings"], current["findings"]
    changes = {
        "new": sorted(after.keys() - before.keys()),
        "no_longer_observed": sorted(before.keys() - after.keys()),
        "persisted": sorted(before.keys() & after.keys()),
        "scanner_closed": [], "suppressed": [], "reopened": [], "unsuppressed": [],
        "escalated": [],
    }
    same_policy = previous["ranking_policy"] == current["ranking_policy"]
    for ref in changes["persisted"]:
        old, new = before[ref], after[ref]
        if old["status"] != new["status"]:
            category = {"CLOSED": "scanner_closed", "SUPPRESSED": "suppressed"}.get(new["status"])
            if category is None:
                category = "reopened" if old["status"] == "CLOSED" else "unsuppressed"
            changes[category].append(ref)
        if same_policy and old["priority"] and new["priority"] and new["priority"] < old["priority"]:
            changes["escalated"].append({"finding_ref": ref, "from": old["priority"],
                                         "to": new["priority"], "reason": new["reason"]})
    return {"previous_completed_at": previous["completed_at"], "current_completed_at": current["completed_at"],
            "priority_comparison": "same_policy" if same_policy else "policy_changed",
            "counts": {key: len(values) for key, values in changes.items()}, "changes": changes,
            "actions": compare_actions(previous, current, same_policy),
            "run_metrics": compare_metrics(previous.get("run_metrics"), current.get("run_metrics"), same_policy)}
