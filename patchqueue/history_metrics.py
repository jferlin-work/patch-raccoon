"""Aggregate, private run metrics. Package observations are not findings."""

from collections import defaultdict

from .impact import BOUND_BASES, IMAGE_KINDS
from .inputs import InputError

BASIS = "distinct-bound-image-findings/v1"
COUNTS = ("distinct_findings", "distinct_changes", "bound_image_findings",
          "assessed_image_findings", "unmatched_image_findings")


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def asset_key(asset):
    return tuple(asset[key] for key in ("kind", "account", "region", "id"))


def run_metrics(queue, inventory, *, digest_map=False):
    findings, changes = set(), set()
    image_status = defaultdict(set)
    absent = {asset_key(row["asset"]) for row in inventory.get("unmatched_finding_assets", ())
              if row["reason"] == "no_workload_row"} if inventory is not None else set()
    for action in queue:
        changes.add(action["id"])
        for row in action["evidence"]:
            ref, asset = row["finding_ref"], row["asset"]
            findings.add(ref)
            if (asset["kind"] not in IMAGE_KINDS or "unverified_resource" in row
                    or row["remediation_evidence"]["basis"] not in BOUND_BASES):
                continue
            if inventory is not None and row.get("workload") and row["context_state"] == "fresh":
                state = "matched"
            elif (asset_key(asset) in absent and row["context_state"] == "missing"
                  and not row.get("asset_live_positive")):
                state = "unmatched"
            else:
                state = "unknown"
            image_status[ref].add(state)
    unmatched = sum(states == {"unmatched"} for states in image_status.values())
    matched = sum("matched" in states for states in image_status.values())
    assessed = matched + unmatched
    has_inventory = inventory is not None
    return {"basis": BASIS, "inventory_provided": has_inventory, "digest_map_provided": digest_map,
            "distinct_findings": len(findings), "distinct_changes": len(changes),
            "findings_per_distinct_change": ratio(len(findings), len(changes)),
            "bound_image_findings": len(image_status),
            "assessed_image_findings": assessed if has_inventory else None,
            "unmatched_image_findings": unmatched if has_inventory else None,
            "unmatched_image_share": ratio(unmatched, assessed) if has_inventory else None}


def validate_metrics(metrics, snapshot):
    actions = snapshot.get("actions")
    if (not isinstance(metrics, dict) or set(metrics) != {*COUNTS, "basis", "inventory_provided",
            "digest_map_provided", "unmatched_image_share", "findings_per_distinct_change"}
            or metrics["basis"] != BASIS or type(metrics["inventory_provided"]) is not bool
            or type(metrics["digest_map_provided"]) is not bool or actions is None):
        raise InputError("invalid snapshot run metrics")
    values = [metrics[key] for key in COUNTS[:3]]
    if (any(type(n) is not int or n < 0 for n in values) or values[1] != len(actions)
            or values[0] != sum(row["priority"] is not None for row in snapshot["findings"].values())
            or values[2] > values[0]):
        raise InputError("snapshot run metric counts disagree with action membership")
    _, _, image = values
    assessed, unmatched = [metrics[key] for key in COUNTS[3:]]
    if metrics["inventory_provided"]:
        if any(type(n) is not int for n in (assessed, unmatched)) or not 0 <= unmatched <= assessed <= image:
            raise InputError("invalid snapshot inventory metric counts")
        share = ratio(unmatched, assessed)
    else:
        if assessed is not None or unmatched is not None:
            raise InputError("snapshot inventory metrics require inventory")
        share = None
    for key, expected in (("unmatched_image_share", share),
                          ("findings_per_distinct_change", ratio(values[0], values[1]))):
        value = metrics[key]
        if value != expected or (value is not None and type(value) not in {float, int}):
            raise InputError("snapshot metric ratio disagrees with its counts")


def compare_metrics(before, after, same_policy):
    if before is None or after is None:
        return {"state": "legacy_snapshot"}
    if not same_policy:
        return {"state": "policy_changed"}
    if (before["inventory_provided"], before["digest_map_provided"]) != (
            after["inventory_provided"], after["digest_map_provided"]):
        return {"state": "inventory_inputs_changed"}
    result = {"state": "compared", "previous": before, "current": after, "change": {}}
    for key in ("findings_per_distinct_change", "unmatched_image_share"):
        start, end = before[key], after[key]
        result["change"][key] = end - start if start is not None and end is not None else None
    return result
