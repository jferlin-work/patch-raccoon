"""Private descriptive rollups. Inputs must come from the in-process capture verifier."""

from collections import defaultdict
from hashlib import sha256
import json

from .impact import observed
from .inputs import InputError

MISSING = {"", "unknown", "unset", "none", "n/a", "null", "unassigned"}
GROUPS = {"account", "team", "owner"}
RANKED = {"PATCH", "MITIGATE", "VERIFY_FIX"}
MAX_PROJECTED_ROWS = 150_000


class ProjectionLimit(InputError):
    """The private fleet projection exceeded its aggregate join budget."""


def label(value):
    if isinstance(value, str) and value.strip() and value.strip().lower() not in MISSING:
        return value.strip()
    return None


def asset_key(asset):
    return tuple(asset[field] for field in ("kind", "account", "region", "id"))


def change_key(row):
    """Do not imply compatible fixes from matching package names alone."""
    if (row["action"] != "PATCH" or row.get("fix_observation") or row.get("unverified_resource")
            or row.get("evidence_kind") not in {"installed", "os_database"} or not observed(row)):
        return None
    keys = ("scanner", "manager", "package", "reported_version", "fixed_version",
            "remediation_surface", "evidence_kind")
    values = tuple(label(row.get(field)) for field in keys)
    if any(value is None for value in values):
        return None
    if row["evidence_kind"] == "os_database" and label(row.get("arch")) is None:
        return None
    if any(row.get(field) is not None and label(row[field]) is None for field in ("arch", "path", "release")):
        return None
    return (*values, row.get("arch"), row.get("path"), row.get("release"), row.get("epoch"),
            row.get("affected_cpe"))


def report_projection(report, account, region, *, team_by_owner=None, row_limit=MAX_PROJECTED_ROWS):
    """Project one local diagnose result; never retain its evidence payload."""
    team_by_owner = team_by_owner or {}
    rows = []
    for action in report["queue"]:
        if action["action"] not in RANKED:
            continue
        for row in action["evidence"]:
            if len(rows) >= row_limit:
                raise ProjectionLimit("fleet projected evidence budget exceeded")
            asset = row["asset"]
            if (asset["account"], asset["region"]) != (account, region):
                raise InputError("diagnostic evidence falls outside the verified collection scope")
            # Per-evidence ownership uses live inventory context, not the first
            # row of another scope group. A reviewed team map is optional.
            owner = label(row.get("owner"))
            team = label(team_by_owner.get(owner)) if owner else None
            key = change_key(row)
            rows.append({
                "asset": asset_key(asset), "action": action["id"], "finding": row["finding_ref"],
                "scanner": row["scanner"], "critical": row["severity"] == "CRITICAL", "kev": row["kev"],
                "owner": owner, "team": team, "environment": label(row.get("environment")) if key is not None else None,
                "change": key,
            })
    return rows


def counters():
    return {key: set() for key in ("findings", "assets", "actions", "critical", "known_exploited", "kev_labelled", "kev_unknown")}


def counted(out, row, account, region):
    scope = account, region
    finding = (*scope, row["scanner"], row["finding"])
    out["findings"].add(finding)
    out["assets"].add(tuple(row["asset"]))
    out["actions"].add((*scope, row["action"]))
    if row["critical"]:
        out["critical"].add(finding)
    if row["kev"] is None:
        out["kev_unknown"].add(finding)
    else:
        out["kev_labelled"].add(finding)
        if row["kev"]:
            out["known_exploited"].add(finding)


def lengths(out):
    return {**{key: len(out[key]) for key in ("findings", "assets", "actions", "critical")},
            "known_exploited": (len(out["known_exploited"])
                                if out["kev_labelled"] or not out["findings"] else None),
            "kev_unknown": len(out["kev_unknown"] - out["kev_labelled"])}


def summarize_verified_index(result, group_by):
    """Consume the private, fresh verify_index result with report_projection attached.

    Positive evidence only. It is not proof that an unlisted environment
    is free of a finding, nor an input to the gate or ticket reconciliation.
    """
    if group_by not in GROUPS:
        raise InputError("fleet rollup requires account, owner or team grouping")
    scopes = result["scopes"]
    if not scopes:
        raise InputError("fleet rollup requires at least one requested scope")
    expected = set()
    views = []
    bins = defaultdict(counters)
    global_counts = counters()
    by_change = defaultdict(lambda: defaultdict(counters))
    for scope in scopes:
        account, region, status = (scope[key] for key in ("account", "region", "status"))
        if (account, region) in expected:
            raise InputError("fleet rollup contains a duplicate requested scope")
        expected.add((account, region))
        views.append({"account": account, "region": region, "status": status, "reason": scope.get("reason")})
        if status != "complete":
            continue
        if "projection" not in scope:
            raise InputError("verified scope is missing its in-process report projection")
        if group_by == "account":
            bins[account]  # A complete account with zero ranked findings still belongs in the view.
        for row in scope["projection"]:
            if tuple(row["asset"])[1:3] != (account, region):
                raise InputError("fleet projection does not match its verified scope")
            group = account if group_by == "account" else row[group_by]
            counted(bins[group], row, account, region)
            counted(global_counts, row, account, region)
            if row["change"] is not None and row["environment"] is not None:
                counted(by_change[tuple(row["change"])][row["environment"]], row, account, region)
    complete = all(scope["status"] == "complete" for scope in views)
    if complete != result["all_requested_scopes_complete"]:
        raise InputError("fleet scope statuses and completeness disagree")
    comparisons = []
    for key, environments in sorted(by_change.items(), key=lambda pair: repr(pair[0])):
        if len(environments) < 2:
            continue
        scanner, manager, package, reported, fix, surface, *_ = key
        stable_id = sha256(json.dumps(key, separators=(",", ":")).encode("utf-8")).hexdigest()
        comparisons.append({
            "candidate_id": stable_id, "scanner": scanner, "manager": manager, "package": package,
            "reported_version": reported, "fixed_version": fix, "surface": surface,
            "environments": [{"environment": name, **lengths(counts)}
                             for name, counts in sorted(environments.items())],
        })
    return {
        "format": "patch-raccoon/fleet-rollup/v1", "as_of": result["as_of"], "group_by": group_by,
        "all_requested_scopes_complete": complete, "scopes": sorted(views, key=lambda r: (r["account"], r["region"])),
        "verified_ranked_counts": lengths(global_counts), "groups_can_overlap": group_by != "account",
        "groups": [{group_by: key, **lengths(counts)}
                   for key, counts in sorted(bins.items(), key=lambda entry: (entry[0] is None, entry[0] or ""))],
        "environment_presence_not_absence": True, "environment_comparisons": comparisons,
    }
