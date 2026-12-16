"""Private impact projections. Never use display cards as a unit of evidence."""

from collections import defaultdict

from .gate import OBSERVED_BASES
from .inputs import ECR

SCOPE_LIMIT = 5
PATCH_LIMIT = 5
IMAGE_KINDS = {ECR, "CONTAINER_IMAGE"}
BOUND_BASES = {"inspector_repository_digest", "inspector_resource", "trivy_repository_digest", "portable_asset"}


def scope_key(row):
    asset = row["asset"]
    kind = asset["kind"]
    bound = row["remediation_evidence"]["basis"] in BOUND_BASES
    repository = asset["id"].partition("@")[0] if bound and kind in IMAGE_KINDS else ""
    return kind, asset["account"], asset["region"], repository, bound


def observed(row):
    return row["workload_live_confirmed"] and row.get("image_identity_basis", "exact") in OBSERVED_BASES


def platform_inferred(row):
    return row["workload_live_confirmed"] and row.get("image_identity_basis") == "platform_child"


def totals(rows):
    """Count a finding once despite package expansion, and a workload once despite a rolling deployment."""
    assets, findings, deployed, inferred = set(), set(), set(), set()
    for row in rows:
        asset = row["asset"]
        scope = asset["account"], asset["region"]
        assets.add((*scope, asset["kind"], asset["id"]))
        findings.add(row["finding_ref"])
        workload = (*scope, row["workload"])
        if observed(row):
            deployed.add(workload)
        elif platform_inferred(row):
            inferred.add(workload)
    return dict(assets=len(assets), findings=len(findings), observed_workloads=len(deployed),
                inferred_only_workloads=len(inferred - deployed))


def patch_candidates(groups, row_type, matches, other_workload_count):
    patches = []
    for position, group in enumerate(groups, 1):
        if group["action"] != "PATCH" or group["findings"] == group["assets"] == 1:
            continue
        counts = totals(row for row in group["evidence"] if matches(row))
        if counts["findings"] > 1 or counts["assets"] > 1:
            del counts[other_workload_count]  # Not a statement about the other rows in this action.
            patches.append(dict(row_type=row_type, queue_position=position, action_id=group["id"],
                                package=group["package"],
                                fixed_version=group["fixed_version"], asset_kind=group["evidence"][0]["asset"]["kind"],
                                **counts))
    patches.sort(key=lambda p: (-p["findings"], -p["assets"], p["action_id"]))
    return patches


def impact(groups, has_inventory):
    """Project the selected queue before the card cutoff; never mix observed and inferred evidence."""
    scopes = defaultdict(list)
    for group in groups:
        for row in group["evidence"]:
            scopes[scope_key(row)].append(row)
    patches = []
    if has_inventory:
        patches = patch_candidates(groups, "observed_patch", observed, "inferred_only_workloads")
        if not patches:
            patches = patch_candidates(groups, "platform_inferred_patch", platform_inferred, "observed_workloads")

    summaries = []
    for (kind, account, region, repo, bound), rows in scopes.items():
        assets, findings, deployed, inferred = set(), set(), set(), set()
        critical, untriaged, known_exploited, kev_unknown = set(), set(), set(), set()
        for row in rows:
            asset = row["asset"]
            scope = asset["account"], asset["region"]
            if bound:
                assets.add((*scope, asset["kind"], asset["id"]))
            ref = row["finding_ref"]
            findings.add(ref)
            if has_inventory and bound:
                workload = (*scope, row["workload"])
                if observed(row):
                    deployed.add(workload)
                elif platform_inferred(row):
                    inferred.add(workload)
            sev = row["severity"]
            if sev == "CRITICAL":
                critical.add(ref)
            elif sev == "UNTRIAGED":
                untriaged.add(ref)
            kev = row["kev"]
            if kev is True:
                known_exploited.add(ref)
            elif kev is None:
                kev_unknown.add(ref)
        finding_count = len(findings)
        unknown_count = len(kev_unknown)
        summaries.append({
            "asset_kind": kind, "account": account, "region": region, "repository": repo,
            "identity": "bound" if bound else "unverified",
            "assets": len(assets) if bound else None,
            "findings": finding_count,
            "observed_workloads": len(deployed) if has_inventory and bound else None,
            "inferred_only_workloads": len(inferred - deployed) if has_inventory and bound else None,
            "critical": len(critical),
            "untriaged": len(untriaged),
            "known_exploited": None if unknown_count == finding_count else len(known_exploited),
            "kev_unknown": unknown_count,
        })
    summaries.sort(key=lambda s: (-(s["known_exploited"] or 0), -s["critical"], -s["findings"],
                                  s["asset_kind"], s["repository"], s["region"], s["account"], s["identity"]))
    return summaries, patches
