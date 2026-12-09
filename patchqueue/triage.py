"""Explainable, positive-evidence policy and conservative fix grouping."""

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from hashlib import sha256
import json

from .inputs import (
    ASSET_TYPES, CVE, EC2, ECR, InputError, coverage_snapshot, epss_snapshot,
    finding_snapshot, fresh, kev_snapshot, number, obj, optional_time,
    resource_asset, rows, string, workload_snapshot,
)

SEVERITIES = {"UNTRIAGED": 0, "INFORMATIONAL": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
P0, P1, P2, P3 = "P0_NOW", "P1_NEXT", "P2_VERIFY", "P3_PLAN"


@dataclass(frozen=True)
class Policy:
    as_of: datetime
    max_context_age_hours: int = 48
    max_runtime_age_hours: int = 48
    max_epss_age_days: int = 7
    high_epss: float = 0.10
    top: int = 20


def priority(*, kev, live, high_impact, prod, epss, high_epss, severity, gaps):
    """Threat and exposure decide priority; patch availability decides action."""
    if kev and live and high_impact:
        return P0, "known_exploitation_on_live_high_impact_workload"
    if kev:
        return P1, "known_exploitation"
    if live and (high_impact or prod) and severity == "CRITICAL":
        return P1, "critical_on_live_priority_workload"
    if live and (high_impact or prod) and epss is not None and epss >= high_epss:
        return P1, "high_epss_on_live_priority_workload"
    if gaps or severity in {"CRITICAL", "HIGH", "UNTRIAGED"}:
        return P2, "material_context_gap_or_severity_needs_review"
    return P3, "no_urgent_signal_in_supplied_evidence"


def runtime_evidence(kind, package, finding, image, policy):
    limit = timedelta(hours=policy.max_runtime_age_hours)
    reason = package.get("runtimeReachabilityReason")
    reach = package.get("runtimeReachability") or "UNKNOWN"
    count, seen_at, signal_time = None, None, None
    live = False
    source = "unknown"
    if kind == EC2:
        seen_at = optional_time(finding.get("lastObservedAt"), "finding.lastObservedAt")
        if reach == "REACHABLE" and reason == "PROCESS_OBSERVED_IN_EC2_RUNTIME":
            source = "inspector_ec2_process"
            live = fresh(seen_at, policy.as_of, limit)
            signal_time = seen_at
    elif kind == ECR:
        count = image.get("inUseCount")
        if count is not None and (type(count) is not int or count < 0):
            raise InputError("awsEcrContainerImage.inUseCount: expected a nonnegative integer")
        seen_at = optional_time(image.get("lastInUseAt"), "image.lastInUseAt")
        if count is not None and count > 0:
            source = "inspector_ecr_image_in_use"
            live = fresh(seen_at, policy.as_of, limit)
            signal_time = seen_at
    return live, {
        "source": source, "fresh_positive": live,
        "positive_timestamp": signal_time.isoformat() if signal_time else None,
        "reachability": reach, "reachability_reason": reason,
        "reachability_basis": "image_path_heuristic" if kind == ECR else "ec2_scan_observation",
        "ecr_in_use_count": count,
        "ecr_last_in_use": seen_at.isoformat() if kind == ECR and seen_at else None,
    }


def context_evidence(workload, policy):
    if workload is None:
        return "missing", None
    if workload.observed_at > policy.as_of:
        return "future", None
    if not fresh(workload.observed_at, policy.as_of, timedelta(hours=policy.max_context_age_hours)):
        return "stale", None
    return "fresh", workload


def package_fix(package, finding):
    version = package.get("fixedInVersion")
    if not isinstance(version, str) or version.strip().lower() in {
        "", "none", "n/a", "unknown", "not available", "unfixed", "no fix",
    } or finding.get("fixAvailable") == "NO":
        return None
    return version.strip()


def evidence(finding, asset, image, matched_identity, workload, package, advisory,
             kev, kev_loaded, epss, policy):
    arn = finding["findingArn"]
    severity = finding["severity"]
    name = string(package.get("name"), f"{arn}: package.name")
    installed = string(package.get("version"), f"{arn}: package.version")
    fixed = package_fix(package, finding)
    kev_hit = advisory in kev
    inspector_epss = obj(finding.get("epss") or {}, "finding.epss")
    score = epss.get(advisory)
    score_source = "first_daily" if score is not None else "unknown"
    if score is None:
        score = number(inspector_epss.get("score"), 0, 1, "finding.epss.score")
        if score is not None:
            score_source = "inspector_timestamp_unavailable"

    context_state, context = context_evidence(workload, policy)
    runtime_live, runtime = runtime_evidence(asset.kind, package, finding, image, policy)
    conflict = runtime_live and context is not None and context.deployed is False
    # Inspector describes a host or image, not a specific workload in inventory.
    # Do not combine one workload's public exposure with another workload's usage.
    workload_live = context is not None and context.deployed is True
    asset_live = runtime_live or workload_live
    high_impact = context is not None and (
        context.exposure == "public" or context.criticality == "crown_jewel"
        or context.privileged is True
    )
    prod = context is not None and context.environment == "prod"
    reasons = []
    if context is None:
        reasons.append(f"context_{context_state}")
    else:
        if not workload_live:
            reasons.append("deployment_unconfirmed" if context.deployed is None else "deployment_reported_inactive")
        if context.exposure == "unknown":
            reasons.append("exposure_unknown")
        if context.criticality == "unknown":
            reasons.append("criticality_unknown")
        if context.owner is None:
            reasons.append("owner_unknown")
    if conflict:
        reasons.append("asset_usage_seen_while_workload_reported_inactive")
    if not matched_identity:
        reasons.append("image_digest_mapping_unavailable")
    if not kev_loaded:
        reasons.append("kev_catalog_missing")
    if not CVE.fullmatch(advisory):
        reasons.append("advisory_not_keyed_by_cve")
    if score is None:
        reasons.append("epss_unknown")
    tier, rule = priority(
        kev=kev_hit, live=workload_live, high_impact=high_impact, prod=prod, epss=score,
        high_epss=policy.high_epss, severity=severity, gaps=bool(reasons),
    )
    if fixed:
        action = "PATCH"
    elif tier in {P0, P1}:
        action = "MITIGATE"
    else:
        action = "VERIFY_FIX"
    # No cross-asset merges based on package name or a guessed service owner.
    cohort = context.change_target if context and not conflict else None
    manager, arch = package.get("packageManager"), package.get("arch")
    if action != "PATCH" or not (cohort and context.owner and manager and arch and matched_identity):
        cohort = None
    return {
        "finding_arn": arn, "advisory": advisory, "asset": asdict(asset),
        "workload": workload.name if workload else None,
        "owner": context.owner if context else None, "change_target": cohort,
        "package": name, "installed_version": installed, "fixed_version": fixed,
        "manager": manager, "arch": arch, "epoch": package.get("epoch"),
        "release": package.get("release"),
        "path": package.get("filePath"),
        "priority": tier, "action": action, "reasons": [rule, *reasons],
        "severity": severity,
        "inspector_score": number(finding.get("inspectorScore"), 0, 10, "inspectorScore"),
        "exploit_available_reported": finding.get("exploitAvailable"),
        "kev": kev_hit if kev_loaded else None, "epss": score, "epss_source": score_source,
        "asset_live_positive": asset_live, "workload_live_confirmed": workload_live, "runtime": runtime, "context_state": context_state,
        "context_observed_at": workload.observed_at.isoformat() if workload else None,
        "exposure": context.exposure if context else "unknown",
        "environment": context.environment if context else "unknown",
        "criticality": context.criticality if context else "unknown",
        "privileged": context.privileged if context else None,
    }


def group_key(item):
    if item["change_target"]:
        scope = ["change", item["asset"]["kind"], item["owner"], item["change_target"]]
    else:
        scope = [
            "local", *item["asset"].values(), item["workload"], item["path"],
            item["advisory"] if item["action"] != "PATCH" else None,
        ]
    return [*scope, *(item[key] for key in (
        "action", "manager", "arch", "package", "epoch", "installed_version", "release",
        "fixed_version",
    ))]


def group_actions(items, baseline):
    groups = defaultdict(list)
    for item in items:
        key = json.dumps(group_key(item), separators=(",", ":"), ensure_ascii=False)
        groups[key].append(item)
    ranks = {arn: rank for rank, arn in enumerate(baseline, 1)}
    queue = []
    for key, members in groups.items():
        members.sort(key=lambda i: (i["priority"], i["finding_arn"], i["workload"] or ""))
        best = members[0]
        arns = sorted({i["finding_arn"] for i in members})
        queue.append({
            "id": sha256(key.encode()).hexdigest()[:20],
            **{key: best[key] for key in (
                "priority", "action", "owner", "change_target", "package", "fixed_version",
            )},
            "findings": len(arns),
            "assets": len({tuple(i["asset"].values()) for i in members}),
            "advisories": sorted({i["advisory"] for i in members}),
            "best_severity_baseline_rank": min(ranks[arn] for arn in arns),
            "evidence": members,
        })
    return sorted(queue, key=lambda i: (
        i["priority"], -i["assets"], -i["findings"], i["id"],
    ))


def run(*, findings, workloads, kev_path, epss_path, coverage, policy):
    snapshot, diagnostics = finding_snapshot(findings)
    context = workload_snapshot(workloads)
    kev, kev_meta = kev_snapshot(kev_path)
    epss, epss_meta = epss_snapshot(epss_path, policy.as_of, policy.max_epss_age_days)
    items = []
    base_keys = {}
    matched_assets = set()
    for finding in snapshot:
        arn = finding["findingArn"]
        status = finding.get("status")
        if status in {"CLOSED", "SUPPRESSED"}:
            diagnostics[f"excluded_{status.lower()}"] += 1
            continue
        if status != "ACTIVE":
            raise InputError(f"{arn}: missing or unrecognized finding status")
        if finding.get("type") != "PACKAGE_VULNERABILITY":
            diagnostics["excluded_finding_type"] += 1
            continue
        resources = list(rows(finding.get("resources"), f"{arn}.resources"))
        if not resources:
            raise InputError(f"{arn}: no impacted resources")
        for resource in resources:
            if resource.get("type") not in ASSET_TYPES:
                diagnostics["excluded_resource_type"] += 1
                continue
            severity = finding.get("severity")
            if severity not in SEVERITIES:
                raise InputError(f"{arn}: missing or unrecognized severity")
            pkg_details = obj(finding.get("packageVulnerabilityDetails"), f"{arn}.details")
            advisory = string(pkg_details.get("vulnerabilityId"), f"{arn}.vulnerabilityId").upper()
            packages = list(rows(pkg_details.get("vulnerablePackages"), f"{arn}.vulnerablePackages"))
            if not packages:
                raise InputError(f"{arn}: no vulnerable package records")
            asset, image, exact = resource_asset(finding, resource)
            if exact and asset in context:
                matched_assets.add(asset)
            for workload in (context.get(asset) if exact else None) or [None]:
                for package in packages:
                    item = evidence(finding, asset, image, exact, workload, package,
                                    advisory, kev, kev_path is not None, epss, policy)
                    items.append(item)
                    score = item["inspector_score"]
                    base_keys[arn] = (-SEVERITIES[severity], -(score if score is not None else -1), arn)

    baseline = sorted(base_keys, key=base_keys.__getitem__)
    queue = group_actions(items, baseline)
    urgent = {i["finding_arn"] for i in items if i["priority"] in {P0, P1}}
    diagnostics["distinct_findings_ranked"] = len(base_keys)
    diagnostics["evidence_rows"] = len(items)
    diagnostics["workload_inventory_assets_matched"] = len(matched_assets)
    diagnostics["workload_inventory_assets_unmatched"] = len(context) - len(matched_assets)
    diagnostics["evidence_context_not_fresh"] = sum(i["context_state"] != "fresh" for i in items)
    diagnostics["evidence_epss_unknown"] = sum(i["epss"] is None for i in items)
    diagnostics["evidence_owner_unknown"] = sum(i["owner"] is None for i in items)
    return {
        "schema_version": 1,
        "policy": {**asdict(policy), "as_of": policy.as_of.isoformat()},
        "sources": {
            "kev": kev_meta, "epss": epss_meta,
            "inventory": "provided" if workloads else "not_provided",
            "coverage": coverage_snapshot(
                coverage, policy.as_of, timedelta(hours=policy.max_runtime_age_hours),
            ),
        },
        "diagnostics": dict(sorted(diagnostics.items())),
        "baseline": {
            "ordering": "severity, inspector score, ARN (not AWS console sort order)",
            "top_arns": baseline[:policy.top],
            "urgent_findings_total": len(urgent),
            "urgent_findings_in_severity_top": len(urgent.intersection(baseline[:policy.top])),
            "urgent_findings_outside_severity_top": sorted(urgent.difference(baseline[:policy.top])),
        },
        "action_counts": dict(sorted(Counter(i["priority"] for i in queue).items())),
        "queue": queue,
    }
