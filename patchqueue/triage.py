"""Explainable, positive-evidence policy and conservative fix grouping."""

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json

from .package_graph import attach_graphs
from .adapters import (
    EVIDENCE_KINDS, GCP_SOURCE, INSPECTOR_MANAGER_ALIASES, SEVERITIES, UNAVAILABLE_FIX, UNKNOWN_VALUE,
    fix_scope, gcp_claim_manager, inspector_language_label, read_records, reconcile_fix_reports,
)
from .age import age_summary, finding_age, validate_sla
from .inputs import EC2, ECR, InputError, coverage_snapshot, epss_snapshot, kev_snapshot, number
from .diagnostics import package_diagnostics, verification_steps
from .inventory import Inventory, context_evidence
from .history import attach_actions, attach_priorities, compare
from .history_metrics import run_metrics
from .pages import Capture
from .layers import layer_report
from .observation_history import OBSERVATION_HISTORY_SCHEMA, ObservationHistory
from .retirement import RetirementScope
from .ecr_evidence import evidence_report
from .suppressions import suppression_review

P0, P1, P2, P3 = "P0_NOW", "P1_NEXT", "P2_VERIFY", "P3_PLAN"
MAX_EVIDENCE_ROWS = 200_000
MAX_TASK_DEFINITION_ENTRIES = 1_000_000
REVIEW_SEVERITIES = {"CRITICAL", "HIGH", "UNTRIAGED"}
RESOURCE_SURFACES = {
    ECR: "ecr_image_build", EC2: "ec2_instance_package", "CONTAINER_IMAGE": "container_image_build",
    "HOST": "host_package", "APPLICATION": "application_dependency", "FILESYSTEM": "filesystem_artifact",
}


@dataclass(frozen=True)
class Policy:
    as_of: datetime
    max_context_age_hours: int = 48
    max_runtime_age_hours: int = 48
    max_epss_age_days: int = 7
    high_epss: float = 0.10
    top: int = 20
    sla_days: dict[str, int] | None = None

    def __post_init__(self):
        if not isinstance(self.as_of, datetime) or self.as_of.utcoffset() is None:
            raise InputError("as_of requires a timezone-aware datetime")
        limits = (self.max_context_age_hours, self.max_runtime_age_hours, self.max_epss_age_days, self.top)
        if any(type(value) is not int or value < 1 for value in limits):
            raise InputError("policy freshness windows and top require positive integers")
        try:
            utc = self.as_of.astimezone(UTC)
            # Historical cutoffs must fit the timestamp range used by the readers.
            utc - timedelta(hours=max(self.max_context_age_hours, self.max_runtime_age_hours))
            timedelta(days=self.max_epss_age_days)
        except OverflowError as exc:
            raise InputError("policy timestamp or freshness window is outside the supported range") from exc
        object.__setattr__(self, "as_of", utc)
        if type(self.high_epss) not in (int, float):
            raise InputError("high_epss requires a number between 0 and 1")
        number(self.high_epss, 0, 1, "high_epss")
        validate_sla(self.sla_days)
        if self.sla_days is not None:
            object.__setattr__(self, "sla_days", dict(self.sla_days))


def priority(*, kev, live, high_impact, prod, epss_high, severity, gaps):
    """Threat and exposure decide priority; patch availability decides action."""
    if kev and live and high_impact:
        return P0, "known_exploitation_on_live_high_impact_workload"
    if kev:
        return P1, "known_exploitation"
    if live and (high_impact or prod) and severity == "CRITICAL":
        return P1, "critical_on_live_priority_workload"
    if live and (high_impact or prod) and epss_high:
        return P1, "high_epss_on_live_priority_workload"
    if gaps or severity in REVIEW_SEVERITIES:
        return P2, "material_context_gap_or_severity_needs_review"
    return P3, "no_urgent_signal_in_supplied_evidence"


def surface_evidence(record, context):
    kind = record.asset.kind
    surface = RESOURCE_SURFACES[kind]
    if record.source == "inspector":
        basis = "inspector_resource" if record.identity_exact else "inspector_resource_identity_unverified"
        if kind == ECR:
            basis = "inspector_repository_digest" if record.identity_exact else "inspector_image_without_digest_binding"
        elif not record.identity_exact:
            surface = "verify_artifact_source"
    elif record.identity_exact:
        basis = "trivy_repository_digest" if record.source == "trivy" else "portable_asset"
    else:
        surface, basis = "verify_artifact_source", "unbound_scanner_report"
    evidence = {"basis": basis}
    if record.ec2_launch_ami is not None and record.identity_exact:
        evidence["ec2_launch_ami"] = record.ec2_launch_ami
    if (kind == ECR and record.identity_exact and context and context.deployed is True
            and context.deployment_source == "ecs_describe_tasks" and context.identity_basis in {"exact", "observed_child"}):
        evidence["rollout_observation"] = "ecs_running_image_digest"
    return {"remediation_surface": surface, "remediation_evidence": evidence}


def _threat_signals(record, kev, epss):
    """Prefer a matching daily score; retain an Inspector score's age caveat."""
    kev_cves = sorted(set(record.cves) & kev)
    intel_scores = [epss[cve] for cve in record.cves if cve in epss]
    if intel_scores:
        return kev_cves, max(intel_scores), "first_daily"
    score = record.inspector_epss
    return kev_cves, score, "inspector_timestamp_unavailable" if score is not None else "unknown"


def _workload_gaps(context_state, context, workload_live):
    if context is None:
        return [f"context_{context_state}"]
    reasons = []
    if not workload_live:
        reasons.append("deployment_unconfirmed" if context.deployed is None else "deployment_reported_inactive")
    if context.exposure == "unknown":
        reasons.append("exposure_unknown")
    if context.criticality == "unknown":
        reasons.append("criticality_unknown")
    if context.owner is None:
        reasons.append("owner_unknown")
    return reasons


def _identity_gap(record):
    if record.identity_exact:
        return None
    if record.source == "inspector":
        return "image_digest_mapping_unavailable" if record.asset.kind == ECR else "resource_identity_unverified"
    return "scanner_asset_not_bound_to_inventory"


def _package_action(record, tier):
    """A fix dispute changes the recommendation, not the already determined priority."""
    package = record.package
    reasons = ["package_fix_reported_unavailable"] if package.no_fix_hint else []
    if package.fix_disputed:
        reasons.append("conflicting_fix_reports")
        if fix_scope(record) is None:
            reasons.append("fix_scope_unverified")
        return "VERIFY_FIX", reasons
    if package.fixed:
        return "PATCH", reasons
    if package.no_fix_hint in UNAVAILABLE_FIX or tier in {P0, P1}:
        return "MITIGATE", reasons
    return "VERIFY_FIX", reasons


def _change_target(record, context, action, *, conflict, workload_live):
    """Only share a change when exact evidence supports the same remediation target."""
    package = record.package
    cohort = context.change_target if context and not conflict else None
    share_no_fix = (action in {"MITIGATE", "VERIFY_FIX"} and workload_live and not package.fix_disputed
                    and not record.manifest_provenance_unknown and all(
                        value and value.strip() and value.strip().lower() not in UNKNOWN_VALUE
                        for value in (cohort, context.owner, package.name, package.version, record.advisory)
                    ))
    if ((action == "PATCH" or share_no_fix) and cohort and context.owner
            and record.has_groupable_package and record.identity_exact):
        return cohort
    return None


def evidence(record, workload, kev, kev_loaded, epss, policy, *, age=None):
    asset = record.asset
    package = record.package
    severity = record.severity
    kev_cves, score, score_source = _threat_signals(record, kev, epss)
    context_state, context = context_evidence(workload, policy)
    runtime_live = record.asset_observed_live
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
    reasons = _workload_gaps(context_state, context, workload_live)
    declared = package.evidence_kind == "declared_manifest"
    if declared:
        reasons.append("declaration_needs_verification")
    if record.manifest_provenance_unknown:
        reasons.append("manifest_provenance_unknown")
    live_for_priority = workload_live and not (declared or record.manifest_provenance_unknown)
    epss_high = score is not None and score >= policy.high_epss
    if live_for_priority and not high_impact:
        # Learning either field can resolve urgency only when a positive threat signal exists.
        needs_priority_context = not kev_cves and not prod and (severity == "CRITICAL" or epss_high)
        if needs_priority_context and context.environment == "unknown":
            reasons.append("environment_unknown")
        if (kev_cves or needs_priority_context) and context.privileged is None:
            reasons.append("privilege_unknown")
    if conflict:
        reasons.append("asset_usage_seen_while_workload_reported_inactive")
    if gap := _identity_gap(record):
        reasons.append(gap)
    if not kev_loaded:
        reasons.append("kev_catalog_missing")
    if not record.cves:
        reasons.append("advisory_not_keyed_by_cve")
    if score is None:
        reasons.append("epss_unknown")
    tier, rule = priority(
        kev=bool(kev_cves), live=live_for_priority, high_impact=high_impact, prod=prod,
        epss_high=epss_high, severity=severity, gaps=bool(reasons),
    )
    action, fix_reasons = _package_action(record, tier)
    cohort = _change_target(record, context, action, conflict=conflict, workload_live=workload_live)
    surface = surface_evidence(record, context)
    result = {
        "finding_ref": record.ref, "scanner": record.source,
    }
    if record.package_context:
        result["package_context"] = record.package_context
    result["finding_arn"] = record.ref if record.source == "inspector" else None
    result["advisory"] = record.advisory
    result["cves"] = record.cves
    result["asset"] = asset.to_dict()
    if record.unverified_resource is not None:
        result["unverified_resource"] = record.unverified_resource
    result["remediation_surface"] = surface["remediation_surface"]
    result["remediation_evidence"] = surface["remediation_evidence"]
    result["workload"] = workload.name if workload else None
    result["owner"] = context.owner if context else None
    result["change_target"] = cohort
    result["package"] = package.name
    result["evidence_kind"] = package.evidence_kind
    result["reported_version"] = package.version
    result["declared_version"] = package.version if declared else None
    result["installed_version"] = package.version if package.evidence_kind in {"installed", "os_database"} else None
    result["fixed_version"] = package.fixed
    if package.affected_cpe:
        result["affected_cpe"] = package.affected_cpe
    if package.fix_disputed:
        result["fix_observation"] = {
            "reported_fixed_version": package.reported_fix,
            "reported_unavailable": bool(package.no_fix_hint),
        }
    result["package_runtime_observed"] = bool(not declared and runtime_live and record.runtime
                                              and record.runtime["source"] == "inspector_ec2_process")
    result["manager"] = package.manager
    result["arch"] = package.arch
    result["epoch"] = package.epoch
    result["release"] = package.release
    result["path"] = package.path
    if package.source_layer_hash:
        result["source_layer_hash"] = package.source_layer_hash
    result["priority"] = tier
    result["action"] = action
    result["reasons"] = [rule, *reasons, *fix_reasons]
    result["severity"] = severity
    result["inspector_score"] = record.inspector_score
    result["exploit_available_reported"] = record.exploit_available
    result["kev"] = bool(kev_cves) if kev_loaded and record.cves else None
    result["kev_cves"] = kev_cves
    result["epss"] = score
    result["epss_source"] = score_source
    result["asset_live_positive"] = asset_live
    result["workload_live_confirmed"] = workload_live
    result["runtime"] = record.runtime
    result["context_state"] = context_state
    result["context_observed_at"] = workload.observed_at.isoformat() if workload else None
    result["exposure"] = context.exposure if context else "unknown"
    result["environment"] = context.environment if context else "unknown"
    result["criticality"] = context.criticality if context else "unknown"
    result["privileged"] = context.privileged if context else None
    if age is not None:
        result["first_observed_at"] = age["first_observed_at"]
        if "age_source" in age:
            result["local_first_observed_at"] = age["local_first_observed_at"]
            result["age_source"] = age["age_source"]
        result["age_days"] = age["age_days"]
        result["sla_days"] = age["sla_days"]
        result["sla_overdue"] = age["sla_overdue"]
    return result


def _group_key_parts(item, manager=None):
    asset = item["asset"]
    if item["change_target"]:
        scope = ["change", asset["kind"], item["owner"], item["change_target"]]
        if item["action"] != "PATCH":
            # Without a fixed version, each advisory and remediation surface needs its own decision.
            scope.extend((item["advisory"], item["remediation_surface"]))
        if item["action"] != "PATCH" or item["scanner"] != "inspector" or item["manager"] != "OS":
            scope.append(item["path"])  # Independent manifests need independent changes.
    else:
        scope = [
            "local", asset["account"], asset["region"], asset["kind"], asset["id"],
            item["workload"], item["path"],
            item["advisory"] if item["action"] != "PATCH" else None,
            item["finding_ref"] if item["manager"] is None or "unverified_resource" in item else None,
        ]
    if item["manager"] == "generic" and item["scanner"] not in {"inspector", "trivy"}:
        scope.append(item["scanner"])  # The portable adapter defines this package namespace.
    if item["evidence_kind"] != "unknown":
        scope.extend(("evidence_kind", item["evidence_kind"]))
    if "affected_cpe" in item:
        scope.extend(("affected_cpe", item["affected_cpe"]))
    if "fix_observation" in item:
        scope.extend(("conflicting_fix_reports", item["scanner"]))
        if "fix_scope_unverified" in item["reasons"]:
            scope.append(item["finding_ref"])
        elif item["scanner"] == GCP_SOURCE:
            manager = gcp_claim_manager(item["manager"])
    epoch = item["epoch"]
    tail = (item["action"], manager or item["manager"], item["arch"], item["package"])
    rest = (item["reported_version"], item["release"], item["fixed_version"])
    return (*scope, *tail, type(epoch), epoch, *rest), [*scope, *tail, epoch, *rest]


def group_key(item, manager=None):
    return json.dumps(_group_key_parts(item, manager)[1], separators=(",", ":"), ensure_ascii=False)


def group_actions(items, baseline, ages, sla_enabled):
    groups = {}
    # Keep historical action IDs unless a path-evidenced broad label shares this action.
    alias_keys = {_group_key_parts(i)[0]: _group_key_parts(i)[1] for i in items
                  if i["scanner"] == "inspector" and i["manager"] in INSPECTOR_MANAGER_ALIASES
                  and i["evidence_kind"] != "unknown"}
    for item in items:
        key, raw = _group_key_parts(item)
        if alias_keys and item["scanner"] == "inspector":
            label = inspector_language_label(item["manager"], item["evidence_kind"])
            if label and label != item["manager"]:
                alias_key, alias_raw = _group_key_parts(item, label)
                if alias_key in alias_keys:
                    key, raw = alias_key, alias_raw
        bucket = groups.get(key)
        if bucket is None:
            groups[key] = (raw, [item])
        else:
            bucket[1].append(item)
    ranks = {arn: rank for rank, arn in enumerate(baseline, 1)}
    queue = []
    for raw_key, members in groups.values():
        # One reference can contain multiple manager labels or opposing fix claims.
        members.sort(key=lambda i: (
            i["priority"], i["finding_ref"], i["workload"] or "",
            json.dumps(i, sort_keys=True) if "fix_observation" in i else (i["manager"] or ""),
        ))
        best = members[0]
        arns = sorted({i["finding_ref"] for i in members})
        age = age_summary((ages[ref] for ref in arns), sla_enabled)
        serialized_key = json.dumps(raw_key, separators=(",", ":"), ensure_ascii=False)
        queue.append({
            "id": sha256(serialized_key.encode()).hexdigest()[:20],
            **{field_name: best[field_name] for field_name in (
                "priority", "action", "owner", "change_target", "package", "fixed_version", "evidence_kind",
            )},
            "findings": len(arns),
            "oldest_age_days": age["oldest_age_days"],
            "overdue_findings": age["sla"]["overdue_findings"] if sla_enabled else None,
            "sla_unknown_age_findings": age["sla"]["unknown_age_findings"] if sla_enabled else None,
            "assets": len({(i["asset"]["account"], i["asset"]["region"], i["asset"]["kind"], i["asset"]["id"])
                           for i in members}),
            "advisories": sorted({i["advisory"] for i in members}),
            "max_epss": max((i["epss"] for i in members if i["epss"] is not None), default=None),
            "best_severity_baseline_rank": min(ranks[arn] for arn in arns),
            "verification_steps": verification_steps(members),
            "evidence": members,
        })
    return sorted(queue, key=lambda i: (
        i["priority"],
        # Only fresh, deployed inventory confirms a workload. Scanner image usage
        # and stale, inactive, or missing inventory cannot supply this tie-break.
        -any(member["workload_live_confirmed"] for member in i["evidence"]),
        -i["findings"], -i["assets"],
        -(i["max_epss"] if i["max_epss"] is not None else -1),
        # A positive report breaks a remaining EPSS tie inside P2 only.
        -(i["priority"] == P2 and any(
            member["exploit_available_reported"] == "YES" and member["priority"] == P2
            for member in i["evidence"]
        )),
        i["best_severity_baseline_rank"], i["id"],
    ))


def p2_action_reasons(members):
    """Reasons for reviewing this P2 action, excluding lower-tier members and fix availability."""
    reasons = set()
    for row in members:
        if row["priority"] != P2:
            continue
        reasons.update(row["reasons"][1:])
        if row["owner"] is None:
            reasons.add("owner_unknown")
        if row["severity"] in REVIEW_SEVERITIES:
            reasons.add("severity_needs_review")
    return reasons.difference(("package_fix_reported_unavailable", "conflicting_fix_reports", "fix_scope_unverified"))


def p2_review_reasons(queue):
    """Count each reason at most once per P2 action, before the display cutoff."""
    counts = Counter()
    for group in queue:
        if group["priority"] == P2:
            counts.update(p2_action_reasons(group["evidence"]))
    return dict(sorted(counts.items()))


def check_workload_expansion(records, context):
    """Count the full join before building evidence dictionaries for any scanner."""
    # An unmatched or inexact record still emits one row. Each matching workload
    # beyond the first adds a row, and each row copies its ECS revision counts.
    rows = len(records)
    revisions = 0
    if context:
        matches = Counter(r.asset for r in records if r.identity_exact and r.asset in context)
        for asset, count in matches.items():
            workloads = context[asset]
            rows += count * (len(workloads) - 1)
            revisions += count * sum(len(w.task_definition_counts) for w in workloads)
    if rows > MAX_EVIDENCE_ROWS:
        raise InputError(f"run exceeds {MAX_EVIDENCE_ROWS} evidence rows; narrow the scope")
    if revisions > MAX_TASK_DEFINITION_ENTRIES:
        raise InputError(f"run exceeds {MAX_TASK_DEFINITION_ENTRIES} ECS task definition entries; narrow the scope")


def run(*, findings, workloads, kev_path, epss_path, coverage, policy,
        max_finding_age_hours=None, digest_map=None, base_lineage=None, previous=None, retirement_scope=None,
        package_graph=None, ecr_image_evidence=None, suppression_review_path=None,
        observation_history=None, observation_scope=None):
    if (observation_history is None) != (observation_scope is None):
        raise InputError("observation_history and observation_scope must be supplied together")
    history = (ObservationHistory.load(observation_history, observation_scope)
               if observation_history is not None else None)
    snapshot = {} if isinstance(findings, Capture) else None
    if previous is not None and snapshot is None:
        raise InputError("comparison requires a verified Inspector capture via --findings-dir")
    timings = [] if max_finding_age_hours is not None else None
    scope = RetirementScope.load(retirement_scope) if retirement_scope is not None else None
    suppressed = set() if suppression_review_path is not None else None
    records, diagnostics, scanner_files = read_records(
        findings, policy.as_of, policy.max_runtime_age_hours, timings, snapshot, scope, suppressed,
    )
    reconcile_fix_reports(records)
    if package_graph is not None:
        attach_graphs(records, package_graph)
    if scope is not None:
        if workloads is None:
            raise InputError("retirement review requires a workload inventory")
        if (scope.digest_map_sha256 is None) != (digest_map is None):
            raise InputError("retirement review requires the digest map and its reviewed hash together")
    inventory = Inventory.load(workloads, digest_map, policy.as_of,
                               expected_sha256=scope.workloads_sha256 if scope else None,
                               expected_map_sha256=scope.digest_map_sha256 if scope else None)
    context = inventory.by_asset
    check_workload_expansion(records, context)
    kev, kev_meta = kev_snapshot(kev_path)
    epss, epss_meta = epss_snapshot(epss_path, policy.as_of, policy.max_epss_age_days)
    items = []
    base_keys = {}
    ages = {}
    matched_assets, finding_assets, inexact = set(), set(), set()
    evidence_counts = dict.fromkeys(EVIDENCE_KINDS, 0)
    codes_by_record, diagnostic_summary = package_diagnostics(records)
    kev_loaded = kev_path is not None
    ambiguous_local_refs = set()
    if history is not None:
        seen_local = {}
        for rec in records:
            if rec.first_observed_at is None:
                seen_local.setdefault(rec.ref, set()).add(history.first_recorded_at(rec))
        ambiguous_local_refs = {ref for ref, vals in seen_local.items() if len(vals) > 1}
    for record, codes in zip(records, codes_by_record, strict=True):
        evidence_counts[record.package.evidence_kind] += 1
        age = ages.get(record.ref)
        if age is None:
            age = finding_age(record, policy.as_of, policy.sla_days, history=history)
            if record.ref in ambiguous_local_refs:
                age = {**age, "local_first_observed_at": None, "age_source": None,
                       "age_days": None, "sla_overdue": None}
            ages[record.ref] = age
        asset = record.asset
        if workloads is not None:
            finding_assets.add(asset)
            if not record.identity_exact:
                inexact.add(asset)
        if record.identity_exact and asset in context:
            matched_assets.add(asset)
        for workload in (context.get(asset) if record.identity_exact else None) or (None,):
            item = evidence(record, workload, kev, kev_loaded, epss, policy, age=age)
            if codes:
                item["diagnostic_codes"] = list(codes)
            if workload:
                item["deployment_source"] = workload.deployment_source
                if workload.observed_running_tasks is not None:
                    item["observed_running_tasks"] = workload.observed_running_tasks
                if workload.task_definition_counts:
                    item["task_definition_counts"] = dict(workload.task_definition_counts)
                if workload.identity_basis != "exact":
                    item["image_identity_basis"] = workload.identity_basis
                    item["requested_image_reference"] = workload.image_reference
            items.append(item)
        score = record.inspector_score
        base_keys[record.ref] = (-SEVERITIES[record.severity], -(score if score is not None else -1), record.ref)
    del codes_by_record

    baseline = sorted(base_keys, key=base_keys.__getitem__)
    queue = group_actions(items, baseline, ages, policy.sla_days is not None)
    urgent = {i["finding_ref"] for i in items if i["priority"] in {P0, P1}}
    diagnostics["distinct_findings_ranked"] = len(base_keys)
    diagnostics["evidence_rows"] = len(items)
    matched_requests, unmatched_requests = inventory.requested_counts(matched_assets)
    diagnostics["workload_inventory_assets_matched"] = matched_requests
    diagnostics["workload_inventory_assets_unmatched"] = unmatched_requests
    diagnostics["evidence_context_not_fresh"] = sum(i["context_state"] != "fresh" for i in items)
    diagnostics["evidence_epss_unknown"] = sum(i["epss"] is None for i in items)
    diagnostics["evidence_owner_unknown"] = sum(i["owner"] is None for i in items)
    if workloads is not None:
        diagnostics["finding_assets_without_workload_match"] = len(finding_assets - matched_assets)
    sources = {
        "finding_files": scanner_files,
        "kev": kev_meta, "epss": epss_meta,
        "inventory": "provided" if workloads else "not_provided",
        "coverage": coverage_snapshot(
            coverage, policy.as_of, timedelta(hours=policy.max_runtime_age_hours),
        ),
    }
    if history is not None:
        sources["observation_history"] = {
            "state": "provided",
            "schema": OBSERVATION_HISTORY_SCHEMA,
            "scope": history.scope,
            "capture_count": history.capture_count,
            "last_recorded_at": history.last_recorded_at.isoformat() if history.last_recorded_at else None,
        }
    report = {
        "schema_version": 3,
        "package_evidence_counts": evidence_counts,
        "package_diagnostics": diagnostic_summary,
        "finding_age": age_summary(ages.values(), policy.sla_days is not None, include_sources=history is not None),
        "policy": {**asdict(policy), "as_of": policy.as_of.isoformat()},
        "sources": sources,
        "diagnostics": dict(sorted(diagnostics.items())),
        "baseline": {
            "ordering": "severity, Inspector score if present, stable finding ref (not a vendor console order)",
            "top_refs": baseline[:policy.top],
            "top_arns": [ref for ref in baseline[:policy.top] if ref.startswith("arn:")],
            "urgent_findings_total": len(urgent),
            "urgent_findings_in_severity_top": len(urgent.intersection(baseline[:policy.top])),
            "urgent_findings_outside_severity_top": sorted(urgent.difference(baseline[:policy.top])),
        },
        "p2_review_reasons": p2_review_reasons(queue),
        "action_counts": dict(sorted(Counter(i["priority"] for i in queue).items())),
        "queue": queue,
    }
    if timings is not None:
        inputs = [timing.report(policy.as_of, max_finding_age_hours) for timing in timings]
        report["sources"]["finding_freshness"] = {"max_age_hours": max_finding_age_hours, "inputs": inputs}
        warnings = sorted({f"{field_name}_{item[field_name]}" for item in inputs
                           for field_name in ("update_state", "collection_state")
                           if item[field_name] in {"stale", "future", "missing"}})
        report["diagnostics"]["finding_freshness_warnings"] = warnings
    if workloads is not None:
        report["inventory_matching"] = inventory.report(matched_assets, finding_assets, inexact, policy)
        report["inventory_capture"] = inventory.capture(policy)
    if scope is not None:
        report["retirement_review"] = scope.report(inventory, records, policy)
    if ecr_image_evidence is not None:
        report["ecr_image_evidence"] = evidence_report(ecr_image_evidence, records, kev, kev_meta["state"], policy)
    if suppressed is not None:
        report["suppression_review"] = suppression_review(suppression_review_path, suppressed, policy.as_of)
    layers = layer_report(records, base_lineage)
    del records
    if base_lineage is not None or layers["os_package_observations"]:
        report["base_layers"] = layers
    report["run_metrics"] = run_metrics(queue, report.get("inventory_matching"), digest_map=digest_map is not None)
    if snapshot is not None:
        attach_priorities(snapshot, items, policy)
        attach_actions(snapshot, queue)
        snapshot["run_metrics"] = report["run_metrics"]
        report["finding_snapshot"] = snapshot
        if previous is not None:
            report["delta"] = compare(snapshot, previous)
    return report
