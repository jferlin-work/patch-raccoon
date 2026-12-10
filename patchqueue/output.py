"""Private evidence output and an allowlisted operational metrics projection."""

from collections import Counter
import csv
import json
import unicodedata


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


def action_reasons(group):
    # Only members at the group's priority explain why it holds that position.
    return list(dict.fromkeys(reason for row in group["evidence"]
                              if row["priority"] == group["priority"] for reason in row["reasons"]))


def action_diagnostics(group):
    return sorted({code for row in group["evidence"] for code in row.get("diagnostic_codes", ())})


def action_surfaces(group):
    surfaces, evidence = set(), set()
    for row in group["evidence"]:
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


def workload_scope(group):
    """Pair deployment evidence with the specific asset and keep image usage separate."""
    scopes = {}
    for row in group["evidence"]:
        asset = {key: row["asset"][key] for key in ASSET_FIELDS}
        name, check = None, None
        if row["workload_live_confirmed"]:
            name, status = row["workload"], "confirmed"
            if row.get("image_identity_basis") == "platform_child":
                check = "The child digest was inferred from the platform. Verify it on the running workload."
        else:
            if row["context_state"] != "fresh":
                status = "inventory_" + row["context_state"]
            elif "deployment_reported_inactive" in row["reasons"]:
                status = "deployment_inactive"
            else:
                status = "deployment_unknown"
            check = SCOPE_GAPS[status]
            if row["asset_live_positive"] and row["remediation_surface"] == "ecr_image_build":
                check += " Image usage alone cannot identify the running workload."
            check += " Confirm whether and where this artifact is deployed"
            check += " before checking a workload control." if group["action"] == "MITIGATE" else "."
        key = (*asset.values(), name or "", status, check or "")
        scopes[key] = {"asset": asset, "workload": name, "status": status, "verification": check}
    return [scopes[key] for key in sorted(scopes)]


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


def rebuild_scope(group, by_component):
    entries = {}
    for row in group["evidence"]:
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


def print_rebuilds(entries, stream):
    for entry in entries:
        build = entry["rebuild"]
        if build:
            detail = (f"REBUILD_BASE {terminal(build['base_target'], limit=None)} "
                      f"(owner {terminal(build['base_owner'], limit=None)}, base {build['base_manifest_digest']})")
        else:
            detail = "No verified base rebuild for this component. Check its build lineage and package evidence."
        print(f"    {detail} | image {json.dumps(entry['asset'])} | layer {entry['source_layer_hash']}"
              f" | path {terminal(entry['path'], limit=None)}", file=stream)


def spreadsheet_cell(value):
    # CSV quoting keeps cells separate. A literal prefix also protects formula-like text.
    if isinstance(value, str):
        probe = unicodedata.normalize("NFKC", value)
        first = next((c for c in probe if c.isprintable() and not c.isspace()), "")
        if first in {"=", "+", "-", "@"} or value.startswith(("\t", "\r", "\n")):
            return "'" + value
    return value


def handoff(report, format_, stream):
    by_component = rebuild_index(report)
    columns = ("action_id", "priority", "action", "package", "reported_version", "fixed_version",
               "owner", "change_target", "evidence_kind", "reasons", "diagnostic_codes", "paths", "assets",
               "remediation_surfaces", "remediation_evidence", "verification_steps", "workload_scope", "base_rebuilds")
    if format_ == "csv":
        writer = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\n")
        writer.writerow(columns)
    else:
        print("# Patch queue\n", file=stream)
        if by_component:
            print(REBUILD_GUIDANCE, file=stream, end="\n\n")
        if not report["queue"]:
            print("No supported active package findings in these inputs.", file=stream)

    for group in report["queue"]:
        reasons = action_reasons(group)
        diagnostics = action_diagnostics(group)
        surfaces, surface_basis = action_surfaces(group)
        paths = sorted({row["path"] for row in group["evidence"] if row["path"]})
        scope = workload_scope(group)
        rebuilds = rebuild_scope(group, by_component)
        reported = group["evidence"][0]["reported_version"]
        if format_ == "csv":
            values = (group["id"], group["priority"], group["action"], group["package"], reported,
                      group["fixed_version"], group["owner"], group["change_target"], group["evidence_kind"],
                      ", ".join(reasons), ", ".join(diagnostics), json.dumps(paths), json.dumps(scoped_assets(group)),
                      surfaces, surface_basis, json.dumps(group["verification_steps"]), json.dumps(scope),
                      json.dumps(rebuilds))
            writer.writerow(spreadsheet_cell(value) for value in values)
        else:
            # The heading contains only policy enums. Literal, single-line values cannot add markup.
            print(f"## {group['priority']} {group['action']}\n", file=stream)
            for label, value in (("Package", group["package"]), ("Reported version", reported),
                                 ("Candidate fix", group["fixed_version"]), ("Owner", group["owner"]),
                                 ("Change target", group["change_target"]), ("Evidence", group["evidence_kind"]),
                                 ("Remediation surface", surfaces), ("Surface evidence", surface_basis),
                                 ("Reasons", ", ".join(reasons)), ("Action ID", group["id"])):
                print(f"    {label}: {terminal(value, limit=None)}", file=stream)
            if diagnostics:
                print(f"    Diagnostics: {', '.join(diagnostics)}", file=stream)
            for entry in scope:
                print(f"    Asset: {json.dumps(entry['asset'])}", file=stream)
                if entry["workload"] is None:
                    print(f"    Workload unconfirmed: {entry['verification']}", file=stream)
                else:
                    print(f"    Confirmed workload: {terminal(entry['workload'], limit=None)}", file=stream)
                    if entry["verification"]:
                        print(f"    Verify: {entry['verification']}", file=stream)
            print_rebuilds(rebuilds, stream)
            for step in group["verification_steps"]:
                print(f"    Verify: {step}", file=stream)
            for path in paths:
                print(f"    Path: {terminal(path, limit=None)}", file=stream)
            print(file=stream)


def summary(report, out):
    if "delta" in report:
        changes = report["delta"]["counts"]
        print("Finding changes: " + ", ".join(f"{key}={count}" for key, count in changes.items()), file=out)
        if report["delta"]["priority_comparison"] == "policy_changed":
            print("Priority comparison skipped because the ranking policy changed.", file=out)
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
    displayed = report["queue"][:counts["comparison_size"]]
    by_component = rebuild_index(report)
    for group in displayed:
        why = ", ".join(action_reasons(group))
        codes = action_diagnostics(group)
        diagnostic_text = " | diagnostics=" + ", ".join(codes) if codes else ""
        fix = f" -> {terminal(group['fixed_version'])}" if group["fixed_version"] else ""
        surfaces, surface_basis = action_surfaces(group)
        print(f"{group['priority']} {group['action']} {terminal(group['package'])}{fix}"
              f" | {group['evidence_kind']} | owner={terminal(group['owner'])} | {group['assets']} asset(s)"
              f" | {surfaces} ({surface_basis}) | {why}{diagnostic_text} | {group['id']}", file=out)
        print_rebuilds(rebuild_scope(group, by_component), out)
        for step in group["verification_steps"]:
            print("  - " + step, file=out)


def render(report, format_, stream):
    if format_ == "text":
        summary(report, stream)
    elif format_ == "snapshot-json":
        json.dump(report["finding_snapshot"], stream, separators=(",", ":"), allow_nan=False)
        stream.write("\n")
    elif format_ in {"markdown", "csv"}:
        handoff(report, format_, stream)
    else:
        payload = report if format_ == "json" else metrics(report)
        json.dump(payload, stream, indent=2 if format_ == "json" else None, allow_nan=False)
        stream.write("\n")
