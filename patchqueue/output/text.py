"""Developer view of the queue and its supporting evidence."""

from ..diagnostics import BUNDLED_TOOL
from .common import (
    REBUILD_GUIDANCE, action_diagnostics, action_reasons, action_surfaces, asset_key, asset_locations,
    brief_why, coverage_label, image_deployment_note, print_rebuilds, rebuild_index, rebuild_scope,
    scope_advisories, terminal, workload_evidence,
)
from .overview import (
    metrics, print_coverage_gaps, print_impact, print_protected_image_findings, print_suppression_review,
    report_action_history, report_layer_advisories,
)


def text_rows(report):
    return report["queue"][:report["policy"]["top"]]


def summary(report, out):
    print_impact(report, out)
    if "delta" in report:
        changes = report["delta"]["counts"]
        print("Finding changes: " + ", ".join(f"{key}={count}" for key, count in changes.items()), file=out)
        if report["delta"]["priority_comparison"] == "policy_changed":
            print("Priority comparison skipped because the ranking policy changed.", file=out)
    activity = report_action_history(report, out)
    report_layer_advisories(report, out)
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
    print_coverage_gaps(report, out)
    print_suppression_review(report, out)
    print_protected_image_findings(report, out)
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
        if by_source := report["finding_age"].get("by_source"):
            scanner_src = by_source["scanner"]
            local_src = by_source["local_history"]
            print(
                f"SLA sources: scanner first-observed={scanner_src['overdue_findings']}/"
                f"{scanner_src['applicable_findings']} overdue; "
                f"local observation history={local_src['overdue_findings']}/"
                f"{local_src['applicable_findings']} overdue (not scanner first-observed).",
                file=out,
            )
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
    _print_actions(report, activity, out)


def _print_actions(report, activity, out):
    displayed = text_rows(report)
    labels = asset_locations(displayed)
    by_component = rebuild_index(report)
    for group in displayed:
        why = ", ".join(action_reasons(group))
        codes = action_diagnostics(group)
        diagnostic_text = " | diagnostics=" + ", ".join(codes) if codes else ""
        fix = f" -> {terminal(group['fixed_version'])}" if group["fixed_version"] else ""
        if fix and BUNDLED_TOOL in codes:
            fix = f" | scanner-reported component fix={terminal(group['fixed_version'])}"
        surfaces, surface_basis = action_surfaces(group)
        owner = f" | owner={terminal(group['owner'])}" if group["owner"] else ""
        print(f"{group['priority']} {group['action']} {terminal(group['package'])}{fix}"
              f" | evidence={group['evidence_kind']} | reported_version={terminal(group['evidence'][0]['reported_version'])}"
              f"{owner} | {coverage_label(group)}"
              f" | {surfaces} ({surface_basis}) | {why}{diagnostic_text} | {group['id']}", file=out)
        if change := activity.get(group["id"]):
            print("  Since prior capture: " + change["state"].replace("_", " ") + ".", file=out)
        locations = workload_evidence(group)
        for scope, members in locations:
            name = terminal(scope["workload"], limit=None) if scope["status"] == "confirmed" else "unconfirmed"
            asset = scope["asset"]
            locator = f" | {asset['kind']} {labels[asset_key(asset)]}"
            reason = brief_why(group["priority"], members)
            print(f"  workload={name} | {scope['status']}{locator} | {reason}"
                  f" | advisories={terminal(scope_advisories(members), limit=None)}", file=out)
            if scope["verification"]:
                print("    " + scope["verification"], file=out)
            if note := image_deployment_note(scope, members):
                print("    " + note, file=out)
        print_rebuilds(rebuild_scope(group["evidence"], by_component), labels, out)
        for step in group["verification_steps"]:
            print("  - " + step, file=out)
