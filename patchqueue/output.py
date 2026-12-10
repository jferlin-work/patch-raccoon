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


def scoped_assets(group):
    keys = ("kind", "id", "account", "region")
    refs = {tuple(row["asset"][key] for key in keys) for row in group["evidence"]}
    return [dict(zip(keys, values)) for values in sorted(refs)]


def spreadsheet_cell(value):
    # CSV quoting keeps cells separate. A literal prefix also protects formula-like text.
    if isinstance(value, str):
        probe = unicodedata.normalize("NFKC", value)
        first = next((c for c in probe if c.isprintable() and not c.isspace()), "")
        if first in {"=", "+", "-", "@"} or value.startswith(("\t", "\r", "\n")):
            return "'" + value
    return value


def handoff(report, format_, stream):
    columns = ("action_id", "priority", "action", "package", "reported_version", "fixed_version",
               "owner", "change_target", "evidence_kind", "reasons", "diagnostic_codes", "paths", "assets",
               "remediation_surfaces", "remediation_evidence", "verification_steps")
    if format_ == "csv":
        writer = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\n")
        writer.writerow(columns)
    else:
        print("# Patch queue\n", file=stream)
        if not report["queue"]:
            print("No supported active package findings in these inputs.", file=stream)

    for group in report["queue"]:
        reasons = action_reasons(group)
        diagnostics = action_diagnostics(group)
        surfaces, surface_basis = action_surfaces(group)
        paths = sorted({row["path"] for row in group["evidence"] if row["path"]})
        assets = scoped_assets(group)
        reported = group["evidence"][0]["reported_version"]
        if format_ == "csv":
            values = (group["id"], group["priority"], group["action"], group["package"], reported,
                      group["fixed_version"], group["owner"], group["change_target"], group["evidence_kind"],
                      ", ".join(reasons), ", ".join(diagnostics), json.dumps(paths), json.dumps(assets),
                      surfaces, surface_basis, json.dumps(group["verification_steps"]))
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
            for step in group["verification_steps"]:
                print(f"    Verify: {step}", file=stream)
            for path in paths:
                print(f"    Path: {terminal(path, limit=None)}", file=stream)
            for asset in assets:
                print(f"    Asset: {json.dumps(asset)}", file=stream)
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
    for group in displayed:
        why = ", ".join(action_reasons(group))
        codes = action_diagnostics(group)
        diagnostic_text = " | diagnostics=" + ", ".join(codes) if codes else ""
        fix = f" -> {terminal(group['fixed_version'])}" if group["fixed_version"] else ""
        surfaces, surface_basis = action_surfaces(group)
        print(f"{group['priority']} {group['action']} {terminal(group['package'])}{fix}"
              f" | {group['evidence_kind']} | owner={terminal(group['owner'])} | {group['assets']} asset(s)"
              f" | {surfaces} ({surface_basis}) | {why}{diagnostic_text} | {group['id']}", file=out)
    print("Verification steps for the displayed actions:", file=out)
    for step in dict.fromkeys(step for group in displayed for step in group["verification_steps"]):
        print("  " + step, file=out)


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
