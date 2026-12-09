"""Private evidence output and an allowlisted operational metrics projection."""

from collections import Counter
import json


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


def summary(report, out):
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
    reasons = report["p2_review_reasons"]
    if reasons:
        print("P2 review reasons (actions can overlap): " + ", ".join(
            f"{key}={count}" for key, count in reasons.items()
        ), file=out)
    exclusions = report["diagnostics"]
    if "finding_assets_without_workload_match" in exclusions:
        print(f"{exclusions['finding_assets_without_workload_match']} ranked assets without a matching workload row.", file=out)
    for key, unit in (("excluded_closed", "findings"), ("excluded_suppressed", "findings"),
                      ("excluded_finding_type", "findings"), ("excluded_resource_type", "resources")):
        if exclusions.get(key):
            print(f"{key}={exclusions[key]} ({unit})", file=out)
    if not report["queue"]:
        print("No supported active package findings in these inputs. Fleet coverage is not implied.", file=out)
        return
    for group in report["queue"][:counts["comparison_size"]]:
        why = group["evidence"][0]["reasons"][0]
        fix = f" -> {terminal(group['fixed_version'])}" if group["fixed_version"] else ""
        print(f"{group['priority']} {group['action']} {terminal(group['package'])}{fix}"
              f" | {group['evidence_kind']} | owner={terminal(group['owner'])} | {group['assets']} asset(s)"
              f" | {why} | {group['id']}", file=out)


def render(report, format_, stream):
    if format_ == "text":
        summary(report, stream)
    else:
        payload = report if format_ == "json" else metrics(report)
        json.dump(payload, stream, indent=2 if format_ == "json" else None, allow_nan=False)
        stream.write("\n")
