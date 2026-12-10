"""Explicit, offline gate over supported active package evidence only."""

from datetime import timedelta

from .inputs import InputError, fresh, time


PRESET = "kev-or-critical-live-fix"


def kev_current(report, max_age_hours):
    receipt = report["sources"]["kev"]
    if receipt["state"] != "loaded" or not isinstance(receipt.get("catalog_date_released"), str):
        return False
    try:
        released = time(receipt["catalog_date_released"], "KEV catalog release")
    except InputError:
        return False
    return fresh(released, time(report["policy"]["as_of"], "as-of"), timedelta(hours=max_age_hours))


def critical_live_fix(row):
    if row["severity"] == "UNTRIAGED":
        return None
    if row["severity"] != "CRITICAL":
        return False
    reasons = row["reasons"]
    if "conflicting_fix_reports" in reasons:
        return None
    if not row["fixed_version"]:
        return False if "package_fix_reported_unavailable" in reasons else None
    if row["evidence_kind"] not in {"installed", "os_database"} or "manifest_provenance_unknown" in reasons:
        return None
    if (row["workload_live_confirmed"]
            and row.get("image_identity_basis", "exact") in {"exact", "observed_child"}):
        return True
    # Missing or negative inventory observations do not prove no other workload uses this asset.
    return None


def run_gate(report, max_kev_age_hours, stream):
    current = kev_current(report, max_kev_age_hours)
    findings = {}
    for group in report["queue"]:
        for row in group["evidence"]:
            # A stale catalog cannot clear a candidate. The gate requires a current catalog even for a match.
            kev = row["kev"] if current else None
            critical = critical_live_fix(row)
            ref = row["finding_ref"]
            previous = findings.get(ref, False)
            if any(result is True for result in (previous, kev, critical)):
                findings[ref] = True
            elif None in (previous, kev, critical):
                findings[ref] = None
            else:
                findings[ref] = False
    matched = sum(result is True for result in findings.values())
    unresolved = sum(result is None for result in findings.values())
    freshness_warned = bool(report["diagnostics"].get("finding_freshness_warnings"))
    # A successful empty import does not establish an independently verified clean scope.
    status, code = (("blocked", 1) if matched else ("inconclusive", 3) if unresolved or not findings or freshness_warned
                    else ("no_match_in_evaluated_inputs", 0))
    kev_state = "current" if current else "not_current_or_missing"
    print(f"Gate {PRESET}: {status}; matched={matched}; unresolved={unresolved}; "
          f"evaluated={len(findings)}; kev={kev_state}; "
          f"finding_freshness_warning={'yes' if freshness_warned else 'no'}.", file=stream)
    return code
