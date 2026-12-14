"""Local evidence checks for a proposed comment. No transport or ledger writes."""

from hashlib import sha256
import json
import re

from patchqueue import Capture
from patchqueue.history import STATUSES, validate_snapshot
from patchqueue.inputs import InputError, rows, time
from .issue_api import IssueAPI, integer_id

REVIEW = "patch-raccoon/ticket-review/v1"
RECEIPTS = "patch-raccoon/ticket-receipts/v1"


def fingerprint(value):
    digest = sha256()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    for part in encoder.iterencode(value):
        digest.update(part.encode("utf-8"))
    return digest.hexdigest()


def checked_snapshot(report, directory):
    """Replay the page and count checks, then bind the queue to that exact observation."""
    snapshot = report.get("finding_snapshot")
    start, end, ranked = validate_snapshot(snapshot)
    actual = {}
    for _ in Capture(directory).pages(snapshot=actual):
        pass
    raw = {k: snapshot[k] for k in actual}
    raw["findings"] = {ref: dict(row, priority=None, reason=None)
                       for ref, row in snapshot["findings"].items()}
    status_filter = actual["filter_criteria"].get("findingStatus")
    if status_filter is not None:
        if not isinstance(status_filter, list) or not status_filter or not all(
                rule.get("comparison") == "EQUALS" and rule.get("value") in STATUSES
                for rule in rows(status_filter, "findingStatus")):
            raise InputError("Ticket history needs explicit lifecycle status scope.")
        statuses = {rule["value"] for rule in status_filter}
        if not {"ACTIVE", "CLOSED"} <= statuses or any(r["status"] not in statuses for r in actual["findings"].values()):
            raise InputError("Ticket history needs consistent ACTIVE and CLOSED status coverage.")
    membership = {a["id"]: sorted({e["finding_ref"] for e in a["evidence"]}) for a in report["queue"]}
    if (fingerprint(raw) != fingerprint(actual) or ranked != time(report["policy"]["as_of"], "as_of")
            or snapshot.get("actions") != membership or len(membership) != len(report["queue"])):
        raise InputError("Ticket history requires the full queue and matching count-verified capture.")
    return snapshot, start, end, ranked


def verified_notes(report, destination, *, previous, prior_plan, receipts, project_id,
                   previous_capture, capture, current_ids):
    """Correlate confirmed issue receipts; no status alone verifies remediation."""
    old, _, end, ranked = checked_snapshot(previous, previous_capture)
    new, start, _, current_ranked = checked_snapshot(report, capture)
    if (start <= end or current_ranked < ranked or old["region"] != new["region"]
            or fingerprint(old["filter_criteria"]) != fingerprint(new["filter_criteria"])
            or fingerprint(old["ranking_policy"]) != fingerprint(new["ranking_policy"])):
        raise InputError("Ticket history requires later, non-overlapping captures in the same scope and policy.")
    if (prior_plan.get("schema") != REVIEW or prior_plan["destination"] != destination
            or prior_plan["report_sha256"] != fingerprint(previous)
            or receipts.get("schema") != RECEIPTS or receipts["plan_sha256"] != fingerprint(prior_plan)
            or receipts["project_id"] != integer_id(project_id)):
        raise InputError("Receipt, project, destination or previous plan mismatch.")

    issues = {item["id"]: item for item in prior_plan["issues"]}
    if len(issues) != len(prior_plan["issues"]):
        raise InputError("Duplicate ticket identity.")
    api = IssueAPI(destination)
    seen_issues, seen_remote, seen_deliveries = set(), set(), set()
    skipped = []
    for row in rows(receipts.get("tickets"), "tickets"):
        key, remote = row["id"], api.issue_id(row["remote"])
        if (set(row) != {"id", "remote", "delivery", "state", "accepted_at", "note"}
                or row["state"] != "accepted" or key not in issues or key in seen_issues
                or remote in seen_remote or row["delivery"] in seen_deliveries
                or not re.fullmatch("[a-f0-9]{32}", row["delivery"])
                or not ranked <= time(row["accepted_at"], "accepted_at") < start):
            raise InputError("An unambiguous, confirmed issue receipt is required.")
        seen_issues.add(key)
        seen_remote.add(remote)
        seen_deliveries.add(row["delivery"])
        issue = issues[key]
        ids = issue["action_ids"]
        if not ids or not set(ids) <= old["actions"].keys() or issue["kind"] == "retirement":
            raise InputError("Only prior active finding actions support lifecycle notes.")
        refs = sorted({ref for action in ids for ref in old["actions"][action]})
        if not refs or refs != issue["finding_refs"]:
            raise InputError("Prior ticket finding membership mismatch.")
        note_id = fingerprint([destination, receipts["project_id"], remote, key, refs])
        note = row["note"]
        if note is not None:
            if (set(note) != {"id", "state"} or note["id"] != note_id
                    or note["state"] not in {"accepted", "pending"}):
                raise InputError("Unrecognized note receipt; reconcile before retrying.")
            reason = "note_" + note["state"]
        elif key in current_ids or any(action in new["actions"] for action in ids):
            reason = "still_proposed"
        elif any(new["findings"].get(ref, {}).get("status") != "CLOSED" for ref in refs):
            reason = "not_all_explicitly_closed"
        else:
            # Inspector can close findings when an image loses scan eligibility.
            reason = "scanner_closed_needs_remediation_proof"
        skipped.append({"issue_id": key, "reason": reason})
    return [], skipped
