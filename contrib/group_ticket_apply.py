"""Exact approve/apply for confidential grouped tickets. Never runs from weekly sync."""

from collections import Counter
from datetime import UTC, datetime
import json
from pathlib import Path
import re
import sqlite3
import sys
from uuid import uuid4

from patchqueue.history import TIERS
from patchqueue.inputs import InputError, rows, time
from .connections import ScopeParser, SetupError, field, load_config, target_name, target_spec, targets
from .issue_api import DeliveryError, IssueAPI, integer_id
from .private_files import save_new
from .ticket_apply_io import private_read
from .ticket_lifecycle import RECEIPTS, REVIEW, fingerprint
from .ticket_plan import REVIEWED_OWNER_SOURCES, known
from .ticket_privacy import OPAQUE_PROVIDERS, label, opaque_title, ticket_detail_lines
from .tickets import STEPS, bind_project, choose_targets, ledger

APPROVAL = "patch-raccoon/group-ticket-approval/v1"
ID = re.compile("[0-9a-f]{20}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}")
SLA = {"unconfigured", "past limit", "none confirmed overdue"}
KINDS = {"change": "Review remediation", "retirement": "Review artifact retirement",
         "exception": "Review patch exception", "verify_base_image": "Verify base image"}
MAX_WRITES = 50
MAX_GROUP_SUMMARIES = 3


def checked_labels(values):
    if (not isinstance(values, list) or len(values) > 16 or
            any(not label(item, LABEL) for item in values) or len(set(values)) != len(values)):
        raise InputError("Invalid or duplicate approved labels.")
    return sorted(values)


def group_display_settings(dest, value):
    if (not isinstance(value, dict) or set(value) - {"actions", "distinct_findings"}
            or any(type(v) is not int or not 1 <= v <= 10_000_000 for v in value.values())):
        raise InputError("Group display thresholds must be integers from 1 through 10,000,000.")
    if value and (dest["type"] != "github" or dest.get("detail", "reference-only") == "reference-only"):
        raise InputError("Group display thresholds require elevated private GitHub detail.")
    return value


def group_summary_lines(dest, issue, actions, *, legacy=False, display=None):
    display = display or {}
    action_count = len(actions)
    finding_count = len(set(issue["finding_refs"])) if "distinct_findings" in display else None
    large = (action_count >= display.get("actions", MAX_GROUP_SUMMARIES + 1)
             or (finding_count is not None and finding_count >= display["distinct_findings"]))
    if legacy or (not large and action_count <= MAX_GROUP_SUMMARIES):
        summaries = list(dict.fromkeys(tuple(ticket_detail_lines(dest, action)) for action in actions))
        return [line for summary in summaries[:5] for line in summary] + (
            ["Additional change details remain in the private plan."] if len(summaries) > 5 else [])
    # Summaries are already disclosure-filtered. Rank a repeated summary once,
    # using its highest-ranked constituent, rather than adding overlapping counts.
    summary_ranks = {}
    for action in actions:
        summary = tuple(ticket_detail_lines(dest, action))
        rank = (action["priority"], -action["evidence"]["findings"], summary)
        summary_ranks[summary] = min(rank, summary_ranks.get(summary, rank))
    summaries = sorted(summary_ranks, key=summary_ranks.get)
    lines = []
    if large:
        lines.append(f"Grouped actions: {action_count}.")
        if dest["detail"] == "full-evidence":
            lines.append(f"Distinct input findings across this group: {len(set(issue['finding_refs']))}.")
    shown = min(MAX_GROUP_SUMMARIES, len(summaries))
    lines.append(f"Showing {shown} of {len(summaries)} distinct action summaries; full group in the private plan.")
    for i, summary in enumerate(summaries[:shown], 1):
        lines.append(f"Action summary {i}:")
        lines.extend(summary)
    return lines


def draft(dest, issue, approved_labels, as_of, *, legacy=False, display=None):
    kind = issue["kind"]
    if kind not in KINDS or issue["priority"] not in TIERS:
        raise InputError("Unknown issue kind or priority.")
    ids = issue["action_ids"]
    regex = r"retire:[0-9a-f]{20}" if kind == "retirement" else ID
    if (not isinstance(ids, list) or not ids or len(set(ids)) != len(ids) or
            any(not re.fullmatch(regex, key) for key in ids)):
        raise InputError("Draft requires distinct underlying actions.")
    actions = list(rows(issue["actions"], "issue actions"))
    if kind == "retirement":
        if actions or len(ids) != 1 or issue["action"] != "RETIRE_REVIEW" or issue["priority"] != "P3_PLAN":
            raise InputError("Retirement proposals are single review-only items.")
    elif ([a["id"] for a in actions] != ids or any(
            a["action"] not in STEPS or a["priority"] not in TIERS or a["sla"] not in SLA for a in actions
    ) or min(a["priority"] for a in actions) != issue["priority"]):
        raise InputError("Underlying actions do not agree with selected draft.")

    verify_base = kind == "verify_base_image"
    if verify_base and (legacy or issue.get("basis") != kind or issue.get("action") != "VERIFY_BASE_IMAGE"
                        or issue.get("lineage_verified") is not False or issue.get("review_only") is not True
                        or issue.get("exception") is not None or len(actions) != 1
                        or any(a["action"] != "PATCH" or a["priority"] not in TIERS[:2] for a in actions)):
        raise InputError("Base image verification requires urgent PATCH evidence and explicitly unverified lineage.")
    if not verify_base and (issue.get("basis") == "verify_base_image" or issue.get("action") == "VERIFY_BASE_IMAGE"
                            or "lineage_verified" in issue or "review_only" in issue):
        raise InputError("Base image verification evidence cannot be delivered as remediation.")

    route = issue["route"]
    if not route or not known(issue["owner"]) or issue.get("owner_source") not in REVIEWED_OWNER_SOURCES:
        raise SetupError("Grouped writes require a resolved, non-default owner and exact routing rule.")
    if (set(route) != {"destination", "labels", "issue_type"} or route["destination"] not in {
            target_name(dest), target_spec(dest), target_spec(dest).partition(";")[0]}):
        raise InputError("Issue route does not match the approved destination.")
    requested_labels = checked_labels(route["labels"])
    if verify_base:
        requested_labels = []  # Verification never emits labels that could trigger remediation automation.
    if set(requested_labels) - set(approved_labels):
        raise InputError("Required route label was not explicitly approved.")
    key = issue["id"]
    marker = "Patch Raccoon reference: group-" + key
    body = [marker, f"Priority: {issue['priority']}"]
    detail = dest.get("detail", "reference-only") != "reference-only"
    if verify_base:
        body.extend(("Verify which base image and build supplied the reported package.",
                     "Build lineage is unverified. This is a verification request only."))
    elif kind == "retirement":
        body.append("Review consumers, rollback and retention. This issue does not authorize deletion.")
        if detail:
            for field_, display in (("last_pushed", "Last push"), ("last_recorded_pull", "Last recorded pull")):
                value = issue["retirement"][field_]["age_days"]
                if value is not None and (type(value) is not int or not 0 <= value <= 365000):
                    raise InputError("Invalid retirement age.")
                body.append(f"{display} age: " + ("unknown" if value is None else f"{value} days"))
            lifecycle = issue["retirement"]["lifecycle_policy"]["state"]
            if lifecycle not in {"present", "absent", "unknown"}:
                raise InputError("Invalid retirement lifecycle evidence.")
            body.append("Lifecycle policy: " + lifecycle)
    else:
        body.extend(STEPS[k] for k in sorted({a["action"] for a in actions}))
        sla = {a["sla"] for a in actions}
        body.append("Team SLA: " + ("past limit" if "past limit" in sla else
                    "none confirmed overdue" if "none confirmed overdue" in sla else "unconfigured"))
        if kind == "exception":
            exception = issue["exception"]
            if (not exception["owner"] or exception["owner"] != issue["owner"] or
                    any(a["action"] == "PATCH" for a in actions)):
                raise InputError("Exception needs one reviewed owner and no patch action.")
            due = time(exception["review_by"], "review by")
            if exception["overdue"] is not (as_of > due):
                raise InputError("Exception review state disagrees with the evaluation time.")
            body.append(f"Review by: {due.isoformat()}")
            if exception["overdue"]:
                body.append("Review due date has passed.")
            if detail:
                owner = label(exception["owner"], LABEL)
                if not owner:
                    raise InputError("Use an approved team code for the exception owner.")
                body.append(f"Review owner code: {owner}")
            body.append("Review only; this issue does not grant a risk exception or suppress a finding.")
        if detail:
            body.extend(group_summary_lines(dest, issue, actions, legacy=legacy, display=display))
    body.append("Use the group reference to find the detailed evidence in the approved private plan.")
    version = fingerprint([body, requested_labels, sorted(ids), issue["finding_refs"]])
    intent = {"verify_base_image": True} if verify_base else {}
    if dest["type"] in OPAQUE_PROVIDERS:
        if requested_labels:
            raise SetupError("GitLab and Jira group writes do not send labels. Remove route labels to use opaque delivery.")
        ref = fingerprint(["group", key])[:24]
        return {"id": key, "marker": "Patch Raccoon reference: " + ref, "title": opaque_title(ref),
                "version": version, "labels": [], "action_ids": ids, "body": "Patch Raccoon reference: " + ref, **intent}
    return {"id": key, "marker": marker, "title": f"{KINDS[kind]} · group-{key}", "version": version,
            "labels": requested_labels, "action_ids": ids, "body": "\n".join([*body, "Observation: " + version]), **intent}


def require_urgent_coverage(plan):
    if plan.get("schema") != REVIEW:
        raise InputError("Only a deliverable ticket plan can be applied.")
    if plan.get("urgent_blockers") != {}:
        raise InputError("Regenerate the ticket plan to verify urgent coverage before approving or applying.")


def make_approval(plan, dest, project, selected, labels, *, legacy=False, recovery=False, display=None):
    display = group_display_settings(dest, {} if display is None else display)
    if dest["type"] not in {"github", *OPAQUE_PROVIDERS} or dest.get("visibility", "confidential") != "confidential":
        raise SetupError("Grouped writes require a confidential issue destination.")
    if dest["type"] in OPAQUE_PROVIDERS and dest.get("detail", "reference-only") != "reference-only":
        raise SetupError("GitLab and Jira grouped writes are reference-only.")
    if dest["type"] == "jira" and not (dest.get("issue_type_id") and dest.get("security_level_id")):
        raise SetupError("Grouped Jira delivery requires explicit issue type and security level IDs.")
    if (plan.get("schema") != REVIEW or plan["destination"] != dest or plan["notes"]
            or type(plan["cap"]) is not int or plan["cap"] < 0 or len(plan["issues"]) > plan["cap"]):
        raise InputError("Expected matching confidential destination plan without closure notes.")
    if not recovery:
        require_urgent_coverage(plan)
    index = {}
    for item in rows(plan["issues"], "plan issues"):
        key = item["id"]
        if not ID.fullmatch(key) or key in index:
            raise InputError("Invalid or duplicate group identifier.")
        if item["kind"] == "verify_base_image" and plan.get("verify_base_image_opt_in") is not True:
            raise InputError("Base image verification requires an explicitly opted-in ticket plan.")
        index[key] = item
    if (not 1 <= len(selected) <= MAX_WRITES or len(set(selected)) != len(selected)
            or not set(selected) <= index.keys()):
        raise InputError("Select one to 50 issues within the plan cap.")
    labels = checked_labels(labels)
    stamp = time(plan["as_of"], "as_of")
    writes = [draft(dest, item, labels, stamp, legacy=legacy, display=display) for key, item in index.items() if key in selected]
    membership = [x for item in writes for x in item["action_ids"]]
    if len(membership) != len(set(membership)):
        raise InputError("Selected drafts contain overlapping actions.")
    result = {"schema": APPROVAL, "plan_sha256": fingerprint(plan), "destination": dest,
              "project_id": integer_id(project), "issue_ids": selected, "approved_labels": labels, "writes": writes}
    if display:
        result["group_display"] = display
    return result


def verify_approval(plan, dest, approved, sha256, command):
    if sha256 != fingerprint(approved):
        raise InputError("Approval does not match the exact plan, scope or selection.")
    inputs = (plan, dest, approved["project_id"], approved["issue_ids"], approved["approved_labels"])
    recovery = command in {"reconcile", "receipts"}
    display = approved.get("group_display", {})
    if approved == make_approval(*inputs, recovery=recovery, display=display):
        return
    # Read-only recovery may verify an already approved old body. Apply never
    # changes the user's approved payload, retries it, or skips pending state.
    if recovery and not display and approved == make_approval(*inputs, legacy=True, recovery=True):
        return
    raise InputError("Approval does not match the current payload. Re-prepare and review before applying.")


def state(db):
    db.execute("""CREATE TABLE IF NOT EXISTS group_acceptances (
        plan TEXT, id TEXT, remote TEXT NOT NULL, delivery TEXT NOT NULL, accepted_at TEXT NOT NULL,
        PRIMARY KEY (plan, id))""")
    db.execute("CREATE TABLE IF NOT EXISTS grouped_pending (id TEXT PRIMARY KEY, approval TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS verify_base_groups (id TEXT PRIMARY KEY)")


def mapping(db, key):
    return db.execute("SELECT * FROM actions WHERE action=?", (key,)).fetchone()


def group_key(id_):
    return "group/" + id_


def membership_key(item, action):
    return "verify-base/" + action if item.get("verify_base_image") is True else action


def reserve(db, items):
    for item in items:
        key = group_key(item["id"])
        row = mapping(db, key)
        if row and row["pending"]:
            raise DeliveryError("A selected group has an unresolved prior write. Reconcile first.")
        verification = db.execute("SELECT 1 FROM verify_base_groups WHERE id=?", (key,)).fetchone()
        if (verification and item.get("verify_base_image") is not True
                or row and not verification and item.get("verify_base_image") is True):
            raise DeliveryError("Group is already bound to a different review or remediation intent.")
        for action in item["action_ids"]:
            member = membership_key(item, action)
            current = db.execute("SELECT group_id FROM grouped_members WHERE action=?", (member,)).fetchone()
            existing_remediation = member != action and db.execute(
                "SELECT 1 FROM grouped_members WHERE action=?", (action,)).fetchone()
            if (mapping(db, action) or existing_remediation
                    or (current and current["group_id"] != item["id"])):
                raise DeliveryError("A selected action is already tracked by another issue.")


def accept(db, id_, plan, remote, receipt):
    db.execute("INSERT OR IGNORE INTO group_acceptances VALUES (?,?,?,?,?)",
               (plan, id_, remote, receipt, datetime.now(UTC).isoformat()))


def finish(db, item, plan, remote):
    key = group_key(item["id"])
    row = mapping(db, key)
    with db:
        db.execute("UPDATE actions SET remote=?, sent=pending, pending=NULL WHERE action=?", (remote, key))
        db.execute("DELETE FROM grouped_pending WHERE id=?", (key,))
        accept(db, item["id"], plan, remote, row["receipt"])


def pending(db, item, stamp, approval_hash):
    key = group_key(item["id"])
    receipt = uuid4().hex
    with db:
        db.execute("INSERT INTO grouped_pending VALUES (?,?)", (key, approval_hash))
        if item.get("verify_base_image") is True:
            db.execute("INSERT OR IGNORE INTO verify_base_groups VALUES (?)", (key,))
        db.executemany("INSERT OR IGNORE INTO grouped_members VALUES (?,?)",
                       [(membership_key(item, action), item["id"]) for action in item["action_ids"]])
        db.execute("""INSERT INTO actions(action,pending,observed,receipt) VALUES (?,?,?,?)
            ON CONFLICT(action) DO UPDATE SET pending=excluded.pending,
            observed=excluded.observed, receipt=excluded.receipt""",
                   (key, item["version"], stamp, receipt))
    return "Delivery receipt: " + receipt


def send(db, api, item, stamp, approval):
    key = group_key(item["id"])
    row = mapping(db, key)
    approval_hash, plan_hash = fingerprint(approval), approval["plan_sha256"]
    if row and row["observed"] > stamp:
        return "older"
    remote = row["remote"] if row else None
    if remote:
        closed, _ = api.inspect(remote, item["marker"])
        if closed:
            with db:
                db.execute("UPDATE actions SET observed=? WHERE action=?", (stamp, key))
            return "closed"
        if row["observed"] == stamp and row["sent"] != item["version"]:
            raise DeliveryError("Different content at the same observation time. Rebuild the plan.")
        if row["sent"] == item["version"]:
            with db:
                db.execute("UPDATE actions SET observed=? WHERE action=?", (stamp, key))
                accept(db, item["id"], plan_hash, remote, row["receipt"])
            return "unchanged"
    receipt = pending(db, item, stamp, approval_hash)
    revision = "Observation: " + item["version"] if approval["destination"]["type"] == "github" else None
    body = item["body"] + "\n" + receipt
    if remote:
        comment = api.comment(remote, body)
        api.confirm_comment(remote, comment, item["marker"], revision, receipt)
        if revision is None:
            api.inspect(remote, item["marker"])
        outcome = "updated"
    else:
        remote = api.create(item["title"], body, labels=item["labels"])
        _, returned = api.inspect(remote, item["marker"])
        if receipt not in returned or (revision is not None and revision not in returned):
            raise DeliveryError("Could not verify the created issue's receipt. Reconcile first.")
        outcome = "created"
    finish(db, item, plan_hash, remote)
    return outcome


def apply(db, api, plan, approval):
    require_urgent_coverage(plan)
    if (plan.get("verify_base_image_opt_in") is True or any(
            item.get("kind") == "verify_base_image" for item in plan["issues"])
            or any(item.get("verify_base_image") is True for item in approval["writes"])):
        verify_approval(plan, api.dest, approval, fingerprint(approval), "apply")
    stamp = time(plan["as_of"], "as_of")
    if stamp > datetime.now(UTC):
        raise InputError("The plan evaluation time is in the future.")
    reserve(db, approval["writes"])
    counts = Counter()
    for item in approval["writes"]:
        bind_project(db, api, expected=approval["project_id"])
        counts[send(db, api, item, stamp.isoformat(), approval)] += 1
    return dict(counts)


def reconcile(db, api, approval, id_, remote, comment):
    item = next((i for i in approval["writes"] if i["id"] == id_), None)
    key = group_key(id_)
    row = mapping(db, key)
    binding = db.execute("SELECT approval FROM grouped_pending WHERE id=?", (key,)).fetchone()
    if (not item or not binding or binding["approval"] != fingerprint(approval)
            or not row or row["pending"] != item["version"]):
        raise DeliveryError("There is no matching pending write for this exact approval.")
    remote = api.issue_id(remote)
    _, returned = api.inspect(remote, item["marker"])
    revision, receipt = "Observation: " + row["pending"], "Delivery receipt: " + row["receipt"]
    if approval["destination"]["type"] in OPAQUE_PROVIDERS:
        revision = None
    if row["remote"]:
        if remote != row["remote"] or not comment:
            raise DeliveryError("Supply the previously mapped issue and verified comment ID.")
        api.confirm_comment(remote, comment, item["marker"], revision, receipt)
    elif comment or receipt not in returned or (revision is not None and revision not in returned):
        raise DeliveryError("The issue's receipt does not match the pending create.")
    finish(db, item, approval["plan_sha256"], remote)


def receipt_doc(db, plan, approval):
    accepted = []
    plan_hash = approval["plan_sha256"]
    eligible = {i["id"] for i in plan["issues"] if i["kind"] not in {"retirement", "verify_base_image"}}
    for row in db.execute("SELECT * FROM group_acceptances WHERE plan=? ORDER BY id", (plan_hash,)):
        current = mapping(db, group_key(row["id"]))
        if (row["id"] in eligible and current and not current["pending"] and current["remote"] == row["remote"]
                and current["receipt"] == row["delivery"]):
            accepted.append({"id": row["id"], "remote": row["remote"], "delivery": row["delivery"],
                             "accepted_at": row["accepted_at"], "state": "accepted", "note": None})
    return {"schema": RECEIPTS, "project_id": approval["project_id"], "plan_sha256": plan_hash, "tickets": accepted}


def dump(name, doc):
    return save_new(name, lambda stream: json.dump(doc, stream, indent=2, allow_nan=False))


def main(argv=None):
    parser = ScopeParser(prog="python3 -m contrib.group_ticket_apply", allow_abbrev=False)
    parser.add_argument("command", choices=("prepare", "apply", "reconcile", "receipts"))
    parser.add_argument("name")
    parser.add_argument("--only", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approval", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--project-id")
    parser.add_argument("--issue", action="append", default=[])
    parser.add_argument("--allow-label", action="append", default=[])
    parser.add_argument("--large-group-actions", type=int)
    parser.add_argument("--large-group-findings", type=int)
    parser.add_argument("--item")
    parser.add_argument("--remote")
    parser.add_argument("--comment")
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    try:
        dest, = choose_targets(targets(load_config(args.name)), [args.only])
        plan = private_read(args.plan)
        approval_file = "group-approval-" + field("name", args.approval) + ".json"
        repair = any((args.item, args.remote, args.comment))
        display = {key: value for key, value in (("actions", args.large_group_actions),
                   ("distinct_findings", args.large_group_findings)) if value is not None}
        if args.command == "prepare":
            if repair or args.out or args.sha256 != fingerprint(plan):
                raise InputError("Prepare requires the exact plan SHA and explicit issue selection.")
            approval = make_approval(plan, dest, args.project_id, args.issue, args.allow_label, display=display)
            path = dump(approval_file, approval)
            print(f"Review exact outbound fields: {path}. Approval SHA-256: {fingerprint(approval)}. No provider calls.")
            return 0
        if (args.project_id or args.issue or args.allow_label or display or
                (repair and args.command != "reconcile") or (args.out and args.command != "receipts") or
                (args.command == "reconcile" and not (args.item and args.remote)) or
                (args.command == "receipts" and not args.out)):
            raise InputError("Invalid controls for the selected command.")
        approved = private_read(Path("private") / approval_file)
        verify_approval(plan, dest, approved, args.sha256, args.command)
        with ledger(dest) as db:
            state(db)
            if args.command == "receipts":
                row = db.execute("SELECT id FROM project").fetchone()
                if not row or row["id"] != approved["project_id"]:
                    raise DeliveryError("No matching confirmed project receipt.")
                path = dump("group-receipts-" + field("name", args.out) + ".json", receipt_doc(db, plan, approved))
                print(f"Private receipts: {path}. No provider calls.")
            else:
                api = IssueAPI(dest, grouped=True)
                if args.command == "apply":
                    print(json.dumps(apply(db, api, plan, approved), sort_keys=True))
                else:
                    bind_project(db, api, expected=approved["project_id"])
                    reconcile(db, api, approved, args.item, args.remote, args.comment)
                    print("Verified and reconciled one pending write. No provider write.")
    except (SetupError, DeliveryError) as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, OverflowError, RecursionError, AttributeError):
        print("Grouped operation refused. Check private inputs, approvals or pending receipts.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
