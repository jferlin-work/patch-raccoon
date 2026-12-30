"""Exact approve/apply for confidential grouped tickets. Never runs from weekly sync."""

from collections import Counter
from datetime import UTC, datetime
import json
from pathlib import Path
import sqlite3
import sys
from uuid import uuid4

from patchqueue.inputs import InputError, time
from ..connections import ScopeParser, SetupError, field, load_config, targets
from ..private_files import save_new
from .apply_io import private_read
from .lifecycle import RECEIPTS, fingerprint
from .observations import bind_project, choose_targets, ledger
from .preview import (
    MAX_BATCH_LABELS, MAX_ISSUE_LABELS, make_approval, require_urgent_coverage, verify_approval,
)
from .privacy import OPAQUE_PROVIDERS, label as privacy_label
from .providers.api import DeliveryError, IssueAPI

# Re-export the old group_ticket_apply draft helpers for one release. The
# compatibility import must use this same module for mocked provider clients.
from .preview import (
    APPROVAL as APPROVAL, ID as ID, KINDS as KINDS, LABEL as LABEL,
    MAX_GROUP_SUMMARIES as MAX_GROUP_SUMMARIES, MAX_WRITES as MAX_WRITES, SLA as SLA,
    checked_labels as checked_labels, draft as draft, group_display_settings as group_display_settings,
    group_summary_lines as group_summary_lines,
)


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
        remote = api.create(item["title"], body, labels=item["labels"], assignees=item.get("assignees", ()))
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


def main(argv=None, *, prog="python3 -m contrib.group_ticket_apply"):
    parser = ScopeParser(prog=prog, allow_abbrev=False)
    parser.add_argument("command", choices=("prepare", "apply", "reconcile", "receipts"))
    parser.add_argument("name")
    parser.add_argument("--only", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--approval", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--project-id")
    parser.add_argument("--discover-project-id", action="store_true")
    parser.add_argument("--issue", action="append", default=[])
    parser.add_argument("--all-issues", action="store_true")
    parser.add_argument("--allow-label", action="append", default=[])
    parser.add_argument("--allow-route-labels", action="store_true")
    parser.add_argument("--allow-assignee", action="append", default=[])
    parser.add_argument("--allow-route-assignees", action="store_true")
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
        prepare_only = (
            args.all_issues
            or args.allow_route_labels
            or bool(args.allow_assignee)
            or args.allow_route_assignees
            or args.discover_project_id
        )
        display = {key: value for key, value in (("actions", args.large_group_actions),
                   ("distinct_findings", args.large_group_findings)) if value is not None}
        if args.command == "prepare":
            if repair or args.out or args.sha256 != fingerprint(plan):
                raise InputError("Prepare requires the exact plan SHA and explicit issue selection.")
            if args.all_issues and args.issue:
                raise InputError("Use either --all-issues or explicit --issue values.")
            if args.discover_project_id and args.project_id:
                raise InputError("Use either --discover-project-id or explicit --project-id.")
            selected_issues = (
                [item["id"] for item in plan.get("issues", ())]
                if args.all_issues else args.issue
            )
            selected_set = set(selected_issues)
            selected_items = [item for item in plan.get("issues", ()) if item.get("id") in selected_set]
            allowed_labels = list(args.allow_label)
            if args.allow_route_labels:
                seen_route_labels = set()
                for item in selected_items:
                    if item.get("kind") != "verify_base_image" and isinstance(item.get("route"), dict):
                        raw_labels = item["route"].get("labels", ())
                        if not isinstance(raw_labels, list):
                            raise SetupError(
                                "Route labels must be a list of allowed label strings "
                                "(letters, digits, '.', '_', or '-', max 48 characters)."
                            )
                        if len(raw_labels) > MAX_ISSUE_LABELS:
                            raise SetupError(
                                f"Route labels exceed the per-issue limit ({MAX_ISSUE_LABELS}) for grouped delivery."
                            )
                        if any(not privacy_label(item_label, LABEL) for item_label in raw_labels):
                            raise SetupError(
                                "A route label is not allowed for grouped delivery. "
                                "Use 1 to 48 characters matching [A-Za-z0-9][A-Za-z0-9_.-]* without secrets."
                            )
                        if len(set(raw_labels)) != len(raw_labels):
                            raise SetupError("Route labels contain duplicate values for an issue.")
                        seen_route_labels.update(raw_labels)
                allowed_labels = sorted(set(allowed_labels) | seen_route_labels)
                if len(allowed_labels) > MAX_BATCH_LABELS:
                    raise SetupError(
                        f"Approved route labels exceed the batch limit ({MAX_BATCH_LABELS}) for grouped delivery."
                    )
            allowed_assignees = list(args.allow_assignee)
            if args.allow_route_assignees:
                for item in selected_items:
                    if isinstance(item.get("route"), dict):
                        raw_assignees = item["route"].get("assignees", ())
                        if isinstance(raw_assignees, list):
                            allowed_assignees.extend(raw_assignees)
                allowed_assignees = sorted(set(allowed_assignees))
            if args.discover_project_id:
                # Validate plan, selection, labels, assignees, and Jira settings locally before any GET.
                make_approval(
                    plan, dest, "1", selected_issues, allowed_labels,
                    assignees=allowed_assignees, display=display,
                )
                project_id = IssueAPI(dest, grouped=True).discover_ids(include_security_levels=False)["project_id"]
            else:
                project_id = args.project_id
            approval = make_approval(
                plan, dest, project_id, selected_issues, allowed_labels,
                assignees=allowed_assignees, display=display,
            )
            path = dump(approval_file, approval)
            tail = (
                "Read-only project ID lookup performed; no issues written."
                if args.discover_project_id else "No provider calls."
            )
            print(f"Review exact outbound fields: {path}. Approval SHA-256: {fingerprint(approval)}. {tail}")
            return 0
        if (args.project_id or args.issue or args.allow_label or prepare_only or display or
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
