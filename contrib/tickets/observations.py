"""Explicit delivery of allowlisted issue observations, one independent ledger per destination."""

from contextlib import closing, contextmanager
from datetime import datetime, UTC
from hashlib import sha256
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from uuid import uuid4

from patchqueue.inputs import read_json
from patchqueue.triage import P0, P1, P2, P3
from ..connections import ScopeParser, SetupError, load_config, target_name, target_spec, targets
from ..private_files import private_directory
from .privacy import opaque_delivery, opaque_title, ticket_detail_lines, ticket_evidence, validate_ticket_evidence
from .providers.api import DeliveryError

STEPS = {
    "PATCH": "Review the candidate update and verify the affected workload after rollout.",
    "MITIGATE": "Review the vendor advisory for an approved temporary protection and verify its scope.",
    "VERIFY_FIX": "Confirm whether a fixed version exists for this package copy before changing it.",
}
FORMAT = "patch-raccoon/ticket-plan/v1"
EVIDENCE_FORMAT = "patch-raccoon/ticket-plan/v2"


def uses_evidence(destinations):
    return any(d.get("detail", "reference-only") != "reference-only" for d in destinations)


def make_plan(configured, report):
    include = uses_evidence(configured)
    return {"format": EVIDENCE_FORMAT if include else FORMAT, "destinations": configured,
            "as_of": report["policy"]["as_of"], "actions": [
        {"id": row["id"], "priority": row["priority"], "action": row["action"],
         "sla": ("unconfigured" if row["overdue_findings"] is None else
                 "past limit" if row["overdue_findings"] else "none confirmed overdue"),
         **({"evidence": ticket_evidence(row)} if include else {})}
        for row in report["queue"]]}


def validate_plan(plan):
    if plan.get("format") not in (FORMAT, EVIDENCE_FORMAT) or not isinstance(plan.get("actions"), list):
        raise DeliveryError("Unsupported private ticket plan.")
    configured = targets({"destinations": plan.get("destinations")})
    include = uses_evidence(configured)
    if include != (plan["format"] == EVIDENCE_FORMAT):
        raise DeliveryError("The selected disclosure level requires a newly generated private plan.")
    fields = {"id", "priority", "action", "sla"} | ({"evidence"} if include else set())
    stamp = datetime.fromisoformat(plan["as_of"])
    if stamp.utcoffset() is None:
        raise DeliveryError("Missing plan timestamp offset.")
    seen = set()
    for a in plan["actions"]:
        if (not isinstance(a, dict) or set(a) != fields or (include and not validate_ticket_evidence(a["evidence"]))
                or not isinstance(a["id"], str) or not re.fullmatch("[0-9a-f]{20}", a["id"])
                or a["id"] in seen or a["priority"] not in {P0, P1, P2, P3} or a["action"] not in STEPS
                or a["sla"] not in {"unconfigured", "past limit", "none confirmed overdue"}):
            raise DeliveryError("Invalid or duplicate action in the private ticket plan.")
        seen.add(a["id"])
    return stamp.astimezone(UTC).isoformat()


def choose_targets(configured, selection):
    if not configured:
        raise SetupError("Set up at least one issue destination first.")
    if selection is None:
        return configured
    lookup = {label.casefold(): d for d in configured
              for label in (target_name(d), target_spec(d), target_spec(d).partition(";")[0])}
    if not selection or any(v.casefold() not in lookup for v in selection):
        raise SetupError("Select a configured target by its provider and full scope.")
    result = [lookup[v.casefold()] for v in selection]
    if len({target_name(d).casefold() for d in result}) != len(result):
        raise SetupError("Select each destination only once.")
    return result


def digest(text):
    return sha256(text.encode()).hexdigest()


def observation(dest, a):
    ref = digest(target_name(dest).casefold() + "/" + a["id"])[:24]
    marker = "Patch Raccoon reference: " + ref
    title = f"Review {a['action']} · {ref}"
    body = "\n".join((marker, f"Priority: {a['priority']}", f"Action: {a['action']}", f"Team SLA: {a['sla']}",
                      *ticket_detail_lines(dest, a),
                      STEPS[a["action"]], "Use this reference in the team's private ticket plan to find the evidence."))
    fingerprint = digest(body)
    if opaque_delivery(dest):
        # Never publish the private digest: priority/action/SLA have only a few possible values.
        return opaque_title(ref), marker, marker, fingerprint
    return title, body + "\nObservation: " + fingerprint, marker, fingerprint


def receipt_lines(dest, marker, version, receipt):
    required = {marker, receipt}
    if not opaque_delivery(dest):
        required.add("Observation: " + version)
    return required


def _ensure_private_db(path):
    if path.is_symlink():
        raise DeliveryError("Ticket state requires owner-only local regular files.")
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        raise DeliveryError("Ticket state requires owner-only local regular files.") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (
            os.name == "posix" and (info.st_uid != os.geteuid() or (info.st_mode & 0o077))
        ):
            raise DeliveryError("Ticket state requires owner-only local regular files.")
    finally:
        os.close(fd)
    return path


@contextmanager
def ledger(dest):
    # SQLite releases the separate writer lock on process death. Intent commits survive it.
    previous_mask = os.umask(0o077)
    try:
        root = private_directory(create=True) / "ticket-state"
        root.mkdir(mode=0o700, exist_ok=True)
        if root.is_symlink() or (os.name == "posix" and
                                 (root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077)):
            raise DeliveryError("Ticket state requires an owner-only local directory.")
        stem = digest(target_name(dest).casefold())
        lock_path = _ensure_private_db(root / (stem + ".lock"))
        db_path = _ensure_private_db(root / (stem + ".sqlite3"))
        with closing(sqlite3.connect(lock_path, timeout=0)) as guard:
            guard.execute("BEGIN IMMEDIATE")
            with closing(sqlite3.connect(db_path)) as db:
                db.row_factory = sqlite3.Row
                db.execute("CREATE TABLE IF NOT EXISTS project (id TEXT PRIMARY KEY)")
                db.execute("CREATE TABLE IF NOT EXISTS provider_identity (kind TEXT PRIMARY KEY)")
                db.execute("""CREATE TABLE IF NOT EXISTS actions (
                    action TEXT PRIMARY KEY, remote TEXT, sent TEXT, pending TEXT, receipt TEXT, observed TEXT NOT NULL)""")
                db.execute("""CREATE TABLE IF NOT EXISTS grouped_members (
                    action TEXT PRIMARY KEY, group_id TEXT NOT NULL)""")
                yield db
    finally:
        os.umask(previous_mask)


def check_prior_github_ledger(root, locator, project_id, kind="github", origin=None):
    # Older databases only stored a numeric ID. A matching ID in ANY other
    # locator's ledger is ambiguous; never adopt it or create a second ledger.
    present = digest(locator) + ".sqlite3"
    candidates = [path for path in root.glob("*.sqlite3") if re.fullmatch(r"[a-f0-9]{64}\.sqlite3", path.name)
                  and path.name != present]
    if len(candidates) > 128:
        raise DeliveryError("Too many prior ticket ledgers to reconcile automatically.")
    ro_flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    for path in candidates:
        try:
            if not getattr(os, "O_NOFOLLOW", 0) and path.is_symlink():
                raise DeliveryError("A prior ticket ledger is not a verified owner-only regular file.")
            fd = os.open(path, ro_flags)
        except OSError:
            raise DeliveryError("A prior ticket ledger is not a verified owner-only regular file.") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (
                os.name == "posix" and (info.st_uid != os.geteuid() or (info.st_mode & 0o077))
            ):
                raise DeliveryError("A prior ticket ledger is not a verified owner-only regular file.")
        finally:
            os.close(fd)
        with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=0)) as old:
            has_provider = old.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='provider_identity'").fetchone()
            if has_provider:
                explicit = old.execute("SELECT kind FROM provider_identity").fetchall()
                if len(explicit) == 1 and explicit[0][0] in {"github", "gitlab", "jira"} - {kind}:
                    continue  # Explicit upgraded non-GitHub IDs are in a different namespace.
            if origin and old.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='provider_origin'").fetchone():
                prior_origins = old.execute("SELECT host FROM provider_origin").fetchall()
                if len(prior_origins) == 1 and prior_origins[0][0] != origin:
                    continue
            has_project = old.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='project'").fetchone()
            if has_project and old.execute("SELECT 1 FROM project WHERE id=?", (project_id,)).fetchone():
                raise DeliveryError("An older ledger uses this immutable project ID at another locator. Review state first.")


def pin_github_locator(api):
    # The locator-specific lock alone cannot serialize a repository rename. This
    # registry serializes by immutable host/project ID before either writer can send.
    previous_mask = os.umask(0o077)
    try:
        index = _ensure_private_db(private_directory(create=False) / "ticket-state" / "github-locators.sqlite3")
        with closing(sqlite3.connect(index, timeout=0)) as guard:
            guard.execute("BEGIN IMMEDIATE")
            guard.execute("""CREATE TABLE IF NOT EXISTS github_locator (
                project_id TEXT PRIMARY KEY, locator TEXT NOT NULL)""")
            locator = target_name(api.dest).casefold()
            current = guard.execute("SELECT locator FROM github_locator WHERE project_id=?", (api.project_id,)).fetchone()
            if current and current[0] != locator:
                raise DeliveryError("Immutable GitHub repository is bound to another locator. Review its private state first.")
            if not current:
                check_prior_github_ledger(index.parent, locator, api.project_id)
            guard.execute("INSERT OR IGNORE INTO github_locator VALUES (?,?)", (api.project_id, locator))
            guard.commit()
    finally:
        os.umask(previous_mask)


def enterprise_origin(api):
    return api.dest.get("host", "gitlab.com") if api.dest["type"] == "gitlab" else api.dest["site"]


def pin_enterprise_locator(api):
    # IDs belong to a specific origin; older receipts without origin proof may
    # instead be a renamed project and require manual reconciliation.
    previous_mask = os.umask(0o077)
    try:
        root = private_directory(create=False) / "ticket-state"
        index = _ensure_private_db(root / "enterprise-locators.sqlite3")
        locator = target_name(api.dest).casefold()
        kind, origin = api.dest["type"], enterprise_origin(api)
        with closing(sqlite3.connect(index, timeout=0)) as guard:
            guard.execute("BEGIN IMMEDIATE")
            guard.execute("""CREATE TABLE IF NOT EXISTS enterprise_locator (
                provider TEXT, host TEXT, project_id TEXT, locator TEXT NOT NULL, PRIMARY KEY (provider, host, project_id))""")
            row = guard.execute("SELECT locator FROM enterprise_locator WHERE provider=? AND host=? AND project_id=?",
                                (kind, origin, api.project_id)).fetchone()
            if row and row[0] != locator:
                raise DeliveryError("The immutable project ID is bound to another locator. Review its private state first.")
            if not row:
                check_prior_github_ledger(root, locator, api.project_id, kind, origin)
                guard.execute("INSERT INTO enterprise_locator VALUES (?, ?, ?, ?)", (kind, origin, api.project_id, locator))
            guard.commit()
    finally:
        os.umask(previous_mask)


def bind_project(db, api, *, expected=None):
    api.preflight()
    if expected is not None and expected != api.project_id:
        raise DeliveryError("The approved immutable destination identity does not match.")
    previous = db.execute("SELECT id FROM project").fetchone()
    if previous and previous["id"] != api.project_id:
        raise DeliveryError("Destination identity changed. Review its private ledger before proceeding.")
    kind = api.dest["type"]
    providers = db.execute("SELECT kind FROM provider_identity").fetchall()
    if providers and (len(providers) != 1 or providers[0]["kind"] != kind):
        raise DeliveryError("Destination provider changed. Review its private ledger before proceeding.")
    if kind == "github":
        pin_github_locator(api)
    elif kind in {"gitlab", "jira"}:
        pin_enterprise_locator(api)
    with db:
        db.execute("INSERT OR IGNORE INTO project VALUES (?)", (api.project_id,))
        db.execute("INSERT OR IGNORE INTO provider_identity VALUES (?)", (kind,))
        if kind in {"gitlab", "jira"}:
            origin = enterprise_origin(api)
            db.execute("CREATE TABLE IF NOT EXISTS provider_origin (host TEXT PRIMARY KEY)")
            old = db.execute("SELECT host FROM provider_origin").fetchall()
            if old and (len(old) != 1 or old[0][0] != origin):
                raise DeliveryError("Destination origin changed. Review its private ledger before proceeding.")
            db.execute("INSERT OR IGNORE INTO provider_origin VALUES (?)", (origin,))


def deliver_action(db, api, a, stamp):
    if db.execute("SELECT 1 FROM grouped_members WHERE action=?", (a["id"],)).fetchone():
        raise DeliveryError("Action already belongs to a grouped issue; use its approved group workflow.")
    title, body, marker, version = observation(api.dest, a)
    row = db.execute("SELECT * FROM actions WHERE action=?", (a["id"],)).fetchone()
    if row and row["pending"]:
        raise DeliveryError("Unconfirmed prior write. Reconcile its reference before retrying.")
    if row and stamp < row["observed"]:
        return "older"
    if row and row["sent"] == version:
        with db:
            db.execute("UPDATE actions SET observed=? WHERE action=?", (stamp, a["id"]))
        return "unchanged"
    remote = row["remote"] if row else None
    if remote:
        closed, _ = api.inspect(remote, marker)
        if closed:
            with db:
                db.execute("UPDATE actions SET observed=? WHERE action=?", (stamp, a["id"]))
            return "closed"
    receipt = "Delivery receipt: " + uuid4().hex
    body += "\n" + receipt
    with db:
        db.execute("""INSERT INTO actions(action,pending,observed,receipt) VALUES (?,?,?,?)
                   ON CONFLICT(action) DO UPDATE SET pending=excluded.pending, observed=excluded.observed, receipt=excluded.receipt""",
                   (a["id"], version, stamp, receipt))
    # From this point on, even a missing or malformed receipt is an ambiguous external write.
    if remote:
        api.comment(remote, body)
        outcome = "updated"
    else:
        remote = api.create(title, body)
        _, returned = api.inspect(remote, marker)
        if not receipt_lines(api.dest, marker, version, receipt) <= set(returned):
            raise DeliveryError("Created issue could not be verified. Reconcile before retrying.")
        outcome = "created"
    with db:
        db.execute("UPDATE actions SET remote=?, sent=pending, pending=NULL WHERE action=?", (remote, a["id"]))
    return outcome


def sync(plan, destinations):
    from . import IssueAPI

    stamp = validate_plan(plan)
    if not plan["actions"]:
        print("No actions to deliver.")
        return 0
    failed = False
    for dest in destinations:
        name = target_name(dest)
        try:
            counts = {}
            with ledger(dest) as db:
                api = IssueAPI(dest)
                bind_project(db, api)
                for a in plan["actions"]:
                    try:
                        outcome = deliver_action(db, api, a, stamp)
                    except DeliveryError as exc:
                        ref = observation(dest, a)[2]
                        raise DeliveryError(f"{ref}. {exc}") from None
                    except (ValueError, TypeError, KeyError, AttributeError, sqlite3.Error, OSError):
                        ref = observation(dest, a)[2]
                        raise DeliveryError(f"{ref}. Check the local ledger and provider receipt.") from None
                    counts[outcome] = counts.get(outcome, 0) + 1
            print(name + " " + " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        except (DeliveryError, OSError, sqlite3.Error, TypeError, KeyError, AttributeError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, DeliveryError) else "Check private state, active writer or provider response."
            print(f"{name}: {reason} Other destinations continue.", file=sys.stderr)
            failed = True
    return 2 if failed else 0


def reconcile(dest, ref, issue, comment, absent):
    from . import IssueAPI

    with ledger(dest) as db:
        api = IssueAPI(dest)
        bind_project(db, api)
        for row in db.execute("SELECT * FROM actions WHERE pending IS NOT NULL"):
            if digest(target_name(dest).casefold() + "/" + row["action"])[:24] == ref:
                break
        else:
            raise DeliveryError("No pending intent for that reference at this destination.")
        if absent:
            # Operator has checked the remote system; clearing an intent never sends the write.
            with db:
                if row["remote"]:
                    db.execute("UPDATE actions SET pending=NULL WHERE action=?", (row["action"],))
                else:
                    db.execute("DELETE FROM actions WHERE action=?", (row["action"],))
            return
        remote = api.issue_id(issue)
        marker = "Patch Raccoon reference: " + ref
        revision = None if opaque_delivery(dest) else "Observation: " + row["pending"]
        receipt = row["receipt"]  # The ledger stores the full receipt line.
        _, returned = api.inspect(remote, marker)
        if row["remote"]:
            if remote != row["remote"] or not comment:
                raise DeliveryError("Supply the mapped issue and its pending comment receipt.")
            api.confirm_comment(remote, comment, marker, revision, receipt)
        elif comment or not receipt_lines(dest, marker, row["pending"], receipt) <= set(returned):
            raise DeliveryError("Issue does not match the pending create.")
        with db:
            db.execute("UPDATE actions SET remote=?, sent=pending, pending=NULL WHERE action=?", (remote, row["action"]))


def main(argv=None, *, prog="python3 start.py tickets"):
    parser = ScopeParser(prog=prog, allow_abbrev=False,
                         description="Preview or explicitly deliver a completed run's ticket observations.")
    parser.add_argument("name", help="saved setup name")
    parser.add_argument("--run-dir", type=Path, required=True, help="the completed private/run-* directory")
    parser.add_argument("--only", action="append", help="select a configured provider:scope; repeatable")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="send planned observations to the selected destinations")
    mode.add_argument("--reconcile", metavar="REFERENCE", help="resolve one uncertain write for one --only destination")
    parser.add_argument("--issue", help="verified issue number, IID or Jira key")
    parser.add_argument("--comment", help="verified update comment ID")
    parser.add_argument("--confirm-absent", action="store_true", help="operator confirmed pending write never occurred")
    args = parser.parse_args(argv)
    try:
        if args.reconcile is None and (args.issue or args.comment or args.confirm_absent):
            raise SetupError("Recovery flags require --reconcile.")
        configured = targets(load_config(args.name))
        dests = choose_targets(configured, args.only)
        root = private_directory(create=False).resolve()
        run = args.run_dir
        path = run / "tickets.json"
        if run.is_symlink() or run.resolve().parent != root or not run.name.startswith("run-") or path.is_symlink():
            raise SetupError("Choose a completed run in the current private directory.")
        plan = read_json(path)
        validate_plan(plan)
        if any(d not in plan["destinations"] for d in dests):
            raise SetupError("Selected destination differs from this run's recorded setup.")
        if args.reconcile is not None:
            if (len(dests) != 1 or not args.only or not re.fullmatch("[0-9a-f]{24}", args.reconcile)
                    or args.confirm_absent == bool(args.issue) or (args.confirm_absent and args.comment)):
                raise SetupError("Recovery requires one --only target and either an --issue or --confirm-absent.")
            if not any(observation(dests[0], action)[2] == "Patch Raccoon reference: " + args.reconcile
                       for action in plan["actions"]):
                raise SetupError("The selected run does not contain this reference.")
            reconcile(dests[0], args.reconcile, args.issue, args.comment, args.confirm_absent)
            print("Local pending intent reconciled.")
        elif args.apply:
            return sync(plan, dests)
        else:
            for d in dests:
                for a in plan["actions"]:
                    title, body, _, _ = observation(d, a)
                    print(f"\n{target_name(d)} · private queue action {a['id']}\n{title}\n{body}")
            print("Each write also carries a unique delivery receipt. Offline preview complete. No provider calls.")
    except (SetupError, DeliveryError) as exc:
        print(exc, file=sys.stderr)
        return 2
    except (ValueError, OSError, sqlite3.Error, KeyError, TypeError, AttributeError):
        print("Could not validate the local plan, state or provider receipt.", file=sys.stderr)
        return 2
    return 0
