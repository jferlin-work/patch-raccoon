"""Run or verify a private Inspector preview. Does not install a schedule or send tickets."""

from contextlib import closing
from datetime import UTC, datetime, timedelta
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from uuid import uuid4

from patchqueue import Capture, diagnose
from patchqueue.history import validate_snapshot
from patchqueue.inputs import AWS_TYPES, MAX_JSON_BYTES, complete_rows, read_json, regular_file, time
from patchqueue.output import render
from .collect_inspector import CollectionError, collect_selected, single_account_filters
from .connections import ScopeParser, field, load_config, make_policy, targets, ticket_draft
from .guided_inputs import GUIDED_FILES, assemble, capture_tags, checked, render_review, settings
from .private_files import private_directory, staged_run
from .tickets.observations import make_plan, validate_plan
from .tickets.providers.api import DeliveryError


FORMAT = "patch-raccoon/weekly-preview/v1"
ERRORS = (OSError, sqlite3.Error, ValueError, TypeError, KeyError, OverflowError, RecursionError,
          CollectionError, DeliveryError)


def _ensure_private_state_file(path, *, create=False):
    if path.is_symlink():
        raise ValueError("Weekly state requires owner-only local regular files.")
    flags = (
        getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    if create:
        flags |= os.O_RDWR | os.O_CREAT
    else:
        flags |= os.O_RDONLY
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (
            os.name == "posix" and (info.st_uid != os.geteuid() or (info.st_mode & 0o077))
        ):
            raise ValueError("Weekly state requires owner-only local regular files.")
    finally:
        os.close(fd)
    return path


def now():
    return datetime.now(UTC)


def utc_slot(value):
    # A scheduler supplies the intended slot, never the retry time or a local clock.
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        raise ValueError
    stamp = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return stamp.replace(tzinfo=UTC).isoformat()


def state_directory(name, create=False):
    root = private_directory(create=False)
    state = root / ("weekly-" + field("name", name))
    if create:
        state.mkdir(mode=0o700, exist_ok=True)
    if state.is_symlink():
        raise ValueError
    info = state.stat()
    if not state.is_dir():
        raise ValueError
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError
    for child in ("writer.lock", "history.sqlite3"):
        path = state / child
        try:
            child_info = os.lstat(path)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(child_info.st_mode) or not stat.S_ISREG(child_info.st_mode):
            raise ValueError
        if os.name == "posix" and (child_info.st_uid != os.geteuid() or (child_info.st_mode & 0o077)):
            raise ValueError
    return state


def record(db, health):
    # Commit phase transitions independently of the process-lifetime writer lock.
    # One atomic transition both finishes the run and selects the next baseline.
    with db:
        db.execute("""INSERT INTO runs(id, slot, complete, receipt) VALUES (?,?,?,?)
                      ON CONFLICT(id) DO UPDATE SET complete=excluded.complete,
                                                    receipt=excluded.receipt""",
                   (health["run_id"], health.get("slot_id"), health["status"] == "complete", json.dumps(health)))


def latest(db, *, completed=False, slot=None):
    criteria = ["complete=1"] if completed else []
    if slot is not None:
        criteria.append("slot=?")
    where = " WHERE " + " AND ".join(criteria) if criteria else ""
    row = db.execute("SELECT receipt FROM runs" + where + " ORDER BY rowid DESC LIMIT 1",
                     () if slot is None else (slot,)).fetchone()
    return json.loads(row[0]) if row else None


def fingerprint(config):
    return sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()


_CHECKSUM_CHUNK_BYTES = 1024 * 1024


def checksum(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        eloop = getattr(errno, "ELOOP", None)
        if eloop is not None and exc.errno == eloop:
            raise ValueError from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_JSON_BYTES:
            raise ValueError
        stream = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with stream:
        digest = sha256()
        remaining = MAX_JSON_BYTES + 1
        while True:
            chunk = stream.read(min(_CHECKSUM_CHUNK_BYTES, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            if remaining == 0:
                raise ValueError
            digest.update(chunk)
        return digest.hexdigest()


def verify_output(receipt):
    if (receipt["format"] != FORMAT or receipt["status"] != "complete" or receipt["exit_code"] != 0
            or receipt["stage"] != "done" or receipt["failure"] is not None
            or receipt["accounts"] != {"expected": 1, "verified": 1}
            or not re.fullmatch(r"run-[a-zA-Z0-9_-]+", receipt["output"])):
        raise ValueError
    directory = private_directory(create=False) / receipt["output"]
    names = {"snapshot.json", "queue.json", "brief.txt"}
    if receipt["tickets"]["destinations"]:
        names.update(("draft.md", "tickets.json"))
    if receipt["inputs"].get("guided"):
        names.update(GUIDED_FILES)
    hashes = receipt["sha256"]
    if directory.is_symlink() or set(hashes) != names:
        raise ValueError
    if any(checksum(directory / name) != hashes[name] for name in names):
        raise ValueError
    path = directory / "snapshot.json"
    validate_snapshot(read_json(path, expected_sha256=hashes["snapshot.json"]))
    return path


def inventory_health(report):
    if "inventory_matching" not in report:
        return "not_supplied"
    states = {item["context_state"] for action in report["queue"] for item in action["evidence"]
              if item["workload"] is not None}
    states.update(item["context_state"] for item in report["inventory_matching"]["unmatched_workloads"])
    if not states:
        return "empty"
    return "fresh" if states == {"fresh"} else "stale_or_future"


def evidence_gaps(inputs):
    """Explain input limits without upgrading advisory receipt data to coverage proof."""
    inventory = inputs["inventory"]
    receipt = inputs.get("inventory_capture", {})
    gaps = []
    if inventory != "fresh":
        gaps.append({"not_supplied": "inventory_not_supplied", "empty": "inventory_empty",
                     "stale_or_future": "inventory_stale_or_future"}[inventory])
    if receipt.get("state") in {"invalid", "not_reported"}:
        gaps.append("inventory_capture_scope_unknown")
    if receipt.get("state") == "reported":
        # None of the supported receipts claims fleet-wide coverage.
        gaps.append("inventory_coverage_limited_to_supplied_scope")
        if receipt["freshness"] != "fresh":
            gaps.append("inventory_receipt_" + receipt["freshness"])
        if receipt["unusable_digest_rows"]:
            gaps.append("inventory_missing_or_unusable_digests")
    return gaps


def validate_input(report, source, health, phase):
    snapshot = report["finding_snapshot"]
    info, = report["sources"]["finding_freshness"]["inputs"]
    health["inputs"].update(capture=info, inventory=inventory_health(report))
    receipt = report.get("inventory_capture")
    if receipt is not None:
        health["inputs"]["inventory_capture"] = receipt
    health["inputs"]["evidence_gaps"] = evidence_gaps(health["inputs"])
    started, _, ranked = validate_snapshot(snapshot)
    if (snapshot["region"] != source["region"]
            or snapshot["filter_criteria"] != single_account_filters(source["account"])
            or any(row["status"] != "ACTIVE" for row in snapshot["findings"].values())
            or report["diagnostics"].get("excluded_finding_type")):
        raise ValueError
    health["accounts"]["verified"] = 1
    health["inputs"].update(started_at=snapshot["started_at"], findings=snapshot["expected_total"],
                            excluded_resources=report["diagnostics"].get("excluded_resource_type", 0))
    phase("freshness")
    if (info["collection_state"] != "fresh" or info["update_state"] == "future"
            or ranked - started > timedelta(hours=health["inputs"]["max_age_hours"])
            or (health.get("scheduled_at") and started < time(health["scheduled_at"], "slot"))
            or health["inputs"]["inventory"] not in {"fresh", "not_supplied"}):
        raise ValueError


def preview(run, report, destinations, health, *, guided=False):
    plan = None if guided else make_plan(destinations, report)
    if plan is not None:
        validate_plan(plan)
    pending = 0 if plan is None else len(plan["actions"])
    health["tickets"].update(planned=pending, held_back=pending, destinations=len(destinations))
    for filename, kind in (("brief.txt", "brief"), ("queue.json", "json"), ("snapshot.json", "snapshot-json")):
        with (run / filename).open("w", encoding="utf-8") as out:
            render(report, kind, out)
    # Reject an oversized or unreadable baseline now, not on the next scheduled run.
    validate_snapshot(read_json(run / "snapshot.json"))
    names = ["brief.txt", "queue.json", "snapshot.json"]
    if destinations:
        with (run / "draft.md").open("w", encoding="utf-8") as out:
            ticket_draft(report, destinations, out)
        (run / "tickets.json").write_text(json.dumps(plan), encoding="utf-8")
        validate_plan(read_json(run / "tickets.json"))
        names.extend(("draft.md", "tickets.json"))
    return {name: checksum(run / name) for name in names}


def verify_auxiliary_scope(config, source, hashes):
    # Freshness is not coverage. Never admit inventory or platform mapping from
    # an unrelated scope, even when native ranking would harmlessly ignore it.
    for field, array in (("workloads", "workloads"), ("digest_map", "images")):
        if field not in config:
            continue
        path = Path(config[field])
        rows = complete_rows(read_json(path, expected_sha256=hashes[field]), array, field)
        for row in rows:
            if (row.get("account") != source["account"] or row.get("region") != source["region"]
                    or (field == "workloads" and row.get("resource_type") not in AWS_TYPES)):
                raise ValueError


def setup_fingerprint(config, guided):
    if not guided:
        return fingerprint(config)
    data = settings(config)
    pins = {key: checksum(checked(Path(data[key])))
            for key in ("tag_scope", "routing_policy", "workload_context") if key in data}
    return fingerprint([config, pins])


def prepare(args, db, health):
    def phase(stage):
        if health["phases"]:
            health["phases"][health["stage"]] = "passed"
        health["stage"] = stage
        health["phases"][stage] = "running"
        record(db, health)

    phase("setup")
    if args.scheduled_at and time(args.scheduled_at, "slot") > time(health["started_at"], "start"):
        raise ValueError
    config = load_config(args.name)
    source = config["source"]
    guided = args.guided_inputs is not None
    allowed = {"format", "source", "destination", "destinations", "policy", "digest_map"}
    if guided:
        allowed.update(("guided", "kev"))
    else:
        allowed.add("workloads")
    if source["type"] != "aws" or set(config) - allowed or guided != ("guided" in config):
        raise ValueError  # Never silently drop an optional input.
    data = settings(config) if guided else None
    health["setup_sha256"] = setup_fingerprint(config, guided)
    health["inputs"]["digest_map"] = "supplied" if "digest_map" in config else "not_supplied"
    if (args.collect != (args.expect_total is not None) or (args.collect and args.expect_total < 0)
            or not 1 <= args.max_age_hours < 168):
        raise ValueError
    phase("baseline")
    previous = latest(db, completed=True)
    if args.bootstrap != (previous is None):
        raise ValueError
    prior_path = None
    if previous:
        if previous["setup_sha256"] != health["setup_sha256"]:
            raise ValueError
        health["previous_run_id"] = previous["run_id"]
        prior_path = verify_output(previous)
    with staged_run() as (run, destination):
        capture = args.capture
        if args.collect:
            phase("collect")
            capture = run / "capture"
            collect_selected(capture, source["profile"], source["region"], source["account"], args.expect_total)
        effective = dict(config)
        if guided:
            health["inputs"]["guided"] = True
            phase("guided_inventory")
            effective["workloads"] = assemble(args.guided_inputs, data, run, digest_map=config.get("digest_map"))
            phase("guided_tags")
            tag_dir, tag_pin = capture_tags(args.guided_inputs, data, source, run, live=args.collect)
        phase("inputs")
        if capture.is_symlink() or not capture.is_dir():
            raise ValueError
        files = {"manifest": capture / "manifest.json"}
        files.update({key: Path(effective[key]) for key in ("workloads", "digest_map", "kev") if key in effective})
        for path in files.values():
            regular_file(path, MAX_JSON_BYTES)
        hashes = {key: checksum(path) for key, path in files.items()}
        health["inputs"]["sha256"] = hashes
        phase("inventory_scope")
        verify_auxiliary_scope(effective, source, hashes)
        phase("rank_compare")
        report = diagnose(Capture(capture, args.expect_total), policy=make_policy(config),
                          workloads=effective.get("workloads"), digest_map=config.get("digest_map"), kev=config.get("kev"),
                          previous=prior_path, max_finding_age_hours=args.max_age_hours)
        phase("scope")
        if any(checksum(path) != hashes[key] for key, path in files.items()):
            raise ValueError
        validate_input(report, source, health, phase)
        health["comparison"] = report["delta"]["actions"]["state"] if previous else "baseline"
        health["run_metrics"] = report["run_metrics"]
        health["trend"] = report["delta"]["run_metrics"] if previous else {"state": "baseline"}
        phase("preview")
        hashes = preview(run, report, [] if guided else targets(config), health, guided=guided)
        if guided:
            phase("guided_routing")
            render_review(run, report, data, tag_dir, tag_pin)
            if setup_fingerprint(config, True) != health["setup_sha256"]:
                raise ValueError
            hashes.update({name: checksum(run / name) for name in GUIDED_FILES})
        phase("publish")
    health.update(output=destination.name, sha256=hashes)


def run_locked(args, db, health):
    db.execute("CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, slot TEXT, complete INTEGER, receipt TEXT)")
    if args.scheduled_at:
        # Serialized by the writer lock. A failed or interrupted run never claims a slot.
        found = db.execute("SELECT id FROM runs WHERE slot=? AND complete=1", (health["slot_id"],)).fetchone()
        if found:
            health.update(status="skipped", stage="duplicate", completed_run_id=found[0],
                          exit_code=4, finished_at=now().isoformat())
            return
    try:
        prepare(args, db, health)
    except ERRORS:
        health["phases"][health["stage"]] = "failed"
        health.update(status="failed", failure=health["stage"], exit_code=2)
    else:
        health["phases"][health["stage"]] = "passed"
        health.update(status="complete", stage="done", exit_code=0)
    health["finished_at"] = now().isoformat()
    record(db, health)


def execute(args):
    health = {
        "format": FORMAT, "run_id": uuid4().hex, "started_at": now().isoformat(), "finished_at": None,
        "stage": "storage", "status": "running", "phases": {}, "exit_code": None, "failure": None,
        "inputs": {"source": "collect" if args.collect else "capture", "max_age_hours": args.max_age_hours},
        "accounts": {"expected": 1, "verified": 0},
        "assessment": {"scanner_coverage": "not_checked", "remediation": "not_checked"},
        "tickets": {"mode": "preview", "created": 0, "updated": 0, "planned": None, "held_back": None},
    }
    if args.scheduled_at:
        health.update(scheduled_at=args.scheduled_at, slot_id=fingerprint([args.name, args.scheduled_at]))
    previous_mask = os.umask(0o077)
    try:
        state = state_directory(args.name, create=True)
        lock_path = _ensure_private_state_file(state / "writer.lock", create=True)
        with closing(sqlite3.connect(lock_path, timeout=0)) as guard:
            health["stage"] = "lock"
            guard.execute("BEGIN IMMEDIATE")
            health["stage"] = "storage"
            db_path = _ensure_private_state_file(state / "history.sqlite3", create=True)
            with closing(sqlite3.connect(db_path)) as db:
                run_locked(args, db, health)
    except ERRORS:
        reason = "lock" if health["stage"] == "lock" else "storage"
        health.update(status="failed", failure=reason, exit_code=2, finished_at=now().isoformat())
    finally:
        os.umask(previous_mask)
    return health


def verdict(args, receipt):
    if receipt["status"] != "complete":
        return "incomplete"
    current = now()
    start = time(receipt["started_at"], "start")
    end = time(receipt["finished_at"], "end")
    capture = time(receipt["inputs"]["started_at"], "capture")
    if (not 1 <= args.within_hours < 168 or not start <= end <= current or capture > end
            or receipt["setup_sha256"] != setup_fingerprint(load_config(args.name), receipt["inputs"].get("guided", False))):
        return "invalid"
    if args.scheduled_at and receipt.get("slot_id") != fingerprint([args.name, args.scheduled_at]):
        return "missed"
    due = time(args.scheduled_at, "slot") if args.scheduled_at else start
    if due > start or current - due > timedelta(hours=args.within_hours):
        return "missed"
    if current - capture > timedelta(hours=receipt["inputs"]["max_age_hours"]):
        return "stale"
    verify_output(receipt)
    return "ok"


def check(args):
    """An independent deadline check: never fall back to an earlier success."""
    try:
        path = state_directory(args.name) / "history.sqlite3"
        try:
            _ensure_private_state_file(path, create=False)
        except FileNotFoundError:
            return {"check": "missing", "exit_code": 3}
        slot = fingerprint([args.name, args.scheduled_at]) if args.scheduled_at else None
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            receipt = latest(db, slot=slot)
        if receipt is None:
            return {"check": "missed" if slot else "missing", "exit_code": 3}
        reason = verdict(args, receipt)
        return {"check": reason, "exit_code": 0 if reason == "ok" else 3, "latest": receipt}
    except FileNotFoundError:
        return {"check": "missing", "exit_code": 3}
    except ERRORS:
        return {"check": "invalid", "exit_code": 3}


def main(argv=None, *, prog="python3 -m contrib.weekly"):
    parser = ScopeParser(prog=prog, description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(required=True)
    run = sub.add_parser("run", allow_abbrev=False, help="prepare local evidence and a private preview")
    run.add_argument("name")
    mode = run.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", type=Path, help="local count-verified capture directory")
    mode.add_argument("--collect", action="store_true", help="explicitly use the saved read-only SSO profile")
    run.add_argument("--expect-total", type=int, help="fresh independent count, required only with --collect")
    run.add_argument("--guided-inputs", type=Path, help="prepare inventory, tags and routing from local exports")
    run.add_argument("--bootstrap", action="store_true", help="explicit first baseline only")
    run.add_argument("--max-age-hours", type=int, default=24)
    run.set_defaults(handler=execute)
    verify = sub.add_parser("check", allow_abbrev=False, help="read-only independent deadline check")
    verify.add_argument("name")
    verify.add_argument("--within-hours", type=int, required=True)
    verify.set_defaults(handler=check)
    for command in (run, verify):
        command.add_argument("--scheduled-at", type=utc_slot, metavar="UTC",
                             help="intended UTC schedule slot, YYYY-MM-DDTHH:MM:SSZ")
    mask = os.umask(0o077)
    try:
        args = parser.parse_args(argv)
        result = args.handler(args)
        print(json.dumps(result, allow_nan=False))
        return result["exit_code"]
    finally:
        os.umask(mask)


if __name__ == "__main__":
    raise SystemExit(main())
