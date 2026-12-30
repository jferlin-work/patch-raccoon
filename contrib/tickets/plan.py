"""Private, offline ticket drafts. This format deliberately cannot be sent by tickets --apply."""

from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
import json
import re
import sys

from patchqueue.adapters import UNKNOWN_VALUE
from patchqueue.history import TIERS
from patchqueue.inputs import ECR, SCOPED_ASSET_FIELDS, InputError, read_json, rows, scoped_asset_key, string, time
from patchqueue.routing import classify_group, verified_base_components
from ..connections import ScopeParser, SetupError, field, load_config, target_name, target_spec, targets
from ..private_files import save_new
from .lifecycle import REVIEW, fingerprint, verified_notes
from .observations import choose_targets, make_plan, validate_plan
from .providers.api import DeliveryError
from .remediation import read_remediation

PRIORITIES = tuple(tier[:2] for tier in TIERS)
URGENT_TIERS = {"P0", "P1"}
DIAGNOSTIC_REVIEW = "patch-raccoon/non-deliverable-ticket-review/v1"
ASSET = SCOPED_ASSET_FIELDS
EXCEPTIONS = "patch-raccoon/ticket-exceptions/v1"
REVIEWED_OWNER_SOURCES = {"tag", "rule", "inventory", "base_lineage", "mixed"}


class PlannerInputError(InputError):
    """Fixed, operator-facing diagnostic that contains no private values."""


def destination_identity(destination):
    # Keep group identity separate from the exact configuration used to approve writes.
    return target_name(destination).casefold()


def route_identity(route, destination):
    if route is None:
        return None
    parts = [destination_identity(destination), route["issue_type"], sorted(route["labels"])]
    if isinstance(route.get("assignees"), list) and route["assignees"]:
        parts.append(sorted(route["assignees"]))
    return parts


asset_key = scoped_asset_key


def known(value):
    return isinstance(value, str) and bool(value.strip()) and value.strip().lower() not in UNKNOWN_VALUE


def route_index(routing, report):
    if routing is None:
        return None
    if routing.get("schema") != "patch-raccoon/routing-preview/v1":
        raise PlannerInputError("--routing requires the generated routing-json preview, not the routing policy.")
    if routing.get("as_of") != report["policy"]["as_of"]:
        raise PlannerInputError("Routing preview evaluation time differs from the queue. Use the same --as-of.")
    if routing.get("queue_sha256") != fingerprint(report["queue"]):
        raise PlannerInputError("Routing preview queue fingerprint differs. Regenerate both with identical inputs and options.")
    result = {}
    for item in rows(routing.get("items"), "routing items"):
        if item["id"] in result:
            raise PlannerInputError("Duplicate route.")
        result[item["id"]] = item
    return result


def select_route(routes, destination, key, scopes, held, *, base_review=False, stale_workload=False):
    """A routing label may only select the already configured, explicit destination."""
    if routes is None:
        return {}
    item = routes.get(key)
    if not item:
        held[key] = "route_missing"
        return None
    if item["status"] != ("review_required" if base_review else "resolved") or not known(item["owner"]) or not item["route"]:
        held[key] = "route_not_resolved"
        return None
    if item.get("fix_kind") == "likely_base_image" and not base_review:
        held[key] = "route_not_resolved"
        return None
    route = item["route"]
    if set(route) - {"assignees"} != {"destination", "issue_type", "labels"}:
        held[key] = "invalid_route_fields"
        return None
    if "assignees" in route:
        from .providers.api import DeliveryError, checked_provider_assignees
        jira_local = destination["type"] == "jira" and destination.get("edition") == "self-managed"
        try:
            checked_provider_assignees(destination["type"], jira_local, route["assignees"])
        except DeliveryError:
            held[key] = "invalid_route_fields"
            return None
    allowed_destinations = {
        target_name(destination).casefold(),
        target_spec(destination).casefold(),
        target_spec(destination).partition(";")[0].casefold(),
    }
    if not isinstance(route["destination"], str) or route["destination"].casefold() not in allowed_destinations:
        held[key] = "route_targets_another_destination"
        return None
    if any(s["owner"] != item["owner"] or s["route"] != route or s["status"] != "resolved"
           for s in item["scopes"]):
        held[key] = "route_scopes_disagree"
        return None
    if {(asset_key(s["asset"]), s["workload"]) for s in item["scopes"]} != scopes:
        held[key] = "route_scope_mismatch"
        return None
    if stale_workload:
        held[key] = "workload_context_stale"
        return None
    return item


def exception_index(exceptions, now):
    if exceptions is None:
        return {}
    if exceptions.get("schema") != EXCEPTIONS or set(exceptions) != {"schema", "exceptions"}:
        raise PlannerInputError("Expected an exception sidecar.")
    index = {}
    for row in rows(exceptions["exceptions"], "exceptions"):
        if (set(row) != {"action_id", "owner", "review_by"} or not known(row["owner"])
                or row["action_id"] in index or not re.fullmatch(r"[0-9a-f]{20}", row["action_id"])):
            raise PlannerInputError("Provide one exception owner and expiry per action ID.")
        due = time(string(row["review_by"], "review_by"), "review_by")
        index[row["action_id"]] = {"owner": row["owner"], "review_by": due.isoformat(), "overdue": now > due}
    return index


def change_key(action):
    """Group only display work; leave the underlying action and finding identities untouched."""
    evidence = action["evidence"]
    target = action["change_target"]
    surfaces = {(row["asset"]["kind"], row["remediation_surface"]) for row in evidence}
    if target is not None:
        if len(surfaces) == 1 and known(target) and known(action["owner"]) and all(
                row["change_target"] == target and row["owner"] == action["owner"]
                and row["context_state"] == "fresh" and row.get("image_identity_basis") != "platform_child"
                and row["remediation_surface"] != "verify_artifact_source" for row in evidence):
            return ("change_target", target, action["action"], *next(iter(surfaces)))
    elif action["action"] == "PATCH" and known(action["package"]) and known(action["fixed_version"]):
        identities = {(e["scanner"], e["manager"], e["asset"]["kind"], e["remediation_surface"], e["evidence_kind"])
                      for e in evidence}
        if (len(identities) == 1 and known(evidence[0]["manager"])
                and evidence[0]["remediation_surface"] != "verify_artifact_source"):
            return ("package_fix", *next(iter(identities)), action["package"], action["fixed_version"])
    return ("single_action", action["id"])


def action_drafts(report, destination, routes, exceptions, held, *, verify_base_image=False):
    components = verified_base_components(report) if verify_base_image else set()
    for action in report["queue"]:
        key, evidence = action["id"], action["evidence"]
        if not evidence or any(row["action"] != action["action"] or row["package"] != action["package"]
                               or row["fixed_version"] != action["fixed_version"]
                               or row["change_target"] != action["change_target"] for row in evidence):
            raise PlannerInputError("Inconsistent action evidence.")
        scopes = {
            (asset_key(row["asset"]), row["workload"] if row["context_state"] == "fresh" else None)
            for row in evidence
        }
        stale_workload = any(
            row["workload"] is not None and row["context_state"] != "fresh"
            for row in evidence
        )
        exception = exceptions.pop(key, None)
        if exception and (action["action"] == "PATCH" or action["fixed_version"] or not all(
                "package_fix_reported_unavailable" in row["reasons"]
                and "conflicting_fix_reports" not in row["reasons"] for row in evidence)):
            raise PlannerInputError("Exceptions need explicit, undisputed no-fix evidence.")
        route = (routes or {}).get(key, {})
        base_review = (verify_base_image and route.get("fix_kind") == "likely_base_image"
                       and route.get("lineage_verified") is False
                       and route.get("owner_source") in REVIEWED_OWNER_SOURCES
                       and route.get("priority") == action["priority"]
                       and action["priority"][:2] in URGENT_TIERS
                       and classify_group(action, components) == "likely_base_image")
        if base_review:
            if not route["scopes"] or any(scope.get("owner_source") not in REVIEWED_OWNER_SOURCES
                                          for scope in route["scopes"]):
                held[key] = "owner_not_reviewed"
                continue
            if not route.get("rule_ids") or any(not scope.get("rule_ids") for scope in route["scopes"]):
                held[key] = "route_not_resolved"
                continue
        mapped = select_route(
            routes, destination, key, scopes, held,
            base_review=base_review, stale_workload=stale_workload,
        )
        if mapped is None:
            continue
        owners = {e["owner"] for e in evidence if known(e["owner"])}
        owner = mapped.get("owner", action["owner"])
        if owners and owners != {owner}:
            held[key] = "owner_conflict"
            continue
        if exception:
            if owner and owner != exception["owner"]:
                held[key] = "exception_owner_conflict"
                continue
            owner = exception["owner"]
        if not known(owner):
            owner = None
        audience = sorted({(row["asset"]["account"], row["asset"]["region"]) for row in evidence}, key=fingerprint)
        kind = "verify_base_image" if base_review else "exception" if exception else "change"
        group = (kind, key) if base_review else change_key(action)
        identity = [kind, destination_identity(destination), audience, owner,
                    route_identity(mapped.get("route"), destination), group,
                    exception["review_by"] if exception else None]
        yield {"id": fingerprint(identity)[:20], "kind": kind, "basis": group[0],
               "action_ids": [key], "priority": action["priority"],
               "action": "VERIFY_BASE_IMAGE" if base_review else action["action"],
               **({"review_only": True, "lineage_verified": False} if base_review else {}),
               "owner": owner, "route": mapped.get("route"), "exception": exception,
               "owner_source": mapped.get("owner_source"),
               "finding_refs": {row["finding_ref"] for row in evidence}}


def retirement_drafts(report, destination, routes, held):
    """Unused is never guessed from an unmatched workload. Require a reviewed candidate."""
    review = report.get("retirement_review")
    evidence = report.get("ecr_image_evidence")
    for present, message in (
        (routes is not None, "--retirement requires a matching --routing preview."),
        (report["sources"]["inventory"] == "provided", "--retirement requires a queue generated with --workloads."),
        (bool(review), "--retirement requires a queue generated with --retirement-scope."),
        (bool(evidence), "--retirement requires a queue generated with --ecr-image-evidence."),
    ):
        if not present:
            raise PlannerInputError(message)
    images = {(i["account"], i["region"], i["repository"] + "@" + i["digest"]): i
              for i in evidence["images"]}
    excluded = {asset_key(item["asset"]) for item in review["withheld"]}
    for item in review["candidates"]:
        asset = asset_key(item["asset"])
        if asset[0] != ECR or asset in excluded or item["action"] != "RETIRE_CANDIDATE":
            raise PlannerInputError("Invalid retirement candidate.")
        excluded.add(asset)
        key = "retire:" + fingerprint(asset)[:20]
        mapped = select_route(routes, destination, key, {(asset, None)}, held)
        image = images.get(asset[1:])
        if mapped is None:
            continue
        if mapped["fix_kind"] != "retirement":
            held[key] = "retirement_route_kind_mismatch"
            continue
        if not image or evidence["capture_state"] != "fresh":
            held[key] = "retirement_missing_fresh_image_evidence"
            continue
        if image["protection_state"] != "no_match":
            held[key] = "retirement_image_protection_not_cleared"
            continue
        scope = mapped["scopes"][0]
        yield {"id": fingerprint(["retirement", destination_identity(destination), asset,
                                 mapped["owner"], route_identity(mapped["route"], destination)])[:20],
               "kind": "retirement", "basis": "reviewed_candidate", "action": "RETIRE_REVIEW",
               "priority": "P3_PLAN", "owner": mapped["owner"], "route": mapped["route"],
               "owner_source": mapped.get("owner_source"),
               "action_ids": [key], "finding_refs": set(),
               "retirement": {"asset": item["asset"], "owner_source": scope["owner_source"],
                              "owner_tag_keys": scope["owner_tag_keys"], "tag_capture_state": scope["tag_capture_state"],
                              "last_pushed": image["last_pushed"], "last_recorded_pull": image["last_recorded_pull"],
                              "lifecycle_policy": image["lifecycle_policy"], "observed_at": evidence["observed_at"]}}


def build_plan(report, destination, *, routing=None, minimum_priority="P3", cap=20, exceptions=None,
               retirement=False, history=None, require_owner=False, preview_only=False, verify_base_image=False):
    """Return private review data for one approved destination, never an outbound request."""
    if (type(cap) is not int or cap < 0 or minimum_priority not in PRIORITIES
            or report.get("schema_version") != 3 or type(retirement) is not bool):
        raise PlannerInputError("Expected a v3 queue, priority P0..P3 and a nonnegative issue limit.")
    legacy = make_plan([destination], report)
    validate_plan(legacy)
    now = time(legacy["as_of"], "policy.as_of")
    routes = route_index(routing, report)
    if verify_base_image and routes is None:
        raise PlannerInputError("--verify-base-image requires a matching --routing preview.")
    if verify_base_image and destination.get("visibility", "confidential") != "confidential":
        raise PlannerInputError("--verify-base-image requires a confidential destination.")
    exceptions_by_id = exception_index(exceptions, now)
    overdue = sorted(key for key, row in exceptions_by_id.items() if row["overdue"])
    held, groups, current_ids = {}, {}, set()
    for draft in action_drafts(report, destination, routes, exceptions_by_id, held,
                               verify_base_image=verify_base_image):
        current_ids.add(draft["id"])
        if draft["priority"][:2] > minimum_priority:
            held[draft["action_ids"][0]] = "below_minimum_priority"
            continue
        if draft["id"] in groups:
            group = groups[draft["id"]]
            group["action_ids"].extend(draft["action_ids"])
            group["finding_refs"].update(draft["finding_refs"])
            if group["owner_source"] != draft["owner_source"]:
                group["owner_source"] = ("mixed" if {group["owner_source"], draft["owner_source"]}
                                         <= REVIEWED_OWNER_SOURCES else None)
            if draft["priority"] < group["priority"]:
                group["priority"], group["action"] = draft["priority"], draft["action"]
        else:
            groups[draft["id"]] = draft
    if retirement:
        for draft in retirement_drafts(report, destination, routes, held):
            if minimum_priority != "P3":
                held[draft["action_ids"][0]] = "below_minimum_priority"
            else:
                groups[draft["id"]] = draft
    ordered = sorted(groups.values(), key=lambda item: item["priority"])
    selected = ordered[:cap]
    for item in ordered[cap:]:
        held.update(dict.fromkeys(item["action_ids"], "issue_cap"))
    selected_by_action = {key: item for item in selected for key in item["action_ids"]}
    urgent_blockers = {}
    for action in legacy["actions"]:
        if action["priority"][:2] not in URGENT_TIERS:
            continue
        key = action["id"]  # validate_plan has already verified exact opaque hexadecimal IDs.
        item = selected_by_action.get(key)
        if key in held:
            urgent_blockers[key] = held[key]
        elif item is None or not item["route"]:
            urgent_blockers[key] = "route_missing"
        elif not known(item["owner"]) or item["owner_source"] not in REVIEWED_OWNER_SOURCES:
            urgent_blockers[key] = "owner_not_reviewed"
    if urgent_blockers and not preview_only:
        lines = (f"{key}: {reason}" for key, reason in sorted(urgent_blockers.items()))
        raise PlannerInputError("Urgent actions are held; no delivery plan was saved. "
                                "Resolve the listed holds or use --preview-only to inspect.\n" + "\n".join(lines))
    if require_owner and any(not known(issue["owner"]) for issue in groups.values()):
        raise PlannerInputError("--require-owner: a proposed issue has no owner. Provide matching routing or owned workload evidence.")
    summaries = {a["id"]: a for a in legacy["actions"]}
    for issue in selected:
        issue["finding_refs"] = sorted(issue["finding_refs"])
        issue["actions"] = [summaries[k] for k in issue["action_ids"] if k in summaries]
    notes, skipped = [], []
    if history is not None:
        notes, skipped = verified_notes(report, destination, current_ids=current_ids, **history)
    slots = cap - len(selected)
    return {"schema": DIAGNOSTIC_REVIEW if preview_only else REVIEW,
            **({"verify_base_image_opt_in": True} if verify_base_image else {}),
            "urgent_blockers": urgent_blockers, "destination": destination, "as_of": legacy["as_of"],
            "report_sha256": fingerprint(report), "cap": cap, "minimum_priority": minimum_priority,
            "issues": selected, "held_actions": held, "overdue_exceptions": overdue,
            "unmatched_exceptions": sorted(exceptions_by_id),
            "notes": notes[:slots], "skipped_notes": skipped,
            "held_notes": [n["issue_id"] for n in notes[slots:]],
            "counts": {"actions_selected": sum(len(g["action_ids"]) for g in selected),
                       "actions_held": len(held), "held_by_reason": dict(Counter(held.values())),
                       "issues_selected": len(selected), "issues_held": len(ordered) - len(selected),
                       "notes_selected": len(notes[:slots]), "notes_held": len(notes[slots:]),
                       "exceptions_overdue": len(overdue)}}


def read_planner_input(path, flag):
    try:
        return read_json(path)
    except InputError:
        raise PlannerInputError(f"{flag}: expected a readable, bounded JSON object with unique keys.") from None


def main(argv=None, *, prog="python3 -m contrib.ticket_plan"):
    parser = ScopeParser(prog=prog, allow_abbrev=False,
                         description="Build an offline, private ticket review. No network or apply mode.")
    parser.add_argument("name", help="saved setup name")
    parser.add_argument("--only", required=True, help="one configured provider:scope")
    parser.add_argument("--queue", type=Path, help="full private v3 queue JSON (optional when saved setup has a local source)")
    parser.add_argument("--capture", help="verified AWS capture directory when --queue is omitted")
    parser.add_argument("--out", required=True, help="new name for private/ticket-review-NAME.json")
    parser.add_argument("--minimum-priority", choices=PRIORITIES, default="P3")
    parser.add_argument("--cap", type=int, default=20)
    parser.add_argument("--routing", type=Path, help="matching --format routing-json output, not policy")
    parser.add_argument("--routing-policy", type=Path, help="evaluate a routing policy JSON directly in one pass")
    parser.add_argument("--preview-only", action="store_true",
                        help="include urgent holds in a non-deliverable private draft")
    parser.add_argument("--require-owner", action="store_true",
                        help="refuse the draft if any proposed issue lacks an owner")
    parser.add_argument("--exceptions", type=Path)
    parser.add_argument("--retirement", action="store_true")
    parser.add_argument("--verify-base-image", action="store_true",
                        help="include urgent, explicitly routed unverified image ownership reviews")
    for key in ("previous-queue", "previous-plan", "previous-capture", "receipts"):
        parser.add_argument("--" + key, type=Path, help="required with --project-id for lifecycle review")
    parser.add_argument("--project-id", help="independently verified immutable numeric tracker project ID")
    parser.add_argument("--remediation-proof", type=Path)
    parser.add_argument("--reviewed-proof-sha256")
    args = parser.parse_args(argv)
    stage = "saved setup or lifecycle inputs"
    try:
        loaded_config = load_config(args.name)
        destination, = choose_targets(targets(loaded_config), [args.only])
        name = "ticket-review-" + field("name", args.out) + ".json"
        if args.routing is not None and args.routing_policy is not None:
            raise SetupError("Use either --routing or --routing-policy, not both.")
        lifecycle_flags = (args.previous_queue, args.previous_plan, args.previous_capture,
                           args.receipts, args.project_id)
        history = None
        if any(x is not None for x in lifecycle_flags):
            if not all(lifecycle_flags) or not args.capture:
                raise SetupError("Lifecycle review needs both queues, both captures, prior plan, receipts and project ID.")
            history = dict(previous=read_planner_input(args.previous_queue, "--previous-queue"),
                           prior_plan=read_planner_input(args.previous_plan, "--previous-plan"),
                           previous_capture=args.previous_capture, capture=Path(args.capture),
                           receipts=read_planner_input(args.receipts, "--receipts"), project_id=args.project_id)
        elif args.queue is not None and args.capture is not None:
            raise SetupError("Use either --queue or --capture, not both.")
        elif args.queue is None and args.capture is not None and loaded_config["source"]["type"] != "aws":
            raise SetupError("--capture requires an AWS source.")
        if args.remediation_proof is not None or args.reviewed_proof_sha256 is not None:
            if history is None or not args.remediation_proof or not args.reviewed_proof_sha256:
                raise SetupError("Remediation proof requires checked history and independent approval.")
            history["remediation"] = read_remediation(args.remediation_proof, args.reviewed_proof_sha256)
            history["remediation_at"] = datetime.now(UTC).isoformat()
        stage = "queue or routing fields"
        if args.queue is not None:
            report = read_planner_input(args.queue, "--queue")
        else:
            from ..connections import local_report
            report = local_report(loaded_config, args.capture)
        if args.routing is not None:
            routing_doc = read_planner_input(args.routing, "--routing")
        elif args.routing_policy is not None or loaded_config.get("routing_policy"):
            from patchqueue.routing import preview as routing_preview
            policy_path = args.routing_policy or Path(loaded_config["routing_policy"])
            routing_doc = routing_preview(report, policy_path)
        else:
            routing_doc = None
        plan = build_plan(report, destination,
                          minimum_priority=args.minimum_priority, cap=args.cap,
                          routing=routing_doc,
                          exceptions=read_planner_input(args.exceptions, "--exceptions") if args.exceptions else None,
                          retirement=args.retirement, history=history, require_owner=args.require_owner,
                          preview_only=args.preview_only, verify_base_image=args.verify_base_image)
        stage = "private output"
        path = save_new(name, lambda stream: json.dump(plan, stream, indent=2, allow_nan=False))
    except PlannerInputError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (SetupError, DeliveryError) as exc:
        print(exc, file=sys.stderr)
        return 2
    except (ValueError, OSError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, IndexError):
        print(f"Invalid {stage}. See docs/ticket-planning.md.",
              file=sys.stderr)
        return 2
    if args.preview_only:
        blockers = sorted(plan["urgent_blockers"].items())
        print(f"Preview only (not deliverable). Urgent actions held: {len(blockers)}.")
        for key, reason in blockers[:10]:
            print(f"  {key}: {reason}")
        if len(blockers) > 10:
            print(f"  {len(blockers) - 10} more urgent holds are listed in the private review.")
    print(
        f"Private review: {path}. Plan SHA-256: {fingerprint(plan)}. No writes to providers. "
        + json.dumps(plan["counts"], sort_keys=True)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
