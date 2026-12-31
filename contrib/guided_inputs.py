"""Assemble the weekly preview from a saved setup and bounded local operator exports."""

import json
import os
from pathlib import Path

from patchqueue.impact import IMAGE_KINDS, observed, patch_candidates
from patchqueue.inputs import MAX_JSON_BYTES, InputError, open_regular_binary, read_json, regular_file, rows
from patchqueue.routing import preview
from patchqueue.triage import P0, P1

from . import collect_resource_tags, ecs_inventory, kube_inventory


GUIDED_FILES = ("workloads.json", "resource-tags/manifest.json", "resource-tags/resources.json",
                "routing.json", "pilot-review.json")


def checked(path, limit=MAX_JSON_BYTES):
    if path.is_symlink():
        raise InputError("Guided input files must not be symbolic links.")
    regular_file(path, limit)
    return path


def copy_receipt(source, destination):
    """Validate and copy the same open input, including any growth during the copy."""
    if source.is_symlink():
        raise InputError("Guided input files must not be symbolic links.")
    with open_regular_binary(source, MAX_JSON_BYTES, no_follow=True) as incoming:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            with os.fdopen(fd, "wb") as outgoing:
                remaining = MAX_JSON_BYTES
                while block := incoming.read(min(remaining + 1, 1024 * 1024)):
                    if len(block) > remaining:
                        raise InputError("Guided receipt exceeds the byte limit.")
                    outgoing.write(block)
                    remaining -= len(block)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise


def settings(config):
    data = config["guided"]
    if not isinstance(data, dict) or data.get("provider") not in ("ecs", "kubernetes"):
        raise InputError("Guided setup requires ecs or kubernetes.")
    keys = {"provider", "tag_scope", "routing_policy"}
    if data["provider"] == "kubernetes":
        keys.add("cluster")
    if not keys <= data.keys() <= keys | {"workload_context"} or any(
            not isinstance(value, str) or not value.strip() for value in data.values()):
        raise InputError("Guided setup fields differ from the documented provider configuration.")
    return data


def overlay(workloads, path):
    """Attach reviewed context to observed names without changing any observation."""
    if path is None:
        return
    document = read_json(checked(Path(path)))
    if set(document) != {"workloads"}:
        raise InputError("Guided context must contain workload rows.")
    mapped = {}
    allowed = {"workload", "owner", "change_target", "environment", "criticality", "exposure", "privileged"}
    for row in rows(document["workloads"], "guided workload context"):
        name = row.get("workload")
        if (not isinstance(name, str) or not name or name in mapped or row.keys() - allowed):
            raise InputError("Guided workload context has an invalid, duplicate or unsupported field.")
        mapped[name] = {key: value for key, value in row.items() if key != "workload"}
    for row in workloads["workloads"]:
        row.update(mapped.get(row["workload"], {}))


def assemble(directory, data, run, *, digest_map):
    if directory.is_symlink() or not directory.is_dir():
        raise InputError("Guided inputs must be a local export directory.")
    stamp = read_json(checked(directory / "capture.json", 1024))
    if set(stamp) != {"observed_at"}:
        raise InputError("Guided capture.json must provide the actual workload observation time.")
    if data["provider"] == "ecs":
        descriptions = sorted(directory.glob("describe-*.json"))
        if len(descriptions) > 100:
            raise InputError("Guided inputs exceed 100 ECS describe pages.")
        listing = directory / "listed.json"
        listed = checked(listing) if listing.exists() or listing.is_symlink() else None
        workloads, _ = ecs_inventory.convert([checked(path) for path in descriptions],
                                             stamp["observed_at"], listed, digest_map)
    else:
        workloads, _ = kube_inventory.convert(checked(directory / "pods.json"),
                                               stamp["observed_at"], data["cluster"])
    overlay(workloads, data.get("workload_context"))
    output = run / "workloads.json"
    write(output, workloads)

    return output


def capture_tags(directory, data, source, run, *, live):
    scope = read_json(checked(Path(data["tag_scope"])))
    account, region, keys, resources = collect_resource_tags.review_scope(scope)
    pin = collect_resource_tags.reviewed_scope_sha256(scope)
    if (account, region) != (source["account"], source["region"]):
        raise InputError("Guided tag scope differs from the saved AWS account or region.")
    tags = run / "resource-tags"
    if live:
        if not collect_resource_tags.collect(tags, source["profile"], scope):
            raise InputError("Guided tag capture did not cover the reviewed resource scope.")
    else:
        provided = directory / "resource-tags"
        if provided.is_symlink() or not provided.is_dir():
            raise InputError("Offline guided replay requires a local resource-tags receipt.")
        tags.mkdir(mode=0o700)
        for name in ("manifest.json", "resources.json"):
            copy_receipt(provided / name, tags / name)
    manifest = read_json(checked(tags / "manifest.json"))
    found = read_json(checked(tags / "resources.json"), expected_sha256=manifest.get("resources_sha256"))
    received = [(row["kind"], row["id"]) for row in rows(found.get("resources"), "guided tag resources")]
    if ((manifest.get("account"), manifest.get("region")) != (account, region)
            or manifest.get("scope_sha256") != pin or manifest.get("complete") is not True
            or sorted(received) != sorted(resources) or sorted(manifest.get("tag_keys", ())) != sorted(keys)):
        raise InputError("Guided tag receipt is incomplete or differs from the reviewed scope.")
    return tags, pin


def write(path, obj):
    path.write_text(json.dumps(obj, allow_nan=False) + "\n", encoding="utf-8")


def image_observed(row):
    return row["asset"]["kind"] in IMAGE_KINDS and observed(row)


def pilot_review(report, routing):
    queue = report["queue"]
    routes = {item["id"]: item for item in routing["items"]}
    eligible = [action for action in queue if action["priority"] != P0 and action["evidence"]
                and all(image_observed(row) for row in action["evidence"])
                and routes[action["id"]]["status"] == "resolved"
                and routes[action["id"]]["owner"] and routes[action["id"]]["route"]]
    grouped = patch_candidates(eligible, "observed_patch", image_observed, "inferred_only_workloads")
    largest = grouped[0] if grouped else None
    largest_id = largest["action_id"] if largest else None
    selected = []
    for action in queue:
        id_ = action["id"]
        if action["priority"] != P1 and id_ != largest_id:
            continue
        route = routes[id_]
        status = route["status"]
        if status == "resolved" and not route["route"]:
            status = "destination_missing"
        selected.append({"action_id": id_, "priority": action["priority"], "route_status": status,
                         "owner": route["owner"], "route": route["route"],
                         "reasons": [label for include, label in ((action["priority"] == P1, "P1"),
                                     (id_ == largest_id, "largest_observed_group")) if include]})
    return {"format": "patch-raccoon/guided-pilot-review/v1", "as_of": report["policy"]["as_of"],
            "delivery": "not_authorized_by_this_preview", "candidates": selected,
            "P0_separate_review": [action["id"] for action in queue if action["priority"] == P0],
            "findings_on_observed_running_images": len({row["finding_ref"] for action in queue
                                                       for row in action["evidence"] if image_observed(row)}),
            "tickets_closed": None, "triage_hours": None}


def render_review(run, report, data, tags, pin):
    routing = preview(report, Path(data["routing_policy"]), tags, pin)
    if routing["resource_tags"]["state"] != "fresh":
        raise InputError("Guided tag observation is stale or future-dated.")
    write(run / "routing.json", routing)
    write(run / "pilot-review.json", pilot_review(report, routing))
