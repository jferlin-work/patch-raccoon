"""Convert local ECS DescribeTasks responses into private ECR workload observations."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

from patchqueue.__main__ import atomic_output
from patchqueue.ecr import REFERENCE, registry_host
from patchqueue.inputs import DIGEST, ECR, ECS_FAMILY_REVISION, Asset, InputError, read_json, rows, time
from patchqueue.inventory import DigestMap


NAME = r"[A-Za-z0-9_-]+"
ECS_SCOPE = r"arn:aws(?:-[a-z0-9-]+)?:ecs:[a-z0-9-]+:[0-9]{12}"
TASK = re.compile(rf"(?P<scope>{ECS_SCOPE}):task/(?:(?P<cluster>{NAME})/)?{NAME}")


class CaptureError(ValueError):
    """Operator-facing error without identifiers from the inputs."""


def load(path):
    try:
        data = read_json(path)
    except InputError:
        raise CaptureError("Unreadable, invalid or oversized JSON input.") from None
    if "ResponseMetadata" in data:
        meta = data["ResponseMetadata"]
        if not isinstance(meta, dict) or meta.get("HTTPStatusCode") != 200:
            raise CaptureError("Expected a successful AWS response.")
    return data


def image_identity(container, mapping):
    image = container.get("image")
    host, _, suffix = image.partition("/") if isinstance(image, str) else ("", "", "")
    registry = registry_host(host)
    if registry is None:
        return None, "unrecognized_registry_or_image"
    ref = REFERENCE.fullmatch(suffix)
    if not ref or len(ref["repo"]) > 256:
        return None, "invalid_ecr_reference"
    digest = container.get("imageDigest")
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        return None, "missing_or_invalid_image_digest"
    account, region = registry.groups()
    repo, pin = ref["repo"], ref["pin"]
    asset = Asset(account, region, ECR, f"{repo}@{digest}")
    if mapping and asset in mapping.artifacts:
        return None, "reported_digest_is_artifact"
    if mapping and asset in mapping.indexes:
        return None, "reported_digest_is_index"
    if pin and pin != digest:
        requested = Asset(account, region, ECR, f"{repo}@{pin}")
        if mapping is None or asset not in mapping.indexes.get(requested, {}):
            return None, "digest_pin_membership_unverified"
    return (account, region, asset.id), None


def workload_prefix(task, arn):
    group = task.get("group")
    if not isinstance(group, str) or not group.startswith("service:"):
        return task["taskArn"]
    cluster = task.get("clusterArn")
    service = group.removeprefix("service:")
    if (not isinstance(cluster, str) or not re.fullmatch(rf"{arn['scope']}:cluster/{NAME}", cluster)
            or not re.fullmatch(NAME, service)
            or (arn["cluster"] and cluster.rsplit("/", 1)[1] != arn["cluster"])):
        raise CaptureError("Inconsistent cluster or service identity on a running task.")
    return f"{cluster}/service/{service}"


def required_string(item, key):
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        raise CaptureError(f"Missing or invalid {key} on an ECS observation.")
    return value


def task_observation(task, arn, mapping):
    """Compare only fields that affect deployment evidence across repeated task ARNs."""
    status = required_string(task, "lastStatus")
    if status != "RUNNING":
        return status, "", None, ()
    definition = task.get("taskDefinitionArn")
    revision = None
    if definition is not None:
        if not isinstance(definition, str):
            raise CaptureError("Invalid task definition on a running task.")
        scope, sep, revision = definition.partition(":task-definition/")
        if scope != arn["scope"] or not sep or not ECS_FAMILY_REVISION.fullmatch(revision):
            raise CaptureError("Task definition must identify a revision in the task account and region.")
    prefix = workload_prefix(task, arn)
    containers = {}
    for container in rows(task.get("containers"), "containers"):
        name = required_string(container, "name")
        if not re.fullmatch(NAME, name) or name in containers:
            raise CaptureError("Invalid or duplicate container name within one task.")
        state = required_string(container, "lastStatus")
        identity, reason = image_identity(container, mapping) if state == "RUNNING" else (None, "container_not_running")
        containers[name] = (name, state, identity, reason)
    if not containers:
        raise CaptureError("Running task has no container observations.")
    return status, prefix, revision, tuple(sorted(containers.values()))


def convert(paths, observed_at, listed_tasks=None, digest_map=None):
    at = time(observed_at, "observed_at")
    stamp = at.isoformat()
    mapping = DigestMap.load(digest_map, at) if digest_map is not None else None
    expected = None
    if listed_tasks is not None:
        listing = load(listed_tasks)
        ids = listing.get("taskArns")
        if (set(listing) - {"taskArns", "ResponseMetadata"} or not isinstance(ids, list)
                or any(not isinstance(v, str) or not TASK.fullmatch(v) for v in ids)
                or len(set(ids)) != len(ids)):
            raise CaptureError("Invalid or incomplete ListTasks response.")
        expected = set(ids)
    if not paths and expected != set():
        raise CaptureError("Provide DescribeTasks responses or a verified empty task list.")

    seen, workloads, counts = {}, {}, Counter()
    for path in paths:
        response = load(path)
        if set(response) - {"failures", "tasks", "ResponseMetadata"} or response.get("failures") != []:
            raise CaptureError("Expected a complete DescribeTasks response with an empty failures array.")
        for task in rows(response.get("tasks"), "tasks"):
            task_id = required_string(task, "taskArn")
            arn = TASK.fullmatch(task_id)
            if not arn:
                raise CaptureError("Invalid ECS task ARN.")
            observation = task_observation(task, arn, mapping)
            if task_id in seen:
                if seen[task_id] != observation:
                    raise CaptureError("Conflicting observations for one task. Collect a new snapshot.")
                counts["duplicate_tasks"] += 1
                continue
            seen[task_id] = observation
            status, prefix, revision, containers = observation
            if status != "RUNNING":
                counts["task_not_running"] += 1
                continue
            for name, _, identity, reason in containers:
                if reason:
                    counts[reason] += 1
                    continue
                account, region, resource_id = identity
                workload = f"{prefix}#{name}"
                key = account, region, resource_id, workload
                if key in workloads:
                    counts["additional_replicas"] += 1
                else:
                    workloads[key] = dict(account=account, region=region, resource_type=ECR,
                                          resource_id=resource_id, workload=workload, deployed=True,
                                          observed_at=stamp, deployment_source="ecs_describe_tasks",
                                          observed_running_tasks=0)
                row = workloads[key]
                row["observed_running_tasks"] += 1
                if revision is not None:
                    by_revision = row.setdefault("task_definition_counts", {})
                    by_revision[revision] = by_revision.get(revision, 0) + 1
    if expected is not None and seen.keys() != expected:
        raise CaptureError("Described task ARNs differ from the full ListTasks response. Recollect missing batches.")
    for row in workloads.values():
        if "task_definition_counts" in row:
            row["task_definition_counts"] = dict(sorted(row["task_definition_counts"].items()))
    counts.update(tasks_observed=len(seen), workload_rows=len(workloads))
    counts = dict(sorted(counts.items()))
    capture = {"scope": "listed_tasks_reconciled" if expected is not None else "described_tasks_only",
               "observed_at": stamp, "counts": counts}
    return {"workloads": [workloads[k] for k in sorted(workloads)], "ecs_capture": capture}, counts


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    parser.add_argument("responses", nargs="*", type=Path, help="local DescribeTasks JSON response files")
    parser.add_argument("--observed-at", required=True, help="capture timestamp with UTC offset")
    parser.add_argument("--digest-map", type=Path, help="verify index/child membership against a local ECR map")
    parser.add_argument("--listed-tasks", type=Path, help="complete ListTasks JSON to verify every requested ARN")
    parser.add_argument("--output", type=Path, required=True, help="private local workload inventory to write")
    args = parser.parse_args(argv)
    try:
        inputs = [p for p in [*args.responses, args.listed_tasks, args.digest_map] if p is not None]
        if any(args.output.resolve() == source.resolve() for source in inputs):
            raise CaptureError("Choose an output distinct from all input files.")
        inventory, counts = convert(args.responses, args.observed_at, args.listed_tasks, args.digest_map)
        atomic_output(args.output, inventory, "json")
    except CaptureError as exc:
        print(f"Conversion failed. {exc}", file=sys.stderr)
        return 2
    except (InputError, OSError, RuntimeError):
        print("Conversion failed. Check the observation time, response shape and output directory.", file=sys.stderr)
        return 2
    print(json.dumps(counts, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
