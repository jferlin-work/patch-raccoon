"""Convert a local Kubernetes Pod listing into private ECR workload observations."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

from patchqueue.__main__ import atomic_output
from patchqueue.ecr import REFERENCE, registry_host
from patchqueue.inputs import ECR, InputError, read_json, rows, time


TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")
CONTAINERS = (
    ("containers", "containerStatuses"),
    ("initContainers", "initContainerStatuses"),
    ("ephemeralContainers", "ephemeralContainerStatuses"),
)


def token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def obj(value):
    return value if isinstance(value, dict) else {}


def reference(value):
    if not isinstance(value, str):
        return None
    host, _, suffix = value.partition("/")
    match = REFERENCE.fullmatch(suffix)
    registry = registry_host(host)
    if registry and match and len(match["repo"]) <= 256:
        return (*registry.groups(), match["repo"], match["pin"])
    return None


def image_identity(config, observed):
    desired = reference(config.get("image"))
    if desired is None:
        return None, "unsupported_requested_registry_or_reference"
    image_id = observed.get("imageID")
    actual = reference(image_id.removeprefix("docker-pullable://")) if isinstance(image_id, str) else None
    if actual is None or actual[3] is None:
        return None, "missing_or_unusable_image_digest"
    if desired[:3] != actual[:3] or (desired[3] is not None and desired[3] != actual[3]):
        return None, "conflicting_image_identity"
    status_ref = observed.get("image")
    status_image = reference(status_ref)
    if isinstance(status_ref, str) and "/" in status_ref and status_image is None:
        host = status_ref.split("/", 1)[0]
        if "." in host or ":" in host or host == "localhost":
            return None, "conflicting_image_identity"
    if status_image and (status_image[:3] != actual[:3]
                         or (status_image[3] is not None and status_image[3] != actual[3])):
        return None, "conflicting_image_identity"
    return actual, None


def workload_owner(meta):
    owners = rows(meta.get("ownerReferences", []), "ownerReferences")
    controllers = [owner for owner in owners if owner.get("controller") is True]
    if not controllers:
        return f"Pod/{meta['name']}@{meta['uid']}"
    if len(controllers) == 1:
        owner = controllers[0]
        version = owner.get("apiVersion")
        if (isinstance(version, str) and all(token(part) for part in version.split("/"))
                and all(token(owner.get(key)) for key in ("kind", "name", "uid"))):
            return f"{version}/{owner['kind']}/{owner['name']}@{owner['uid']}"
    return None


def named(items, label):
    result = {}
    for item in rows(items, label):
        name = item.get("name")
        if not token(name) or name in result:
            raise InputError("Invalid or conflicting container names. Recollect the Pod snapshot.")
        result[name] = item
    return result


def observations(pod, counts):
    meta, status, spec = (obj(pod.get(key)) for key in ("metadata", "status", "spec"))
    if status.get("phase") != "Running" or meta.get("deletionTimestamp") is not None:
        counts["pod_not_running_or_terminating"] += 1
        return
    owner = workload_owner(meta)
    if owner is None:
        counts["invalid_controller_identity"] += 1
        return
    for spec_key, status_key in CONTAINERS:
        expected = named(spec.get(spec_key, []), spec_key)
        observed = named(status.get(status_key, []), status_key)
        if spec_key == "containers" and not expected:
            counts["missing_pod_container_spec"] += 1
        counts["container_status_without_spec"] += len(observed.keys() - expected.keys())
        for name, config in expected.items():
            if name not in observed:
                counts["missing_container_status"] += 1
                continue
            observation = observed[name]
            state = obj(observation.get("state"))
            if set(state) != {"running"} or not isinstance(state["running"], dict):
                counts["container_not_confirmed_running"] += 1
                continue
            identity, reason = image_identity(config, observation)
            if reason is not None:
                counts[reason] += 1
                continue
            yield identity, f"{meta['namespace']}/{owner}#{spec_key}/{name}"


def convert(path, observed_at, cluster):
    if not token(cluster):
        raise InputError("Cluster identity must be a stable, unique local label using letters, digits, dots, underscores or hyphens.")
    stamp = time(observed_at, "observed_at").isoformat()
    data = read_json(path)
    listing = obj(data.get("metadata"))
    if (data.get("apiVersion") != "v1" or data.get("kind") not in {"List", "PodList"}
            or listing.get("continue") or listing.get("remainingItemCount") not in (None, 0)):
        raise InputError("Expected a complete v1 Kubernetes Pod listing without a continuation token.")
    pods = rows(data.get("items"), "items")
    counts = Counter(pods_observed=0)
    seen_uids, seen_names, workloads = set(), set(), {}
    for pod in pods:
        counts["pods_observed"] += 1
        defaults = {"apiVersion": "v1", "kind": "Pod"} if data["kind"] == "PodList" else {}
        if any(pod.get(key, defaults.get(key)) != expected
               for key, expected in (("apiVersion", "v1"), ("kind", "Pod"))):
            raise InputError("Expected only v1 Pod objects in the listing.")
        meta = obj(pod.get("metadata"))
        ns, name, uid = (meta.get(key) for key in ("namespace", "name", "uid"))
        if not all(token(value) for value in (ns, name, uid)):
            counts["missing_or_invalid_pod_identity"] += 1
            continue
        if uid in seen_uids or (ns, name) in seen_names:
            raise InputError("Duplicate or conflicting Pod identities. Recollect the Pod snapshot.")
        seen_uids.add(uid)
        seen_names.add((ns, name))
        for (account, region, repo, digest), label in observations(pod, counts):
            workload = f"k8s/{cluster}/{label}"
            asset_id = f"{repo}@{digest}"
            key = account, region, asset_id, workload
            if key in workloads:
                counts["additional_pods"] += 1
            workloads[key] = dict(account=account, region=region, resource_type=ECR,
                                  resource_id=asset_id, workload=workload, deployed=True, observed_at=stamp)
    counts["workload_rows"] = len(workloads)
    summary = dict(sorted((key, count) for key, count in counts.items()
                          if count or key in {"pods_observed", "workload_rows"}))
    capture = dict(scope="supplied_pods_only", observed_at=stamp, cluster=cluster, counts=summary)
    return {"workloads": [workloads[key] for key in sorted(workloads)], "kubernetes_capture": capture}, summary


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    parser.add_argument("pods", type=Path, help="local Pod list JSON")
    parser.add_argument("--observed-at", required=True, help="capture timestamp with UTC offset")
    parser.add_argument("--cluster", required=True, help="operator-supplied stable, unique cluster label")
    parser.add_argument("--output", required=True, type=Path, help="private path for the workload inventory")
    args = parser.parse_args(argv)
    try:
        if args.output.resolve() == args.pods.resolve():
            raise InputError("Choose an output distinct from the input.")
        inventory, counts = convert(args.pods, args.observed_at, args.cluster)
        atomic_output(args.output, inventory, "json")
    except (InputError, OSError, RuntimeError):
        print("Conversion failed. Check that the snapshot contains only v1 Pods and has no duplicate or partial results; "
              "check cluster label, observation time and output path.", file=sys.stderr)
        return 2
    print(json.dumps(counts, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
