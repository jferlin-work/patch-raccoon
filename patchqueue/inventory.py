"""Bind local workload observations to immutable assets without guessing a platform."""

from collections import defaultdict
from dataclasses import dataclass, field, replace
from datetime import timedelta

from .inputs import (
    ECR, Asset, InputError, complete_rows, digest_id, fresh, inventory_asset, obj,
    optional_string, read_json, rows, string, time, workload_rows,
)


ECR_SELECTORS = {"repository", "tag", "platform", "running_digest", "image_resolved_at"}
MAX_IMAGE_RECORDS = 200_000
MAX_MANIFEST_ENTRIES = 150_000
MAX_WORKLOADS = 200_000
MAX_CHILD_REFERENCES = 200_000
MEDIA_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def scoped_image(row, repository, digest):
    return Asset(string(row.get("account"), "image.account"), string(row.get("region"), "image.region"),
                 ECR, digest_id(repository, digest, "image"))


def platform(value):
    if value is None:
        return None
    data = obj(value, "platform")
    os_name = string(data.get("os"), "platform.os")
    architecture = string(data.get("architecture"), "platform.architecture")
    # We do not implement Windows build compatibility, OS features, or CPU feature matching.
    if os_name != "linux" or architecture == "unknown" or set(data) - {"os", "architecture", "variant"}:
        return None
    return os_name, architecture, optional_string(data.get("variant"), "platform.variant")


@dataclass(slots=True)
class DigestMap:
    indexes: dict
    tags: dict
    artifacts: set
    remaining_children: int

    @classmethod
    def load(cls, path, as_of, *, expected_sha256=None):
        doc = read_json(path, expected_sha256=expected_sha256)
        if doc.get("format") != "patch-raccoon/digest-map/v1":
            raise InputError("digest map: unsupported format")
        indexes, tags, artifacts = {}, {}, set()
        remaining = MAX_MANIFEST_ENTRIES
        for image_count, row in enumerate(complete_rows(doc, "images", path), start=1):
            if image_count > MAX_IMAGE_RECORDS:
                raise InputError("digest map exceeds the image record limit")
                
            repo = string(row.get("repository"), "image.repository")
            index = scoped_image(row, repo, row.get("index_digest"))
            at = time(row.get("observed_at"), "image.observed_at")
            children, skipped = {}, set()
            for entry in rows(row.get("manifests"), "image.manifests"):
                remaining -= 1
                if remaining < 0:
                    raise InputError("digest map exceeds the manifest entry limit")
                annotations = obj(entry.get("annotations", {}), "manifest.annotations")
                child = scoped_image(row, repo, entry.get("digest"))
                raw_platform = obj(entry.get("platform", {}), "manifest.platform")
                if ("artifactType" in entry or
                        (raw_platform.get("os"), raw_platform.get("architecture")) == ("unknown", "unknown") or
                        annotations.get("vnd.docker.reference.type") == "attestation-manifest"):
                    skipped.add(child)
                    continue
                if entry.get("mediaType") not in MEDIA_TYPES:
                    raise InputError("digest map: expected direct OCI or Docker image manifests")
                if child == index:
                    raise InputError("digest map: child equals parent index")
                hint = platform(entry.get("platform"))
                if child in children and children[child] != hint:
                    raise InputError("digest map: conflicting platforms for one child")
                children[child] = hint
            if at > as_of:
                continue
            if index in indexes and indexes[index] != children:
                raise InputError("digest map: conflicting immutable index contents")
            indexes[index] = children
            artifacts.update(skipped)
            tag = optional_string(row.get("tag"), "image.tag")
            if tag:
                key = index.account, index.region, repo, tag, at
                if key in tags and tags[key] != index:
                    raise InputError("digest map: two targets for the same tag observation")
                tags[key] = index
        non_runnable = indexes.keys() | artifacts
        if indexes.keys() & artifacts or any(not non_runnable.isdisjoint(children) for children in indexes.values()):
            raise InputError("digest map: contradictory index, runnable image or artifact roles")
        return cls(indexes, tags, artifacts, MAX_CHILD_REFERENCES)

    def resolve(self, row, workload):
        tagged = "tag" in row or "repository" in row
        runtime = row.get("running_digest")
        if tagged:
            if "resource_id" in row:
                raise InputError("workload: use either repository/tag or resource_id")
            repository = string(row.get("repository"), "workload.repository")
            tag = string(row.get("tag"), "workload.tag")
            account = string(row.get("account"), "workload.account")
            region = string(row.get("region"), "workload.region")
            requested = Asset(account, region, ECR, f"{repository}:{tag}")
            if runtime is not None:
                # A running manifest digest identifies the child even after its tag moves.
                observed = scoped_image(row, repository, runtime)
                if observed in self.artifacts:
                    return requested, None, "running_digest_is_artifact", ()
                if observed in self.indexes:
                    return requested, None, "running_digest_is_index", ()
                return requested, observed, "observed_child", ()
            if row.get("image_resolved_at") is None:
                return requested, None, "tag_resolution_time_missing", ()
            at = time(row["image_resolved_at"], "workload.image_resolved_at")
            if at > workload.observed_at:
                return requested, None, "tag_resolution_after_workload_observation", ()
            index = self.tags.get((account, region, repository, tag, at))
            if index is None:
                return requested, None, "tag_observation_not_in_map", ()
        else:
            requested = index = inventory_asset(row, "workload")
            repository = index.id.split("@", 1)[0]
            if index in self.artifacts:
                return requested, None, "requested_digest_is_artifact", ()
            if index not in self.indexes:
                if runtime is not None and scoped_image(row, repository, runtime) != index:
                    return requested, None, "index_membership_unverified", ()
                return requested, index, "exact", ()

        children = self.indexes[index]
        if runtime is not None:
            observed = scoped_image(row, repository, runtime)
            if observed in children:
                return requested, observed, "observed_child", ()

        # Charge each possible reference before scanning or retaining candidates.
        self.remaining_children -= len(children)
        if self.remaining_children < 0:
            raise InputError("digest map exceeds the child reference budget")
        if runtime is not None:
            return requested, None, "running_digest_outside_index", tuple(children)
        selected = platform(row.get("platform"))
        possible = []
        for asset, child_platform in children.items():
            if selected is None or child_platform is None:
                possible.append(asset)
            elif child_platform[:2] == selected[:2] and (
                selected[2] is None or child_platform[2] is None or child_platform[2] == selected[2]
            ):
                possible.append(asset)
        if not possible:
            return requested, None, "no_compatible_child", ()
        if selected is None:
            return requested, None, "workload_platform_unresolved", tuple(possible)
        if len(possible) == 1:
            only = children[possible[0]]
            if only is not None and (only[2] is None or only[2] == selected[2]):
                return requested, possible[0], "platform_child", ()
        return requested, None, "platform_child_ambiguous", tuple(possible)


def context_evidence(workload, policy):
    if workload is None:
        return "missing", None
    if workload.observed_at > policy.as_of:
        return "future", None
    if not fresh(workload.observed_at, policy.as_of, timedelta(hours=policy.max_context_age_hours)):
        return "stale", None
    return "fresh", workload


# These optional converter receipts describe the supplied capture, not fleet coverage.
CAPTURE_FIELDS = {
    "ecs_capture": ("ecs", {"listed_tasks_reconciled", "described_tasks_only"},
                    "tasks_observed", "missing_or_invalid_image_digest"),
    "kubernetes_capture": ("kubernetes", {"supplied_pods_only"},
                           "pods_observed", "missing_or_unusable_image_digest"),
}


def capture_summary(payload, row_count, workload_times, deployment_sources, asset_kinds, policy):
    fields = [key for key in CAPTURE_FIELDS if key in payload]
    if not fields:
        return {"state": "not_reported"}
    if len(fields) != 1 or not isinstance(payload[fields[0]], dict):
        return {"state": "invalid"}
    key = fields[0]
    provider, scopes, observed_key, missing_key = CAPTURE_FIELDS[key]
    receipt = payload[key]
    if (asset_kinds - {ECR} or provider == "ecs" and deployment_sources - {"ecs_describe_tasks"}
            or provider == "kubernetes" and "ecs_describe_tasks" in deployment_sources):
        return {"state": "invalid"}
    scope = receipt.get("scope")
    counts = receipt.get("counts")
    required = {"workload_rows", observed_key}
    if (not isinstance(scope, str) or scope not in scopes or not isinstance(counts, dict)
            or not required <= counts.keys() or counts["workload_rows"] != row_count):
        return {"state": "invalid"}
    selected = {k: counts[k] for k in (*sorted(required), missing_key) if k in counts}
    if any(type(n) is not int or not 0 <= n <= 2**31 - 1 for n in selected.values()):
        return {"state": "invalid"}
    try:
        observed_at = time(receipt.get("observed_at"), "inventory capture timestamp")
    except InputError:
        return {"state": "invalid"}
    if workload_times and workload_times != {observed_at}:
        return {"state": "invalid"}
    freshness = ("future" if observed_at > policy.as_of else "fresh"
                 if fresh(observed_at, policy.as_of, timedelta(hours=policy.max_context_age_hours)) else "stale")
    return {"state": "reported", "provider": provider, "scope": scope, "freshness": freshness,
            "observed_at": observed_at.isoformat(), "objects_observed": selected[observed_key],
            "workload_rows": selected["workload_rows"], "unusable_digest_rows": selected.get(missing_key, 0)}


@dataclass(slots=True)
class Inventory:
    by_asset: dict
    # Rows retain requested identities even when more than one selector resolves to an asset.
    bindings: list
    non_platform_images: set = field(default_factory=set)
    capture_metadata: dict = field(default_factory=dict)

    def capture(self, policy):
        return capture_summary(self.capture_metadata, len(self.bindings),
                               {workload.observed_at for _, workload, _, _, _ in self.bindings},
                               {workload.deployment_source for _, workload, _, _, _ in self.bindings},
                               {requested.kind for requested, _, _, _, _ in self.bindings}, policy)

    @classmethod
    def load(cls, path, digest_map, as_of, *, expected_sha256=None, expected_map_sha256=None):
        mapping = DigestMap.load(digest_map, as_of, expected_sha256=expected_map_sha256) if digest_map is not None else None
        by_asset = defaultdict(list)
        bindings, keys = [], set()
        payload = read_json(path, expected_sha256=expected_sha256) if path is not None else {"workloads": []}
        for row, workload in workload_rows(payload, path):
            if len(bindings) >= MAX_WORKLOADS:
                raise InputError("inventory exceeds the workload limit")
            if mapping is not None and row.get("resource_type") == ECR:
                requested, target, reason, candidates = mapping.resolve(row, workload)
            else:
                if row.get("resource_type") == ECR and ECR_SELECTORS.intersection(row):
                    raise InputError("ECR workload image selectors require --digest-map")
                requested = target = inventory_asset(row, "workload")
                reason, candidates = "exact", ()
            key = target or requested, workload.name
            if key in keys:
                raise InputError("duplicate workload mapping for the same asset and workload")
            keys.add(key)
            if target is not None:
                if reason != "exact":
                    workload = replace(workload, identity_basis=reason, image_reference=requested.id)
                by_asset[target].append(workload)
            bindings.append((requested, workload, target, reason, candidates))
        return cls(by_asset, bindings, mapping.indexes.keys() | mapping.artifacts if mapping else set(),
                   {key: payload[key] for key in CAPTURE_FIELDS if key in payload})

    def requested_counts(self, matched):
        requested_assets = set()
        matched_requests = set()
        for requested, _, target, _, _ in self.bindings:
            requested_assets.add(requested)
            if target in matched:
                matched_requests.add(requested)
        return len(matched_requests), len(requested_assets - matched_requests)

    def report(self, matched, finding_assets, inexact, policy):
        pending, possibilities = [], set()
        for requested, workload, target, reason, candidates in self.bindings:
            if target in matched:
                continue
            possibilities.update(candidates)
            # Preserve the selector failure if identity is unresolved, even for a future row.
            state, _ = context_evidence(workload, policy)
            if target is not None:
                reason = ("inventory_observed_after_evaluation_time" if state == "future"
                          else "no_ranked_finding_for_asset")
            pending.append({
                "requested_asset": requested.to_dict(), "workload": workload.name,
                "reason": reason, "context_state": state, "observed_at": workload.observed_at.isoformat(),
                "possible_children": sorted(asset.id for asset in candidates),
            })
        without_match = []
        for asset in sorted(finding_assets - matched):
            reason = "no_workload_row"
            if asset in possibilities:
                reason = "possible_index_child"
            elif asset in inexact:
                reason = "finding_identity_unverified"
            without_match.append({"asset": asset.to_dict(), "reason": reason})
        return {"unmatched_workloads": pending, "unmatched_finding_assets": without_match}
