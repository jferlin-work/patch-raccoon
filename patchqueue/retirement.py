"""Suggest private retirement reviews only for explicitly assessed ECR platform images."""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .ecr import REFERENCE, registry_host
from .inputs import (
    AWS_ARN, ECR, Asset, InputError, complete_rows, fresh, optional_time, read_json,
    resource_asset, rows, time,
)
from .inventory import scoped_image
from .pages import HASH


def repository_key(asset):
    repo, sep, _ = asset.id.partition("@")
    if not sep:
        repo = repo.rsplit(":", 1)[0]  # Unresolved inventory selectors use repository:tag.
    return asset.account, asset.region, repo


def workload_ecr_asset(asset):
    if asset.kind == ECR:
        return asset
    if asset.kind != "CONTAINER_IMAGE":
        return None
    host, _, suffix = asset.id.partition("/")
    registry = registry_host(host)
    ref = REFERENCE.fullmatch(suffix)
    if registry is None or ref is None or not ref["pin"]:
        return None
    account, region = registry.groups()
    return Asset(account, region, ECR, f"{ref['repo']}@{ref['pin']}")


@dataclass(slots=True)
class RetirementScope:
    workloads_sha256: str
    digest_map_sha256: str | None
    observed_at: datetime
    all_consumers_checked: bool
    retention_checked: bool
    images: set[Asset]
    usage: set[Asset] = field(default_factory=set)
    uncertain_regions: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, path):
        doc = read_json(path)
        if doc.get("format") != "patch-raccoon/retirement-scope/v1":
            raise InputError("retirement scope: unsupported format")
        hashes = ["workloads_sha256"]
        if "digest_map_sha256" in doc:
            hashes.append("digest_map_sha256")
        for key in hashes:
            value = doc.get(key)
            if not isinstance(value, str) or not HASH.fullmatch(value):
                raise InputError(f"retirement scope: {key} must be a lowercase SHA-256 hex digest")
        for field_name in ("all_consumers_checked", "retention_checked"):
            if type(doc.get(field_name)) is not bool:
                raise InputError(f"retirement scope: {field_name} must be an explicit boolean")
        images = {scoped_image(row, row.get("repository"), row.get("platform_digest"))
                  for row in complete_rows(doc, "images", path)}
        return cls(doc["workloads_sha256"], doc.get("digest_map_sha256"),
                   time(doc.get("observed_at"), "retirement scope.observed_at"),
                   doc["all_consumers_checked"], doc["retention_checked"], images)

    def observe(self, finding, now, max_age):
        # Lifecycle status applies to the advisory. Suppression or closure cannot
        # erase contradictory deployment evidence on the scanned image.
        for resource in rows(finding.get("resources", []), "finding.resources"):
            if resource.get("type") != ECR:
                continue
            asset, image, exact = resource_asset(finding, resource)
            if not exact:
                self.uncertain_regions.add(asset.region)
                for identifier in (finding["findingArn"], resource["id"]):
                    ref = AWS_ARN.fullmatch(identifier)
                    if ref:
                        self.uncertain_regions.add(ref[3])
                continue
            if asset not in self.images:
                continue
            count = image.get("inUseCount")
            if count is not None and (type(count) is not int or count < 0):
                raise InputError("image.inUseCount: expected a nonnegative integer")
            seen = optional_time(image.get("lastInUseAt"), "image.lastInUseAt")
            if count or (seen is not None and seen >= now - max_age):
                self.usage.add(asset)

    def report(self, inventory, records, policy):
        reasons = set()
        context_age = timedelta(hours=policy.max_context_age_hours)
        if not fresh(self.observed_at, policy.as_of, context_age):
            reasons.add("review_time_outside_window")
        if not self.all_consumers_checked:
            reasons.add("consumer_scope_incomplete")
        if not self.retention_checked:
            reasons.add("retention_unverified")

        findings = defaultdict(set)
        platform_assets = set()
        for record in records:
            asset = record.asset
            if record.source != "inspector" or asset.kind != ECR:
                continue
            if not record.identity_exact:
                continue
            platform_assets.add(asset)
            if asset not in self.images:
                continue
            findings[asset].add(record.ref)

        repo_gaps = defaultdict(set)
        for requested, _, target, reason, _ in inventory.bindings:
            if requested.kind == ECR:
                if target is None:
                    repo_gaps[repository_key(requested)].add("unresolved_workload_reference")
                elif reason in {"observed_child", "platform_child"}:
                    platform_assets.add(target)
        referenced_assets = set()
        for original, workloads in inventory.by_asset.items():
            asset = workload_ecr_asset(original)
            if asset is None:
                continue
            referenced_assets.add(asset)
            gaps = repo_gaps[repository_key(asset)]
            # An unmatched bare digest could be an index containing the reviewed child.
            if asset not in platform_assets or asset in inventory.non_platform_images:
                gaps.add("workload_platform_unverified")
            if any(w.observed_at > self.observed_at or not fresh(w.observed_at, policy.as_of, context_age)
                   for w in workloads):
                gaps.add("workload_time_outside_review")

        candidates, withheld = [], []
        for asset in sorted(self.images):
            blocked = reasons | repo_gaps[repository_key(asset)]
            if asset.region in self.uncertain_regions:
                blocked.add("unverified_finding_identity")
            if asset not in findings:
                blocked.add("no_exact_active_inspector_finding")
            if asset in inventory.non_platform_images:
                blocked.add("non_platform_digest")
            if asset in referenced_assets:
                blocked.add("workload_reference_present")
            if asset in self.usage:
                blocked.add("inspector_usage_evidence")
            if blocked:
                withheld.append({"asset": asset.to_dict(), "reasons": sorted(blocked)})
            else:
                candidates.append({"action": "RETIRE_CANDIDATE", "asset": asset.to_dict(),
                                   "distinct_findings": len(findings[asset])})
        return {"observed_at": self.observed_at.isoformat(), "candidates": candidates, "withheld": withheld}
