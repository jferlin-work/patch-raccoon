"""Convert local scanner reports into one record per package, advisory, and asset."""

from collections import Counter
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
import json
from typing import NamedTuple

from .pages import Capture

from .inputs import (
    AWS_TYPES, CVE, DIGEST, EC2, ECR, Asset, FindingTimes, InputError, complete_rows, enum, fresh,
    inspector_snapshot, inventory_asset, number, obj, optional_string, optional_time,
    read_json, resource_asset, rows, string,
)

SEVERITIES = {"UNTRIAGED": 0, "INFORMATIONAL": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
PORTABLE_FORMAT = "patch-raccoon/v1"
UNAVAILABLE_FIX = {"notavailable", "not_available", "not available"}
UNKNOWN_VALUE = {"none", "n/a", "unknown"} | UNAVAILABLE_FIX
NO_FIX = {"unfixed", "no fix"} | UNKNOWN_VALUE
INSPECTOR_LANGUAGE_MANAGERS = {
    "BUNDLER", "CARGO", "COMPOSER", "DOTNET_CORE", "GEMSPEC", "GOBINARY", "GOMOD",
    "JAR", "NODEPKG", "NPM", "NUGET", "PIP", "PIPENV", "POETRY", "POM", "PYTHONPKG", "YARN",
}


class Package(NamedTuple):
    name: str
    version: str
    fixed: str | None
    manager: str | None = None
    arch: str | None = None
    path: str | None = None
    epoch: int | None = None
    release: str | None = None
    fix_unavailable: bool = False


@dataclass(frozen=True)
class Record:
    source: str
    ref: str
    asset: Asset
    identity_exact: bool
    advisory: str
    cves: tuple[str, ...]
    severity: str
    package: Package
    runtime: dict | None = None
    asset_observed_live: bool = False
    inspector_score: float | None = None
    inspector_epss: float | None = None
    exploit_available: str | None = None

    @property
    def has_groupable_package(self):
        package = self.package
        if self.source == "inspector":
            if package.manager == "OS":
                return bool(package.arch and package.arch.lower() not in UNKNOWN_VALUE)
            if package.manager not in INSPECTOR_LANGUAGE_MANAGERS:
                return False
        elif self.source == "trivy" or package.manager != "generic":
            return bool(package.manager and package.arch)
        # Language artifacts and explicitly generic portable packages require a file locator.
        path = (package.path or "").strip().replace("\\", "/")
        return (path.rsplit("/", 1)[-1] not in {"", ".", ".."}
                and path.lower() not in UNKNOWN_VALUE and "\x00" not in path)


def optional_path(value, label):
    # Keep the original path as a group key, including significant surrounding spaces.
    if value is not None and not isinstance(value, str):
        raise InputError(f"{label}: expected a string")
    return value or None


def stable_key(data):
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return sha256(raw.encode("ascii")).hexdigest()


def reports_unavailable(value):
    return isinstance(value, str) and value.strip().lower() in UNAVAILABLE_FIX


def fix(value):
    if isinstance(value, str):
        value = value.strip()
        if value and value.lower() not in NO_FIX and "," not in value:
            return value
    return None  # Multi-branch vendor suggestions are not a single verified fix target.


def keyed_cves(advisory, aliases=()):
    return tuple(sorted({s.upper() for s in (advisory, *aliases) if CVE.fullmatch(s.upper())}))


def inspector_runtime(kind, package, finding, image, now, max_age):
    reason = package.get("runtimeReachabilityReason")
    reach = package.get("runtimeReachability") or "UNKNOWN"
    count = seen = signal_time = None
    source = "unknown"
    if kind == EC2 and reach == "REACHABLE" and reason == "PROCESS_OBSERVED_IN_EC2_RUNTIME":
        signal_time = optional_time(finding.get("lastObservedAt"), "finding.lastObservedAt")
        source = "inspector_ec2_process"
    elif kind == ECR:
        count = image.get("inUseCount")
        if count is not None and (type(count) is not int or count < 0):
            raise InputError("image.inUseCount: expected a nonnegative integer")
        seen = optional_time(image.get("lastInUseAt"), "image.lastInUseAt")
        if count:
            source = "inspector_ecr_image_in_use"
            signal_time = seen
    live = fresh(signal_time, now, max_age)
    return live, {
        "source": source, "fresh_positive": live,
        "positive_timestamp": signal_time.isoformat() if signal_time else None,
        "reachability": reach, "reachability_reason": reason,
        "reachability_basis": "image_path_heuristic" if kind == ECR else "ec2_scan_observation",
        "ecr_in_use_count": count,
        "ecr_last_in_use": seen.isoformat() if seen else None,
    }


def inspector_records(exports, diagnostics, now, max_age):
    for item in inspector_snapshot(exports, diagnostics):
        ref = item["findingArn"]
        status = enum(item.get("status"), {"ACTIVE", "CLOSED", "SUPPRESSED"}, f"{ref}: status")
        if status != "ACTIVE":
            diagnostics[f"excluded_{status.lower()}"] += 1
            continue
        if item.get("type") != "PACKAGE_VULNERABILITY":
            diagnostics["excluded_finding_type"] += 1
            continue
        resources = list(rows(item.get("resources"), f"{ref}: resources"))
        if not resources:
            raise InputError(f"{ref}: no impacted resources")
        for resource in resources:
            if not isinstance(resource.get("type"), str) or resource["type"] not in AWS_TYPES:
                diagnostics["excluded_resource_type"] += 1
                continue
            asset, image, exact = resource_asset(item, resource)
            severity = enum(item.get("severity"), SEVERITIES, f"{ref}: severity")
            score = number(item.get("inspectorScore"), 0, 10, "finding.inspectorScore")
            epss = number(obj(item.get("epss") or {}, "finding.epss").get("score"), 0, 1, "finding.epss")
            vuln = obj(item.get("packageVulnerabilityDetails"), f"{ref}: vulnerability details")
            advisory = string(vuln.get("vulnerabilityId"), f"{ref}: vulnerabilityId").upper()
            packages = list(rows(vuln.get("vulnerablePackages"), f"{ref}: vulnerablePackages"))
            if not packages:
                raise InputError(f"{ref}: no vulnerable package records")
            for raw in packages:
                fixed = raw.get("fixedInVersion")
                package = Package(
                    string(raw.get("name"), f"{ref}: package.name"),
                    string(raw.get("version"), f"{ref}: package.version"),
                    fix(fixed) if item.get("fixAvailable") != "NO" else None,
                    optional_string(raw.get("packageManager") or None, "package.packageManager"),
                    optional_string(raw.get("arch") or None, "package.arch"),
                    optional_path(raw.get("filePath"), "package.filePath"),
                    raw.get("epoch"), raw.get("release"), fix_unavailable=reports_unavailable(fixed),
                )
                live, runtime = inspector_runtime(asset.kind, raw, item, image, now, max_age)
                yield Record("inspector", ref, asset, exact, advisory, keyed_cves(advisory),
                             severity, package, runtime, live, score, epss, item.get("exploitAvailable"))


def portable_records(path, document):
    source = string(document.get("source"), f"{path}: source")
    if source in {"inspector", "trivy"} or not source.isascii() or not source.replace("-", "").isalnum():
        raise InputError(f"{path}: source must be an ASCII name other than inspector or trivy")
    for row in complete_rows(document, "findings", path):
        finding_id = string(row.get("id"), f"{path}: finding.id")
        asset = inventory_asset(obj(row.get("asset"), "finding.asset"), "finding.asset")
        advisory = string(row.get("advisory"), "finding.advisory").upper()
        aliases = row.get("cves", [])
        if not isinstance(aliases, list) or any(not isinstance(c, str) or not CVE.fullmatch(c.upper()) for c in aliases):
            raise InputError("finding.cves: expected verified CVE IDs")
        pkg = obj(row.get("package"), "finding.package")
        fixed = optional_string(pkg.get("fixed_version"), "package.fixed_version")
        package = Package(
            string(pkg.get("name"), "package.name"), string(pkg.get("installed_version"), "package.installed_version"),
            fix(fixed),
            optional_string(pkg.get("manager"), "package.manager"),
            optional_string(pkg.get("arch"), "package.arch"),
            optional_path(pkg.get("path"), "package.path"), fix_unavailable=reports_unavailable(fixed),
        )
        ref = source + ":" + stable_key([finding_id, asset.account, asset.region, asset.kind, asset.id])
        severity = enum(row.get("severity"), SEVERITIES, "finding.severity")
        yield Record(source, ref, asset, True, advisory, keyed_cves(advisory, aliases), severity, package)


def trivy_asset(document, metadata):
    reported_name = document.get("ArtifactName")
    digests = metadata.get("RepoDigests") or []
    if document.get("ArtifactType") == "container_image" and isinstance(reported_name, str):
        repository, sep, digest = reported_name.partition("@")
        if repository and sep and DIGEST.fullmatch(digest) and isinstance(digests, list) and reported_name in digests:
            return Asset("", "", "CONTAINER_IMAGE", reported_name), True
    fallback = "report:" + stable_key(document)
    kind = "CONTAINER_IMAGE" if document.get("ArtifactType") == "container_image" else "FILESYSTEM"
    return Asset("", "", kind, fallback), False


def trivy_records(path, document):
    if type(document.get("SchemaVersion")) is not int or document["SchemaVersion"] != 2:
        raise InputError(f"{path}: expected Trivy JSON SchemaVersion 2")
    string(document.get("ArtifactType"), "Trivy.ArtifactType")
    metadata = obj(document.get("Metadata") or {}, "Trivy.Metadata")
    asset, exact = trivy_asset(document, metadata)
    config = obj(metadata.get("ImageConfig") or {}, "Trivy.ImageConfig")
    arch = optional_string(config.get("architecture"), "Trivy.architecture")
    for result in rows(document.get("Results") if document.get("Results") is not None else [], "Trivy.Results"):
        manager = optional_string(result.get("Type"), "Trivy.Result.Type")
        target = optional_string(result.get("Target"), "Trivy.Result.Target")
        raw_vulns = result.get("Vulnerabilities")
        if raw_vulns is None:
            continue
        for raw in rows(raw_vulns, "Trivy.Vulnerabilities"):
            advisory = string(raw.get("VulnerabilityID"), "Trivy.VulnerabilityID").upper()
            severity = string(raw.get("Severity"), "Trivy.Severity").upper()
            severity = enum("UNTRIAGED" if severity == "UNKNOWN" else severity, SEVERITIES, "Trivy.Severity")
            fixed = raw.get("FixedVersion")
            package = Package(
                string(raw.get("PkgName"), "Trivy.PkgName"),
                string(raw.get("InstalledVersion"), "Trivy.InstalledVersion"),
                fix(fixed), manager, arch,
                optional_string(raw.get("PkgPath") or None, "Trivy.PkgPath") or target,
                fix_unavailable=reports_unavailable(fixed),
            )
            ref = "trivy:" + stable_key([asset.id, advisory, package.name, package.version, manager, package.path])
            yield Record("trivy", ref, asset, exact, advisory, keyed_cves(advisory), severity, package)


def read_records(paths, now, runtime_hours, timings=None):
    if isinstance(paths, Capture):
        diagnostics = Counter()
        records = []
        page_count = 0
        timing = None
        if timings is not None:
            timing = FindingTimes("inspector")
            timings.append(timing)
        for path, findings in paths.pages(timing):
            if timing is not None:
                timing.observe(findings)
            page_count += 1
            records.extend(inspector_records(
                [(path, {"findings": findings})], diagnostics, now, timedelta(hours=runtime_hours),
            ))
        diagnostics["capture_pages_verified"] = page_count
        diagnostics["capture_distinct_findings"] = diagnostics["input_findings"]
        return records, diagnostics, {"inspector": page_count}

    aws_exports, records = [], {}
    diagnostics = Counter()
    sources = Counter()
    for path in paths:
        document = read_json(path)
        if "format" in document:
            if document["format"] != PORTABLE_FORMAT:
                raise InputError(f"{path}: unsupported portable format version")
            candidates = portable_records(path, document)
            kind = "portable"
        elif "SchemaVersion" in document or "Results" in document:
            candidates = trivy_records(path, document)
            kind = "trivy"
        elif "findings" in document:
            if timings is not None:
                timing = FindingTimes("inspector")
                timing.observe(document["findings"])
                timings.append(timing)
            aws_exports.append((path, document))
            sources["inspector"] += 1
            continue
        else:
            raise InputError(f"{path}: not Inspector findings, Trivy v2 JSON, or Patch Raccoon v1")
        if timings is not None:
            timings.append(FindingTimes(kind))
        sources[kind] += 1
        for record in candidates:
            diagnostics["input_findings"] += 1
            previous = records.get(record.ref)
            if previous is not None:
                if record != previous:
                    raise InputError(f"{path}: conflicting portable/Trivy observation for {record.ref}; use one snapshot")
                diagnostics["duplicate_finding_rows"] += 1
            records[record.ref] = record
    from_aws = inspector_records(aws_exports, diagnostics, now, timedelta(hours=runtime_hours))
    return [*from_aws, *(records[k] for k in sorted(records))], diagnostics, dict(sorted(sources.items()))
