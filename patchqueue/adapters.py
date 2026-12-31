"""Convert local scanner reports into one record per package, advisory, and asset."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from functools import lru_cache
from hashlib import sha256
import json
import re
from typing import NamedTuple

from .pages import (
    MAX_CAPTURE_BYTES, MAX_CAPTURE_PAGES, MAX_CAPTURE_ROWS,
    Capture, CaptureBudget,
)
from .trivy_context import Dependencies, os_support, usable
from .inputs import (
    AWS_TYPES, CVE, DIGEST, EC2, ECR, Asset, FindingTimes, InputError, complete_rows, enum, fresh,
    inspector_snapshot, inventory_asset, number, obj, optional_bool, optional_string, optional_time,
    read_json, resource_asset, rows, string,
)

SEVERITIES = {"UNTRIAGED": 0, "INFORMATIONAL": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
MAX_PAIRS_PER_FINDING = 4_096
MAX_INSPECTOR_PAIRS = 150_000
MAX_GCP_LAYERS = 64
MAX_GCP_BASE_IMAGES = 64
MAX_GCP_LAYER_COMMAND = 4096
MAX_GCP_LAYER_TOKEN = 1024
MAX_GCP_LAYER_INDEX = 10_000
PORTABLE_FORMAT = "patch-raccoon/v1"
GCP_SOURCE = "google-artifact-analysis"
UNAVAILABLE_FIX = {"notavailable", "not_available", "not available"}
UNKNOWN_VALUE = {"none", "n/a", "unknown"} | UNAVAILABLE_FIX
EXPLICIT_NO_FIX = {"unfixed", "no fix"} | UNAVAILABLE_FIX
NO_FIX = EXPLICIT_NO_FIX | UNKNOWN_VALUE
INSPECTOR_MANAGER_ALIASES = {"PYTHON": "PYTHONPKG", "GO": "GOMOD"}
INSPECTOR_PYTHON_MANAGERS = {"PIP", "PIPENV", "POETRY", "PYTHONPKG"}
INSPECTOR_LANGUAGE_MANAGERS = INSPECTOR_PYTHON_MANAGERS | {
    "BUNDLER", "CARGO", "COMPOSER", "DOTNET_CORE", "GEMSPEC", "GOBINARY", "GOMOD",
    "JAR", "NODEPKG", "NPM", "NUGET", "POM", "YARN",
}
EVIDENCE_KINDS = ("installed", "declared_manifest", "os_database", "binary", "unknown")
TRIVY_NATIVE_ARTIFACTS = {"container_image", "filesystem", "repository", "vm"}
PYTHON_MANAGERS = INSPECTOR_PYTHON_MANAGERS | {"PYTHON-PKG", "UV"}
NODE_MANAGERS = {"NPM", "YARN", "PNPM", "NODEPKG", "NODE-PKG"}
OS_DATABASE_PATHS = {
    "lib/apk/db/installed", "var/lib/dpkg/status", "var/lib/rpm/Packages",
    "var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/Packages", "usr/lib/sysimage/rpm/rpmdb.sqlite",
}


def inspector_language_label(manager, evidence_kind):
    """Return the broad label only where the package path substantiates its ecosystem."""
    parser = INSPECTOR_MANAGER_ALIASES.get(manager, manager)
    if parser in INSPECTOR_PYTHON_MANAGERS and evidence_kind in {"declared_manifest", "installed"}:
        return "PYTHON"
    if parser in {"GOMOD", "GOBINARY"} and evidence_kind == "declared_manifest":
        return "GO"
    return None


class Package(NamedTuple):
    name: str
    version: str
    reported_fix: str | None
    manager: str | None = None
    arch: str | None = None
    path: str | None = None
    epoch: int | None = None
    release: str | None = None
    no_fix_hint: str | None = None
    evidence_kind: str = "unknown"
    source_layer_hash: str | None = None
    fix_disputed: bool = False
    affected_cpe: str | None = None
    fix_scope_uncertain: bool = False

    @property
    def fixed(self):
        """A usable target for package and base-layer recommendations."""
        return None if self.fix_disputed else self.reported_fix


@dataclass(frozen=True, slots=True)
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
    manifest_provenance_unknown: bool = False
    first_observed_at: datetime | None = None
    ec2_launch_ami: str | None = None
    unverified_resource: dict | None = None
    package_context: dict | None = field(default=None, compare=False)
    # None withholds the build-graph join. An empty tuple means no architecture was supplied.
    build_architectures: tuple[str, ...] | None = field(default=None, compare=False)

    @property
    def has_groupable_package(self):
        if self.source == GCP_SOURCE and any(not value or value.lower() in UNKNOWN_VALUE
                                             for value in (self.package.arch, self.package.affected_cpe)):
            return False
        package = self.package
        known_arch = bool(package.arch and package.arch.lower() not in UNKNOWN_VALUE)
        if self.source == "inspector":
            if package.manager in INSPECTOR_MANAGER_ALIASES:
                return inspector_language_label(package.manager, package.evidence_kind) is not None
            if package.manager == "OS":
                return known_arch
            if package.manager not in INSPECTOR_LANGUAGE_MANAGERS:
                return False
        elif self.source == "trivy" or package.manager != "generic":
            known_manager = package.manager and package.manager.lower() not in UNKNOWN_VALUE
            return bool(known_manager and known_arch and (not package.path or file_locator_parts(package.path)))
        # Language artifacts and explicitly generic portable packages require a file locator.
        return bool(file_locator_parts(package.path))


URI_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", re.ASCII)
DRIVE_PREFIX = re.compile(r"^[a-zA-Z]:/", re.ASCII)
EXECUTABLE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_+-]*", re.ASCII)
PYTHON_DIST_SEP = re.compile(r"[-_.]+", re.ASCII)
FIX_VERSION_TOKEN = re.compile(r"[vV]?[0-9][A-Za-z0-9]*(?:[.+_~:-][A-Za-z0-9]+)*", re.ASCII)
FIX_WILDCARD_BRANCH = re.compile(r"[vV]?[0-9]+(?:\.[0-9]+)*\.[xX](?:$|[.+-])", re.ASCII)
AMI_ID = re.compile(r"ami-(?:[0-9a-f]{8}|[0-9a-f]{17})", re.ASCII)
NON_EXECUTABLES = frozenset({
    "gemfile", "pipfile", "brewfile", "makefile", "dockerfile", "containerfile",
    "metadata", "pkg-info", "packages", "manifest", "readme", "license",
    "installed", "status",
})


def optional_path(value, label, *, nonblank=False):
    # Keep the original path as a group key, including significant surrounding spaces.
    if nonblank:
        optional_string(value, label)  # Validate without using the stripped value.
    elif value is not None and not isinstance(value, str):
        raise InputError(f"{label}: expected a string")
    return value or None


@lru_cache(maxsize=4096)
def file_locator_parts(path):
    """Recognize a file within the scanned artifact, preserving raw path bytes in group IDs."""
    if not path or "\x00" in path or path.strip().lower() in UNKNOWN_VALUE:
        return ()
    location = path.replace("\\", "/").removeprefix("./")
    # URIs (including pkg: identifiers) cannot identify an artifact-local file.
    if ":" in location and ("://" in location or (
        URI_SCHEME.match(location) and not DRIVE_PREFIX.match(location)
    )):
        return ()
    parts = tuple(location.split("/"))
    last = parts[-1].strip()
    if not last or last.lower() in UNKNOWN_VALUE or ".." in parts or "." in parts:
        return ()
    return parts


def inspector_generic_executable(path):
    """A bin path suggests a bundled tool; it does not establish file type or provenance."""
    parts = file_locator_parts(path) if path and "\\" not in path else ()
    if len(parts) < 2 or "" in parts[1:] or parts[-2] not in {"bin", "sbin", "libexec"}:
        return False
    # Extensionless tool names only. Don't infer a binary from a manifest,
    # package database, URI, or arbitrary application file.
    return bool(EXECUTABLE_NAME.fullmatch(parts[-1]) and parts[-1].lower() not in NON_EXECUTABLES)


def package_evidence(manager, path, package, version, *, os_packages=False):
    """Identify the scanner's evidence from its ecosystem and reported locator."""
    parts = file_locator_parts(path)
    if not parts:
        return "unknown"
    name = parts[-1]
    if os_packages:
        return "os_database" if "/".join(parts).lstrip("/") in OS_DATABASE_PATHS else "unknown"
    manager = (manager or "").upper()
    if manager in PYTHON_MANAGERS:
        if len(parts) >= 3 and parts[-3] in {"site-packages", "dist-packages"}:
            directory, _, suffix = parts[-2].rpartition(".")
            if (name, suffix) in {("METADATA", "dist-info"), ("PKG-INFO", "egg-info")}:
                # Another distribution's metadata can mention this package as a dependency.
                trailer = "-" + version
                if directory.endswith(trailer):
                    dist = directory.removesuffix(trailer)
                    if PYTHON_DIST_SEP.sub("-", dist).lower() == PYTHON_DIST_SEP.sub("-", package).lower():
                        return "installed"
                return "unknown"
        if (name in {"requirements.txt", "requirements.in", "constraints.txt", "Pipfile", "Pipfile.lock",
                     "pyproject.toml", "poetry.lock", "uv.lock"}
                or (name.startswith("constraints-") and name.endswith(".txt"))
                or (name.startswith("requirements-") and name.endswith((".txt", ".in")))):
            return "declared_manifest"
    elif manager in {"GOMOD", "GOBINARY"}:
        if name in {"go.mod", "go.sum"}:
            return "declared_manifest"
        if manager == "GOBINARY":
            return "binary"
    elif manager in NODE_MANAGERS:
        if name == "package.json" and "node_modules" in parts:
            if len(parts) >= 3 and parts[-3] == "node_modules":
                return "installed" if parts[-2] == package else "unknown"
            if len(parts) >= 4 and parts[-4] == "node_modules" and parts[-3].startswith("@"):
                return "installed" if "/".join(parts[-3:-1]) == package else "unknown"
        if name in {"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}:
            return "declared_manifest"
    elif manager in {"JAR", "POM"}:
        if name == "pom.xml":
            return "declared_manifest"
        if manager == "JAR" and name.endswith(".jar"):
            return "binary"
    elif ((manager == "CARGO" and name in {"Cargo.toml", "Cargo.lock"})
          or (manager in {"BUNDLER", "GEMSPEC"} and name in {"Gemfile", "Gemfile.lock"})
          or (manager == "COMPOSER" and name in {"composer.json", "composer.lock"})):
        return "declared_manifest"
    return "unknown"


def stable_key(data):
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return sha256(raw.encode("ascii")).hexdigest()


def no_fix_hint(value, finding_fix_available=None):
    hint = value.strip().lower() if isinstance(value, str) else None
    if hint in EXPLICIT_NO_FIX:
        return hint
    # A list of candidate versions does not cancel an explicit finding-level denial.
    if finding_fix_available == "NO":
        return "no fix"
    return None


def fix(value):
    if isinstance(value, str):
        value = value.strip()
        if value and value.lower() not in NO_FIX and "," not in value:
            return value
    return None  # Multi-branch vendor suggestions are not a single verified fix target.


def fix_options(value, availability=None):
    """Retain a bounded list of version tokens as evidence, never as a selected fix."""
    if not isinstance(value, str) or "," not in value or len(value) > 2048 or not value.isprintable():
        return {}
    parts = [part.strip() for part in value.split(",")]
    if len(parts) > 16:
        return {}
    for part in parts:
        if (len(part) > 128 or not FIX_VERSION_TOKEN.fullmatch(part)
                or FIX_WILDCARD_BRANCH.match(part)):
            return {}
    options = sorted(set(parts))
    if len(options) < 2:
        return {}
    context = {"reported_fix_versions": options}
    if availability == "NO":
        context["scanner_also_reports_no_fix"] = True
    return context


@lru_cache(maxsize=4096)
def _single_keyed_cves(advisory):
    upper = advisory.upper()
    return (upper,) if CVE.fullmatch(upper) else ()


def keyed_cves(advisory, aliases=()):
    if not aliases:
        return _single_keyed_cves(advisory)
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



def inspector_records(exports, diagnostics, now, max_age, retirement=None, suppressed=None, *, prior_pairs=0):
    pairs = prior_pairs
    for item in inspector_snapshot(exports, diagnostics):
        ref = item["findingArn"]
        status = enum(item.get("status"), {"ACTIVE", "CLOSED", "SUPPRESSED"}, f"{ref}: status")
        if retirement is not None:
            retirement.observe(item, now, max_age)
        if suppressed is not None and status == "SUPPRESSED":
            suppressed.add(ref)
        if status != "ACTIVE":
            diagnostics[f"excluded_{status.lower()}"] += 1
            continue
        finding_type = item.get("type")
        if finding_type != "PACKAGE_VULNERABILITY":
            diagnostics["excluded_finding_type"] += 1
            if finding_type == "CODE_VULNERABILITY":
                diagnostics["excluded_code_vulnerability"] += 1
            elif finding_type == "NETWORK_REACHABILITY":
                diagnostics["excluded_network_reachability"] += 1
            else:
                diagnostics["excluded_other_finding_type"] += 1
            continue
        if item.get("resources") == []:
            raise InputError(f"{ref}: no impacted resources")
        resources = []
        for resource in rows(item.get("resources"), f"{ref}: resources"):
            if not isinstance(resource.get("type"), str) or resource["type"] not in AWS_TYPES:
                diagnostics["excluded_resource_type"] += 1
                key = ("excluded_lambda_package_resource" if resource.get("type") == "AWS_LAMBDA_FUNCTION"
                       else "excluded_other_package_resource")
                diagnostics[key] += 1
                continue
            if len(resources) >= MAX_PAIRS_PER_FINDING:
                raise InputError(f"Inspector finding exceeds {MAX_PAIRS_PER_FINDING} supported resources")
            resources.append(resource)
        if not resources:
            continue

        # Check the entire Cartesian product before copying packages or yielding a record.
        vuln = obj(item.get("packageVulnerabilityDetails"), f"{ref}: vulnerability details")
        packages = vuln.get("vulnerablePackages")
        if not isinstance(packages, list):
            raise InputError(f"{ref}: vulnerablePackages: expected an array")
        if not packages:
            raise InputError(f"{ref}: no vulnerable package records")
        size = len(resources) * len(packages)
        if size > MAX_PAIRS_PER_FINDING:
            raise InputError(f"Inspector finding exceeds {MAX_PAIRS_PER_FINDING} resource-package pairs")
        pairs += size
        if pairs > MAX_INSPECTOR_PAIRS:
            raise InputError(f"Inspector run exceeds {MAX_INSPECTOR_PAIRS} resource-package pairs; narrow the scope")
        severity = enum(item.get("severity"), SEVERITIES, f"{ref}: severity")
        score = number(item.get("inspectorScore"), 0, 10, "finding.inspectorScore")
        epss = number(obj(item.get("epss") or {}, "finding.epss").get("score"), 0, 1, "finding.epss")
        advisory = string(vuln.get("vulnerabilityId"), f"{ref}: vulnerabilityId").upper()
        cves = keyed_cves(advisory)
        first_observed = optional_time(item.get("firstObservedAt"), "finding.firstObservedAt")
        fix_available = item.get("fixAvailable")
        exploit_available = item.get("exploitAvailable")
        for resource in resources:
            asset, image, exact = resource_asset(item, resource)
            unverified = None
            if not exact:
                unverified = {"id": resource["id"]}
                if isinstance(image.get("registry"), str):
                    unverified["registry"] = image["registry"]
            launch_ami = None
            if asset.kind == EC2:
                details = (resource.get("details") or {}).get("awsEc2Instance")
                image_id = details.get("imageId") if isinstance(details, dict) else None
                if isinstance(image_id, str) and AMI_ID.fullmatch(image_id):
                    launch_ami = image_id
            ecr_copy_usable = None
            for raw in rows(packages, f"{ref}: vulnerablePackages"):
                fixed = raw.get("fixedInVersion")
                reported_fix = fix(fixed)
                unavailable = no_fix_hint(fixed, fix_available)
                name = string(raw.get("name"), f"{ref}: package.name")
                version = string(raw.get("version"), f"{ref}: package.version")
                manager = optional_string(raw.get("packageManager") or None, "package.packageManager")
                path = optional_path(raw.get("filePath"), "package.filePath")
                layer = raw.get("sourceLayerHash")
                evidence_kind = package_evidence(INSPECTOR_MANAGER_ALIASES.get(manager, manager),
                                                 path, name, version, os_packages=manager == "OS")
                package = Package(
                    name, version, reported_fix,
                    manager,
                    optional_string(raw.get("arch") or None, "package.arch"),
                    path,
                    raw.get("epoch"), raw.get("release"), no_fix_hint=unavailable,
                    evidence_kind=evidence_kind,
                    source_layer_hash=layer if isinstance(layer, str) and DIGEST.fullmatch(layer) else None,
                    fix_disputed=bool(reported_fix and unavailable),
                )
                live, runtime = inspector_runtime(asset.kind, raw, item, image, now, max_age)
                if not exact:
                    live = False
                    runtime["fresh_positive"] = False
                build_archs = None
                if asset.kind == ECR and evidence_kind == "installed":
                    if ecr_copy_usable is None:
                        image_arch = image.get("architecture")
                        ecr_copy_usable = (
                            (image_arch is None or usable(image_arch))
                            and all(usable(v) for v in (item.get("awsAccountId"), resource.get("region", asset.region),
                                                        resource.get("id"), image.get("repositoryName"), image.get("imageHash")))
                        )
                    if ecr_copy_usable and usable(raw.get("filePath")):
                        pkg_arch = raw.get("arch")
                        if ((pkg_arch is None or usable(pkg_arch))
                                and usable(raw.get("name")) and usable(raw.get("version"))
                                and usable(raw.get("packageManager"))):
                            build_archs = tuple(v for v in (image.get("architecture"), pkg_arch) if v is not None)
                yield Record("inspector", ref, asset, exact, advisory, cves,
                             severity, package, runtime, live, score, epss, exploit_available,
                             first_observed_at=first_observed, ec2_launch_ami=launch_ami,
                             unverified_resource=unverified,
                             build_architectures=build_archs,
                             package_context=fix_options(fixed, fix_available) or None)


def portable_version(package):
    if "reported_version" not in package:
        return string(package.get("installed_version"), "package.reported_version or package.installed_version")
    version = string(package["reported_version"], "package.reported_version")
    if "installed_version" in package and string(package["installed_version"], "package.installed_version") != version:
        raise InputError("package.reported_version and package.installed_version disagree")
    return version


_GCP_LAYER_KEYS = frozenset({"index", "diff_id", "chain_id", "command", "base_images"})
_GCP_BASE_IMAGE_KEYS = frozenset({"name", "repository", "registry", "layer_count"})


def _gcp_layer_token(value: object, label: str) -> str:
    text = string(value, label)
    if len(text) > MAX_GCP_LAYER_TOKEN or "\x00" in text:
        raise InputError(f"{label}: expected a bounded string without NUL bytes")
    return text


def validate_gcp_layer_details(value: object, label: str = "package.layer_details") -> list[dict[str, object]]:
    """Validate and canonically order path-bound Artifact Analysis layer metadata."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_GCP_LAYERS:
        raise InputError(f"{label}: expected 1 to {MAX_GCP_LAYERS} layer detail objects")
    by_canonical: dict[str, dict[str, object]] = {}
    by_index: dict[int, dict[str, object]] = {}
    for entry in value:
        raw = obj(entry, label)
        if not raw or not set(raw) <= _GCP_LAYER_KEYS:
            raise InputError(f"{label}: unsupported or empty layer detail object")
        cleaned: dict[str, object] = {}
        index: int | None = None
        if "index" in raw:
            idx = raw["index"]
            if type(idx) is not int or not 0 <= idx <= MAX_GCP_LAYER_INDEX:
                raise InputError(f"{label}.index: expected an integer from 0 to {MAX_GCP_LAYER_INDEX}")
            index = idx
            cleaned["index"] = idx
        for key in ("diff_id", "chain_id"):
            if key in raw:
                cleaned[key] = _gcp_layer_token(raw[key], f"{label}.{key}")
        if "command" in raw:
            cmd = raw["command"]
            if not isinstance(cmd, str) or not 0 < len(cmd) <= MAX_GCP_LAYER_COMMAND or "\x00" in cmd:
                raise InputError(f"{label}.command: expected a bounded non-empty string without NUL bytes")
            cleaned["command"] = cmd
        if "base_images" in raw:
            raw_bases = raw["base_images"]
            if not isinstance(raw_bases, list) or not 1 <= len(raw_bases) <= MAX_GCP_BASE_IMAGES:
                raise InputError(f"{label}.base_images: expected 1 to {MAX_GCP_BASE_IMAGES} base image objects")
            bases: list[dict[str, object]] = []
            for base_entry in raw_bases:
                base_raw = obj(base_entry, f"{label}.base_images")
                if not base_raw or not set(base_raw) <= _GCP_BASE_IMAGE_KEYS:
                    raise InputError(f"{label}.base_images: unsupported or empty base image object")
                base_cleaned: dict[str, object] = {}
                for bkey in ("name", "repository", "registry"):
                    if bkey in base_raw:
                        base_cleaned[bkey] = _gcp_layer_token(base_raw[bkey], f"{label}.base_images.{bkey}")
                if "layer_count" in base_raw:
                    count = base_raw["layer_count"]
                    if type(count) is not int or not 0 <= count <= MAX_GCP_LAYER_INDEX:
                        raise InputError(
                            f"{label}.base_images.layer_count: expected an integer from 0 to {MAX_GCP_LAYER_INDEX}"
                        )
                    base_cleaned["layer_count"] = count
                bases.append(base_cleaned)
            cleaned["base_images"] = bases
        if index is not None:
            prior = by_index.get(index)
            if prior is not None and prior != cleaned:
                raise InputError(f"{label}: conflicting layer details for index {index}")
            by_index[index] = cleaned
        canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"))
        by_canonical[canonical] = cleaned

    def sort_key(item: dict[str, object]) -> tuple[int, str, str, str, str]:
        raw_index = item.get("index")
        order = raw_index if isinstance(raw_index, int) and not isinstance(raw_index, bool) else MAX_GCP_LAYER_INDEX + 1
        diff_id = item.get("diff_id")
        chain_id = item.get("chain_id")
        command = item.get("command")
        bases = item.get("base_images")
        return (
            order,
            diff_id if isinstance(diff_id, str) else "",
            chain_id if isinstance(chain_id, str) else "",
            command if isinstance(command, str) else "",
            json.dumps(bases, sort_keys=True, separators=(",", ":")) if bases is not None else "",
        )

    return sorted(by_canonical.values(), key=sort_key)


def portable_records(path, document):
    source = string(document.get("source"), f"{path}: source")
    if source in {"inspector", "trivy"} or not source.isascii() or not source.replace("-", "").isalnum():
        raise InputError(f"{path}: source must be an ASCII name other than inspector or trivy")
    # Resolve aliases only for the path check. Keep the exporter's label and provenance.
    manifest_aliases = {"pypi": "PIP"}
    if source == "google-artifact-analysis":
        manifest_aliases.update({"python": "PIP", "go": "GOMOD", "maven": "POM"})
    for row in complete_rows(document, "findings", path):
        finding_id = string(row.get("id"), f"{path}: finding.id")
        asset = inventory_asset(obj(row.get("asset"), "finding.asset"), "finding.asset")
        advisory = string(row.get("advisory"), "finding.advisory").upper()
        aliases = row.get("cves", [])
        if not isinstance(aliases, list) or any(not isinstance(c, str) or not CVE.fullmatch(c.upper()) for c in aliases):
            raise InputError("finding.cves: expected verified CVE IDs")
        pkg = obj(row.get("package"), "finding.package")
        name = string(pkg.get("name"), "package.name")
        fixed = optional_string(pkg.get("fixed_version"), "package.fixed_version")
        context = fix_options(fixed)
        affected_cpe = disputed = None
        if source == GCP_SOURCE:
            affected_cpe = optional_string(pkg.get("affected_cpe"), "package.affected_cpe")
            for field in ("fixed_cpe", "fixed_package"):
                if field in pkg:
                    context[field] = string(pkg[field], "package." + field)
            if "disputed_version" in pkg:
                disputed = fix(string(pkg["disputed_version"], "package.disputed_version"))
                if not disputed or not no_fix_hint(fixed):
                    raise InputError("A disputed version needs a concrete target and explicit no-fix claim.")
            if (disputed or fix(fixed)) and (context.get("fixed_package", name) != name
                                             or context.get("fixed_cpe", affected_cpe) != affected_cpe):
                raise InputError("An upgrade must match the affected package and CPE.")
            incomplete = optional_bool(pkg.get("layer_details_incomplete"), "package.layer_details_incomplete")
            if "layer_details" in pkg and pkg["layer_details"] is not None:
                context["gcp_layer_details"] = validate_gcp_layer_details(pkg["layer_details"])
                if incomplete:
                    context["gcp_layer_details_incomplete"] = True
            elif incomplete is not None:
                raise InputError("package.layer_details_incomplete requires package.layer_details")
        package = Package(
            name, portable_version(pkg),
            disputed or fix(fixed),
            optional_string(pkg.get("manager"), "package.manager"),
            optional_string(pkg.get("arch"), "package.arch"),
            optional_path(pkg.get("path"), "package.path"), no_fix_hint=no_fix_hint(fixed),
            evidence_kind=enum(pkg.get("evidence_kind", "unknown"), EVIDENCE_KINDS, "package.evidence_kind"),
            affected_cpe=affected_cpe, fix_disputed=bool(disputed),
        )
        ref = source + ":" + stable_key([finding_id, asset.account, asset.region, asset.kind, asset.id])
        severity = enum(row.get("severity"), SEVERITIES, "finding.severity")
        # A portable path may locate the change without establishing how the version was found.
        manager = manifest_aliases.get((package.manager or "").lower(), package.manager)
        manifest_hint = (package.evidence_kind == "unknown" and
                         package_evidence(manager, package.path, package.name, package.version) == "declared_manifest")
        yield Record(source, ref, asset, True, advisory, keyed_cves(advisory, aliases), severity, package,
                     manifest_provenance_unknown=manifest_hint, package_context=context or None,
                     first_observed_at=optional_time(row.get("first_observed_at"), "finding.first_observed_at"))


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
    artifact_type = string(document.get("ArtifactType"), "Trivy.ArtifactType")
    metadata = obj(document.get("Metadata") or {}, "Trivy.Metadata")
    asset, exact = trivy_asset(document, metadata)
    config = obj(metadata.get("ImageConfig") or {}, "Trivy.ImageConfig")
    arch = optional_string(config.get("architecture"), "Trivy.architecture")
    results = list(rows(document.get("Results") if document.get("Results") is not None else [], "Trivy.Results"))
    native = artifact_type in TRIVY_NATIVE_ARTIFACTS
    single_os = sum(result.get("Class") == "os-pkgs" for result in results) == 1
    for result in results:
        manager = optional_string(result.get("Type"), "Trivy.Result.Type")
        target = optional_path(result.get("Target"), "Trivy.Result.Target", nonblank=True)
        raw_vulns = result.get("Vulnerabilities")
        if raw_vulns is None:
            continue
        packages = result.get("Packages")
        graph = (Dependencies(packages) if native and target and result.get("Class") == "lang-pkgs"
                 and isinstance(packages, list) else None)
        os_release = (os_support(metadata, result.get("Type")) if native and single_os
                      and result.get("Class") == "os-pkgs" else None)
        for raw in rows(raw_vulns, "Trivy.Vulnerabilities"):
            advisory = string(raw.get("VulnerabilityID"), "Trivy.VulnerabilityID").upper()
            severity = string(raw.get("Severity"), "Trivy.Severity").upper()
            severity = enum("UNTRIAGED" if severity == "UNKNOWN" else severity, SEVERITIES, "Trivy.Severity")
            fixed = raw.get("FixedVersion")
            name = string(raw.get("PkgName"), "Trivy.PkgName")
            version = string(raw.get("InstalledVersion"), "Trivy.InstalledVersion")
            location_hint = raw.get("PkgPath")
            raw_path = optional_path(None if location_hint == "" else location_hint, "Trivy.PkgPath", nonblank=True)
            # Native Trivy OS results put an image/OS display banner in Target, not a file path.
            location = raw_path if result.get("Class") == "os-pkgs" else (raw_path or target)
            # Imported SBOM labels don't establish how the producer discovered a version.
            evidence_kind = "unknown"
            if native:
                evidence_kind = package_evidence(manager, location, name, version,
                                                 os_packages=result.get("Class") == "os-pkgs")
            package = Package(
                name, version, fix(fixed), manager, arch,
                location, no_fix_hint=no_fix_hint(fixed), evidence_kind=evidence_kind,
            )
            identity = [asset.id, advisory, package.name, package.version, manager, package.path]
            if evidence_kind != "unknown":
                identity.append(evidence_kind)
            ref = "trivy:" + stable_key(identity)
            context = fix_options(fixed)
            if exact and native and result.get("Class") == "os-pkgs":
                # Preserve the scanner's class even when it has no package database path.
                context["trivy_package_class"] = "os-pkgs"
            if graph and (dependency := graph.evidence(raw, target)):
                context["dependency"] = dependency
            elif os_release:
                context["os_support"] = os_release
            yield Record("trivy", ref, asset, exact, advisory, keyed_cves(advisory), severity, package,
                         package_context=context or None)


def gcp_claim_manager(manager):
    """Compare known spellings without rewriting evidence or merging distinct ecosystems."""
    if manager and manager.isascii() and manager.upper() in {"PYTHON", "GO", "MAVEN", "PYPI"}:
        return manager.upper()
    return manager


def fix_scope(record, alias_scopes=()):
    """Identify one scanner's observation of an advisory at a specific package path."""
    pkg = record.package
    if pkg.fix_scope_uncertain:
        return None
    if not record.identity_exact or not record.has_groupable_package or not file_locator_parts(pkg.path):
        return None
    if any(value.lower() in UNKNOWN_VALUE for value in
           (record.advisory, pkg.name, pkg.manager, pkg.version, pkg.arch or "")):
        return None
    if (pkg.epoch is not None and type(pkg.epoch) is not int
            or pkg.release is not None and not isinstance(pkg.release, str)):
        return None
    copy = (record.source, record.asset, record.advisory, pkg.name, pkg.version,
            pkg.arch, pkg.path, pkg.epoch, pkg.release, pkg.evidence_kind, pkg.affected_cpe)
    if record.source == GCP_SOURCE:
        return gcp_claim_manager(pkg.manager), copy
    if alias_scopes and record.source == "inspector":
        label = inspector_language_label(pkg.manager, pkg.evidence_kind)
        if (label, copy) in alias_scopes:
            return label, copy
    return pkg.manager, copy


def uncertain_gcp_claims(records):
    """Flag overlapping claims without treating incomplete coordinates as an exact join."""
    candidates, denials = defaultdict(list), defaultdict(list)
    for record in records:
        pkg = record.package
        if record.source != GCP_SOURCE or not (pkg.reported_fix or pkg.no_fix_hint):
            continue
        # Missing-version spellings may overlap each other, never a concrete version.
        version = None if pkg.version.lower() in UNKNOWN_VALUE else pkg.version
        base = (record.asset, record.advisory, pkg.name, version, pkg.evidence_kind)
        fields = (gcp_claim_manager(pkg.manager), pkg.arch, pkg.affected_cpe, pkg.path)
        present = frozenset(i for i, value in enumerate(fields) if value and value.lower() not in UNKNOWN_VALUE)
        if not file_locator_parts(pkg.path):
            present = present.difference({3})
        # Complete optional coordinates still cannot resolve an unknown reported version.
        shape = (present, fix_scope(record) is not None)
        if pkg.reported_fix:
            candidates[shape].append((base, fields, record.ref))
        if pkg.no_fix_hint:
            denials[shape].append((base, fields, record.ref))

    uncertain = set()
    # Index on shared coordinates instead of comparing every candidate to every denial.
    for (left, left_resolved), fixes in candidates.items():
        for (right, right_resolved), unavailable in denials.items():
            if left_resolved and right_resolved:
                continue  # The ordinary exact-copy rule handles these reports.
            common = sorted(left & right)

            def index(rows, cols=common):
                by_scope = defaultdict(list)
                for base, fields, ref in rows:
                    by_scope[base, tuple(fields[i] for i in cols)].append(ref)
                return by_scope

            positive, negative = index(fixes), index(unavailable)
            for key in positive.keys() & negative.keys():
                uncertain.update(positive[key])
                uncertain.update(negative[key])
    return uncertain


def reconcile_fix_reports(records):
    """Withhold disputed targets before workload expansion and base-layer analysis."""
    if not any(r.package.no_fix_hint for r in records):
        return
    uncertain = uncertain_gcp_claims(records)
    # Compare aliases only on copies where Inspector actually supplied a broad label.
    alias_scopes = {fix_scope(r) for r in records if r.source == "inspector"
                    and r.package.manager in INSPECTOR_MANAGER_ALIASES}
    unavailable = {fix_scope(r, alias_scopes) for r in records if r.package.no_fix_hint}
    unavailable.discard(None)
    if not unavailable and not uncertain:
        return
    disputed = unavailable.intersection(fix_scope(r, alias_scopes) for r in records if r.package.reported_fix)
    if disputed or uncertain:
        for index, record in enumerate(records):
            exact = fix_scope(record, alias_scopes) in disputed
            if exact or record.ref in uncertain:
                package = record.package._replace(fix_disputed=True, fix_scope_uncertain=not exact)
                records[index] = replace(record, package=package)


def read_records(paths, now, runtime_hours, timings=None, snapshot=None, retirement=None, suppressed=None):
    if isinstance(paths, Capture):
        diagnostics = Counter()
        records = []
        page_count = 0
        budget = CaptureBudget(MAX_CAPTURE_BYTES, MAX_CAPTURE_PAGES, MAX_CAPTURE_ROWS)
        timing = None
        if timings is not None:
            timing = FindingTimes("inspector")
            timings.append(timing)
        for path, findings in paths.pages(timing, snapshot, budget=budget):
            if timing is not None:
                timing.observe(findings)
            page_count += 1
            records.extend(inspector_records(
                [(path, {"findings": findings})], diagnostics, now, timedelta(hours=runtime_hours), retirement, suppressed,
                prior_pairs=len(records),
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
                if previous.package_context != record.package_context:
                    # Same finding identity, differing optional provenance. Preserve the decision
                    # and withhold attribution regardless of which report was read first.
                    previous_context = previous.package_context or {}
                    current_context = record.package_context or {}
                    agreed = {key: value for key, value in current_context.items()
                              if previous_context.get(key) == value}
                    layer_keys = ("gcp_layer_details", "gcp_layer_details_incomplete")
                    if any(previous_context.get(key) != current_context.get(key) for key in layer_keys):
                        for key in layer_keys:
                            agreed.pop(key, None)
                    record = replace(record, package_context=agreed or None)
            records[record.ref] = record
    from_aws = inspector_records(aws_exports, diagnostics, now, timedelta(hours=runtime_hours), retirement, suppressed)
    return [*from_aws, *(records[k] for k in sorted(records))], diagnostics, dict(sorted(sources.items()))
