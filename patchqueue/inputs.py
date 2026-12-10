"""Parse local source snapshots. No AWS SDK, network calls, or writes."""

import csv
import gzip
import json
import math
import re
import stat
from itertools import chain
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256
from pathlib import Path

EC2 = "AWS_EC2_INSTANCE"
ECR = "AWS_ECR_CONTAINER_IMAGE"
AWS_TYPES = {EC2, ECR}
PORTABLE_TYPES = {"APPLICATION", "CONTAINER_IMAGE", "HOST", "FILESYSTEM"}
ASSET_TYPES = AWS_TYPES | PORTABLE_TYPES
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_EPSS_CHARS = 96 * 1024 * 1024
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.ASCII)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
AWS_ARN = re.compile(r"arn:(aws(?:-[a-z0-9-]+)?):([a-z0-9-]+):([a-z0-9-]+):([0-9]{12}):(.+)")
ECS_FAMILY_REVISION = re.compile(r"[a-zA-Z0-9_-]{1,255}:[1-9][0-9]{0,9}")


class InputError(ValueError):
    """Malformed or incomplete input snapshot."""


@dataclass(frozen=True, order=True)
class Asset:
    account: str
    region: str
    kind: str
    id: str


@dataclass(frozen=True)
class Workload:
    name: str
    owner: str | None
    change_target: str | None
    observed_at: datetime
    deployed: bool | None
    exposure: str
    environment: str
    criticality: str
    privileged: bool | None
    identity_basis: str = "exact"
    image_reference: str | None = None
    deployment_source: str = "workload_inventory"
    observed_running_tasks: int | None = None
    task_definition_counts: tuple[tuple[str, int], ...] = ()


def obj(value, label):
    if not isinstance(value, dict):
        raise InputError(f"{label}: expected an object")
    return value


def rows(value, label):
    if not isinstance(value, list):
        raise InputError(f"{label}: expected an array")
    for ix, row in enumerate(value, 1):
        yield obj(row, f"{label}[{ix}]")


def string(value, label):
    if not isinstance(value, str) or not value.strip():
        raise InputError(f"{label}: expected a nonempty string")
    return value.strip()


def optional_string(value, label):
    return string(value, label) if value is not None else None


def time(value, label):
    try:
        if type(value) in (int, float):
            return datetime.fromtimestamp(value, UTC)
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is not None:
            return dt.astimezone(UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    raise InputError(f"{label}: expected an ISO timestamp with offset or epoch seconds")


def optional_time(value, label):
    return None if value is None else time(value, label)


def fresh(value, now, max_age):
    return value is not None and now - max_age <= value <= now


@dataclass
class FindingTimes:
    """Bounded timing evidence for one input file or one validated capture."""
    source: str
    newest: datetime | None = None
    completed: datetime | None = None
    rows_seen: int = 0
    missing: int = 0

    def observe(self, findings):
        for row in rows(findings, "findings"):
            self.rows_seen += 1
            updated = optional_time(row.get("updatedAt"), "finding.updatedAt")
            if updated is None:
                self.missing += 1
            elif self.newest is None or updated > self.newest:
                self.newest = updated

    def report(self, now, max_hours):
        if self.source != "inspector":
            return {"source": self.source, "update_state": "not_applicable", "collection_state": "not_applicable"}

        def age_hours(stamp):
            return (now - stamp).total_seconds() / 3600 if stamp is not None else None

        def classify(hours, absent):
            if hours is None:
                return absent
            if hours < 0:
                return "future"
            return "stale" if hours > max_hours else "fresh"

        update_age = age_hours(self.newest)
        capture_age = age_hours(self.completed)
        return {
            "source": self.source,
            "update_age_hours": update_age,
            "update_state": classify(update_age, "missing" if self.rows_seen else "empty"),
            "newest_updated_at": self.newest.isoformat() if self.newest else None,
            "missing_updated_at": self.missing,
            "collection_age_hours": capture_age,
            "collection_state": classify(capture_age, "unknown"),
            "completed_at": self.completed.isoformat() if self.completed else None,
        }


def number(value, low, high, label):
    if value is None:
        return None
    try:
        if not isinstance(value, (int, float, str)) or isinstance(value, bool):
            raise ValueError
        score = float(value)
        if not math.isfinite(score) or not low <= score <= high:
            raise ValueError
    except (ValueError, OverflowError) as exc:
        raise InputError(f"{label}: expected a number from {low} to {high}") from exc
    return score


def optional_bool(value, label):
    if value is None or type(value) is bool:
        return value
    raise InputError(f"{label}: expected true, false, or null")


def enum(value, allowed, label):
    value = string(value, label)
    if value not in allowed:
        raise InputError(f"{label}: expected one of {', '.join(sorted(allowed))}")
    return value


def regular_file(path, max_bytes):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"{path}: input must be a regular file")
    if info.st_size > max_bytes:
        raise InputError(f"{path}: input exceeds {max_bytes} bytes; split or trim the export")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate JSON key")
        result[key] = value
    return result


def reject_nonfinite(_value):
    raise InputError("non-finite JSON number")


def read_json_value(path, *, expected_sha256=None):
    try:
        regular_file(path, MAX_JSON_BYTES)
        with path.open("rb") as stream:
            raw = stream.read(MAX_JSON_BYTES + 1)
        if len(raw) > MAX_JSON_BYTES:
            raise InputError("JSON input exceeded the per-file limit during the read")
        if expected_sha256 is not None and sha256(raw).hexdigest() != expected_sha256:
            raise InputError("input SHA-256 differs from the reviewed snapshot")
        return json.loads(
            raw.decode("utf-8-sig"), object_pairs_hook=unique_keys, parse_constant=reject_nonfinite,
        )
    except (OSError, ValueError, RecursionError) as exc:
        raise InputError(f"{path}: {exc}") from exc


def read_json(path, *, expected_sha256=None):
    return obj(read_json_value(path, expected_sha256=expected_sha256), str(path))


def export_rows(path, key):
    return complete_rows(read_json(path), key, path)


def complete_rows(data, key, origin):
    if data.get("nextToken") or data.get("NextToken"):
        raise InputError(f"{origin}: pagination token present; export all pages first")
    return rows(data.get(key), f"{origin}:{key}")


def inspector_snapshot(exports, diagnostics):
    """Retain latest ARN state before filtering status, regardless of input order."""
    latest = {}
    for path, data in exports:
        for item in complete_rows(data, "findings", path):
            diagnostics["input_findings"] += 1
            arn = string(item.get("findingArn"), f"{path}: findingArn")
            ts = optional_time(item.get("updatedAt"), f"{arn}.updatedAt")
            ts = ts or datetime.min.replace(tzinfo=UTC)
            previous = latest.get(arn)
            if previous is not None:
                diagnostics["duplicate_finding_rows"] += 1
                if ts == previous[0] and item != previous[1]:
                    latest[arn] = (ts, previous[1], True)
                if ts <= previous[0]:
                    continue
            latest[arn] = (ts, item, False)
    for arn, (_, _, ambiguous) in sorted(latest.items()):
        if ambiguous:
            raise InputError(f"{arn}: conflicting latest rows with the same update timestamp")
    return [latest[arn][1] for arn in sorted(latest)]


def digest_id(repository, digest, label):
    repo = string(repository, f"{label}.repository")
    hashed = string(digest, f"{label}.digest")
    if "@" in repo or not DIGEST.fullmatch(hashed):
        raise InputError(f"{label}: expected repository and immutable sha256 digest")
    return f"{repo}@{hashed}"


def resource_asset(finding, resource):
    arn = finding["findingArn"]
    kind = resource["type"]
    account = string(finding.get("awsAccountId"), f"{arn}.awsAccountId")
    arn_parts = arn.split(":", 5)
    arn_region = arn_parts[3] if len(arn_parts) == 6 else None
    region = string(resource.get("region") or arn_region, f"{arn}.region")
    details = obj(resource.get("details") or {}, f"{arn}.details")
    image = obj(details.get("awsEcrContainerImage") or {}, f"{arn}.awsEcrContainerImage")
    resource_id = string(resource.get("id"), f"{arn}.resource.id")
    # Older exports can use short opaque IDs. Compare explicit scope only when present.
    finding_arn = AWS_ARN.fullmatch(arn)
    resource_arn = AWS_ARN.fullmatch(resource_id)
    exact = not finding_arn or finding_arn.group(2, 3, 4) == ("inspector2", region, account)
    if resource_arn:
        service = "ecr" if kind == ECR else "ec2"
        exact = exact and resource_arn.group(2, 3, 4) == (service, region, account)
        exact = exact and (not finding_arn or finding_arn[1] == resource_arn[1])
    if kind == ECR:
        if image.get("repositoryName") and image.get("imageHash"):
            repo, hashed = image["repositoryName"], image["imageHash"]
            if DIGEST.fullmatch(resource_id):
                exact = exact and resource_id == hashed
            elif resource_arn and resource_arn[2] == "ecr" and resource_arn[5].startswith("repository/"):
                locator = resource_arn[5].removeprefix("repository/")
                match = re.fullmatch(rf"(.+?)[/@:]({DIGEST.pattern})", locator)
                if match:
                    exact = exact and match.groups() == (repo, hashed)
                elif re.fullmatch(r"[a-z0-9][a-z0-9._/-]*", locator):
                    exact = exact and locator == repo
            resource_id = digest_id(repo, hashed, arn)
            exact = exact and image.get("registry", account) == account
        else:
            exact = False  # Keep the finding, but do not infer identity from a tag.
    return Asset(account, region, kind, resource_id), image, exact


def inventory_asset(row, label):
    kind = enum(row.get("resource_type"), ASSET_TYPES, f"{label}.resource_type")
    resource_id = string(row.get("resource_id"), f"{label}.resource_id")
    if kind in {ECR, "CONTAINER_IMAGE"}:
        repo, _, hashed = resource_id.partition("@")
        resource_id = digest_id(repo, hashed, f"{label}.resource_id")
    if kind in AWS_TYPES:
        account = string(row.get("account"), f"{label}.account")
        region = string(row.get("region"), f"{label}.region")
    else:
        if "account" in row or "region" in row:
            raise InputError(f"{label}: portable assets must encode any scope in resource_id")
        account = region = ""
    return Asset(account, region, kind, resource_id)


def workload_entries(path, *, expected_sha256=None):
    if path is None:
        return
    for row in complete_rows(read_json(path, expected_sha256=expected_sha256), "workloads", path):
        name = string(row.get("workload"), "workload.workload")
        source = enum(row.get("deployment_source", "workload_inventory"),
                      {"workload_inventory", "ecs_describe_tasks"}, "deployment_source")
        if source == "ecs_describe_tasks" and (
            row.get("resource_type") != ECR or row.get("deployed") is not True
            or not row.get("resource_id") or "repository" in row or "tag" in row
            or (("platform" in row or "image_resolved_at" in row) and not row.get("running_digest"))
        ):
            raise InputError("ecs_describe_tasks requires a running workload and its observed ECR image digest")
        observed = row.get("observed_running_tasks")
        if observed is not None and (source != "ecs_describe_tasks" or type(observed) is not int or observed < 1):
            raise InputError("observed_running_tasks requires a positive integer on an ECS task observation")
        definitions = row.get("task_definition_counts", {})
        if "task_definition_counts" in row and (
            observed is None or not isinstance(definitions, dict)
            or any(not ECS_FAMILY_REVISION.fullmatch(key) or type(n) is not int or n < 1
                   for key, n in definitions.items()) or sum(definitions.values()) > observed
        ):
            raise InputError("task_definition_counts requires ECS family:revision counts within the observed task total")
        yield row, Workload(
            name,
            optional_string(row.get("owner"), "workload.owner"),
            optional_string(row.get("change_target"), "workload.change_target"),
            time(row.get("observed_at"), "workload.observed_at"),
            optional_bool(row.get("deployed"), "workload.deployed"),
            enum(row.get("exposure", "unknown"), {"public", "private", "unknown"}, "exposure"),
            enum(row.get("environment", "unknown"), {"prod", "nonprod", "unknown"}, "environment"),
            enum(row.get("criticality", "unknown"), {"crown_jewel", "standard", "unknown"}, "criticality"),
            optional_bool(row.get("privileged"), "workload.privileged"),
            deployment_source=source, observed_running_tasks=observed,
            task_definition_counts=tuple(sorted(definitions.items())),
        )


def kev_snapshot(path):
    if path is None:
        return set(), {"state": "not_provided"}
    payload = read_json(path)
    entries = set()
    for row in rows(payload.get("vulnerabilities"), f"{path}:vulnerabilities"):
        cve = string(row.get("cveID"), f"{path}:cveID").upper()
        if not CVE.fullmatch(cve):
            raise InputError(f"{path}: invalid CVE identifier")
        entries.add(cve)
    if not entries:
        raise InputError(f"{path}: KEV catalog is empty")
    count = payload.get("count")
    if count is not None and (type(count) is not int or count != len(entries)):
        raise InputError(f"{path}: KEV catalog count does not match unique entries")
    return entries, {
        "state": "loaded",
        "entries": len(entries),
        "catalog_version": payload.get("catalogVersion"),
        "catalog_date_released": payload.get("dateReleased"),
    }


def bounded_csv_lines(stream, path):
    seen = 0
    while line := stream.readline(1_048_577):
        seen += len(line)
        if len(line) > 1_048_576 or seen > MAX_EPSS_CHARS:
            raise InputError(f"{path}: EPSS expanded input exceeds its size limit")
        yield line


def epss_snapshot(path, now, max_age_days):
    if path is None:
        return {}, {"state": "not_provided"}
    scores = {}
    score_date = None
    regular_file(path, MAX_JSON_BYTES)
    opener = gzip.open if path.suffix == ".gz" else Path.open
    with opener(path, "rt", encoding="utf-8-sig", newline="") as stream:
        lines = bounded_csv_lines(stream, path)
        first = next(lines, "")
        if first.startswith("#"):
            match = re.search(r"(?:^|[,\s])score_date\s*:\s*(\d{4}-\d{2}-\d{2})", first)
            if not match:
                raise InputError(f"{path}: unrecognized EPSS metadata")
            score_date = date.fromisoformat(match[1])
        else:
            lines = chain([first], lines)
        reader = csv.DictReader(lines)
        if not {"cve", "epss"}.issubset(reader.fieldnames or ()):
            raise InputError(f"{path}: EPSS CSV needs cve and epss columns")
        state = "undated"
        if score_date is not None:
            age = now.date() - score_date
            state = "future" if age.days < 0 else (
                "stale" if age > timedelta(days=max_age_days) else "fresh"
            )
        for row in reader:
            cve = string(row.get("cve"), f"{path}:{reader.line_num}.cve").upper()
            value = number(row.get("epss"), 0, 1, f"{path}:{reader.line_num}.epss")
            if not CVE.fullmatch(cve) or value is None or (cve in scores and scores[cve] != value):
                raise InputError(f"{path}:{reader.line_num}: invalid or conflicting EPSS record")
            scores[cve] = value
    if not scores:
        raise InputError(f"{path}: EPSS file is empty")
    return (scores if state == "fresh" else {}), {
        "state": state,
        "score_date": score_date.isoformat() if score_date else None,
        "entries": len(scores),
    }


def coverage_snapshot(paths, now, max_age):
    if not paths:
        return {"state": "not_provided"}
    statuses = Counter()
    fresh_active = total = 0
    for path in paths:
        for row in export_rows(path, "coveredResources"):
            total += 1
            status = obj(row.get("scanStatus") or {}, "coverage.scanStatus")
            code = status.get("statusCode") or "UNKNOWN"
            statuses[code] += 1
            last_scan = optional_time(row.get("lastScannedAt"), "coverage.lastScannedAt")
            fresh_active += code == "ACTIVE" and fresh(last_scan, now, max_age)
    return {
        "state": "scan_rows_only",
        "reported_scan_rows": total,
        "by_status": dict(sorted(statuses.items())),
        "fresh_active_scan_rows": fresh_active,
        "percent_covered": None,
    }
