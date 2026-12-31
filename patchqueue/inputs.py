"""Parse local source snapshots. No AWS SDK, network calls, or writes."""

import csv
import gzip
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import zlib
from itertools import chain
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256

EC2 = "AWS_EC2_INSTANCE"
ECR = "AWS_ECR_CONTAINER_IMAGE"
AWS_TYPES = {EC2, ECR}
PORTABLE_TYPES = {"APPLICATION", "CONTAINER_IMAGE", "HOST", "FILESYSTEM"}
ASSET_TYPES = AWS_TYPES | PORTABLE_TYPES
SCOPED_ASSET_FIELDS = ("kind", "account", "region", "id")
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_WORKLOAD_LABEL_BYTES = 1024
MAX_EPSS_CHARS = 96 * 1024 * 1024
ACCOUNT_ID = re.compile(r"[0-9]{12}", re.ASCII)
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.ASCII)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
AWS_REGION = re.compile(r"[a-z]{2,4}(?:-[a-z]+)+-[0-9]+", re.ASCII)
AWS_ARN = re.compile(r"arn:(aws(?:-[a-z0-9-]+)?):([a-z0-9-]+):([a-z0-9-]+):([0-9]{12}):(.+)")
ECS_FAMILY_REVISION = re.compile(r"[a-zA-Z0-9_-]{1,255}:[1-9][0-9]{0,9}")
ECR_LOCATOR_DIGEST = re.compile(rf"(.+?)[/@:]({DIGEST.pattern})")
ECR_LOCATOR_REPO = re.compile(r"[a-z0-9][a-z0-9._/-]*", re.ASCII)
EPSS_SCORE_DATE = re.compile(r"(?:^|[,\s])score_date\s*:\s*(\d{4}-\d{2}-\d{2})")
GCP_IMAGE_PART = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
GCP_REPO = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
GCP_IMAGE_PATTERN = (r"[a-z0-9]+(?:-[a-z0-9]+)*-docker\.pkg\.dev/(?P<project>[a-z][a-z0-9-]{4,28}[a-z0-9])/"
                     rf"{GCP_REPO}/{GCP_IMAGE_PART}(?:/{GCP_IMAGE_PART})*@sha256:[0-9a-f]{{64}}")
_CANONICAL_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


class InputError(ValueError):
    """Malformed or incomplete input snapshot."""


@dataclass(frozen=True, order=True, slots=True)
class Asset:
    account: str
    region: str
    kind: str
    id: str

    def to_dict(self) -> dict[str, str]:
        return {"account": self.account, "region": self.region, "kind": self.kind, "id": self.id}


@dataclass(frozen=True, slots=True)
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


def scoped_asset_key(asset):
    return (asset["kind"], asset["account"], asset["region"], asset["id"])


def canonical_sha256(value):
    digest = sha256()
    for chunk in _CANONICAL_ENCODER.iterencode(value):
        digest.update(chunk.encode("utf-8"))
    return digest.hexdigest()


def single_account_inspector_filters(account):
    return {key: [{"comparison": "EQUALS", "value": value}] for key, value in (
        ("awsAccountId", account), ("findingStatus", "ACTIVE"), ("findingType", "PACKAGE_VULNERABILITY"),
    )}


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
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            return stripped
    raise InputError(f"{label}: expected a nonempty string")


def optional_string(value, label):
    return string(value, label) if value is not None else None


def time(value, label):
    try:
        if isinstance(value, str):
            dt = datetime.fromisoformat(value)
            if dt.tzinfo is not None:
                return dt.astimezone(UTC)
        elif type(value) in (int, float):
            return datetime.fromtimestamp(value, UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    raise InputError(f"{label}: expected an ISO timestamp with offset or epoch seconds")


def optional_time(value, label):
    return None if value is None else time(value, label)


def fresh(value, now, max_age):
    return value is not None and now - max_age <= value <= now


@dataclass(slots=True)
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


def validate_output_parent(path):
    """Require a stable, operator-controlled path before staging output."""
    for directory in reversed(Path(path).absolute().parents):
        info = directory.lstat()
        # macOS exposes its system temporary roots through fixed aliases.
        if sys.platform == "darwin" and directory in (Path("/var"), Path("/tmp")):
            if info.st_uid == 0 and directory.is_symlink() and directory.resolve() == Path("/private") / directory.name:
                continue
        if not stat.S_ISDIR(info.st_mode):
            raise InputError("output directory must be a real directory without symbolic links")
        if os.name == "posix" and (info.st_uid not in (0, os.geteuid()) or (
            info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
        )):
            raise InputError("output path requires operator-controlled directories")


def regular_file(path, max_bytes):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"{path}: input must be a regular file")
    if info.st_size > max_bytes:
        raise InputError(f"{path}: input exceeds {max_bytes} bytes; split or trim the export")


def open_regular_binary(path, max_bytes, *, no_follow=False):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    if no_follow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except IsADirectoryError as exc:
        raise InputError(f"{path}: input must be a regular file") from exc
    stream = os.fdopen(fd, "rb")
    try:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise InputError(f"{path}: input must be a regular file")
        if info.st_size > max_bytes:
            raise InputError(f"{path}: input exceeds {max_bytes} bytes; split or trim the export")
        return stream
    except BaseException:
        stream.close()
        raise


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InputError("duplicate JSON key")
    return result


def reject_nonfinite(_value):
    raise InputError("non-finite JSON number")


def read_json_value(path, *, expected_sha256=None):
    try:
        with open_regular_binary(path, MAX_JSON_BYTES) as stream:
            raw = stream.read(MAX_JSON_BYTES + 1)
        if len(raw) > MAX_JSON_BYTES:
            raise InputError("JSON input exceeded the per-file limit during the read")
        if expected_sha256 is not None and sha256(raw).hexdigest() != expected_sha256:
            raise InputError("input SHA-256 differs from the reviewed snapshot")
        text = raw.decode("utf-8-sig")
        del raw
        return json.loads(
            text, object_pairs_hook=unique_keys, parse_constant=reject_nonfinite,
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


def _lifecycle_scope(item):
    """Check repeated finding identities before one row can replace another."""
    arn = item["findingArn"]
    account = string(item.get("awsAccountId"), "finding.awsAccountId")
    parsed = AWS_ARN.fullmatch(arn)
    if arn.startswith("arn:") and (not parsed or parsed[2] != "inspector2" or parsed[4] != account):
        raise InputError("inconsistent Inspector lifecycle scope")
    assets = set()
    for resource in rows(item.get("resources"), "finding.resources"):
        kind = string(resource.get("type"), "resource.type")
        region = string(resource.get("region") or (parsed[3] if parsed else None), "resource.region")
        identity = string(resource.get("id"), "resource.id")
        if parsed and parsed[3] != region:
            raise InputError("inconsistent Inspector lifecycle scope")
        if kind in AWS_TYPES:
            asset, _, exact = resource_asset(item, resource)
            if not exact or (identity.startswith("arn:") and not AWS_ARN.fullmatch(identity)):
                raise InputError("inconsistent Inspector lifecycle scope")
            identity = asset.id
        assets.add((kind, region, identity))
    if not assets:
        raise InputError("missing Inspector lifecycle scope")
    return account, assets


def inspector_snapshot(exports, diagnostics):
    """Retain latest ARN state before filtering status, regardless of input order."""
    latest = {}
    scopes = {}
    for path, data in exports:
        for item in complete_rows(data, "findings", path):
            diagnostics["input_findings"] += 1
            arn = string(item.get("findingArn"), f"{path}: findingArn")
            ts = optional_time(item.get("updatedAt"), f"{arn}.updatedAt")
            ts = ts or datetime.min.replace(tzinfo=UTC)
            previous = latest.get(arn)
            if previous is not None:
                if arn not in scopes:
                    scopes[arn] = _lifecycle_scope(previous[1])
                if _lifecycle_scope(item) != scopes[arn]:
                    raise InputError("conflicting Inspector lifecycle scope")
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
    finding_arn = AWS_ARN.fullmatch(arn) if arn.startswith("arn:") else None
    resource_arn = AWS_ARN.fullmatch(resource_id) if resource_id.startswith("arn:") else None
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
                match = ECR_LOCATOR_DIGEST.fullmatch(locator)
                if match:
                    exact = exact and match.groups() == (repo, hashed)
                elif ECR_LOCATOR_REPO.fullmatch(locator):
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
    yield from workload_rows(read_json(path, expected_sha256=expected_sha256), path)


def _workload_label(value, field):
    label = string(value, f"workload.{field}")
    if len(label.encode("utf-8")) > MAX_WORKLOAD_LABEL_BYTES:
        raise InputError(f"workload.{field} exceeds {MAX_WORKLOAD_LABEL_BYTES} bytes")
    return label


def workload_rows(payload, path):
    for row in complete_rows(payload, "workloads", path):
        name = _workload_label(row.get("workload"), "workload")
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
            _workload_label(row["owner"], "owner") if row.get("owner") is not None else None,
            _workload_label(row["change_target"], "change_target") if row.get("change_target") is not None else None,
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
    with open_regular_binary(path, MAX_JSON_BYTES) as raw_stream:
        try:
            text_stream = (gzip.open(raw_stream, "rt", encoding="utf-8-sig", newline="")
                           if path.suffix.lower() == ".gz"
                           else io.TextIOWrapper(raw_stream, encoding="utf-8-sig", newline=""))
            with text_stream as stream:
                lines = bounded_csv_lines(stream, path)
                first = next(lines, "")
                if first.startswith("#"):
                    match = EPSS_SCORE_DATE.search(first)
                    if not match:
                        raise InputError(f"{path}: unrecognized EPSS metadata")
                    try:
                        score_date = date.fromisoformat(match[1])
                    except ValueError as exc:
                        raise InputError(f"{path}: invalid EPSS score_date") from exc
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
        except zlib.error as exc:
            raise InputError(f"{path}: invalid gzip stream") from exc
    if not scores:
        raise InputError(f"{path}: EPSS file is empty")
    return (scores if state == "fresh" else {}), {
        "state": state,
        "score_date": score_date.isoformat() if score_date else None,
        "entries": len(scores),
    }


# Reasons that explicitly report a resource was not scanned or is no longer scanned.
# Pending, scan-on-push, stale inventory and unknown provider reasons are not in this set.
COVERAGE_NOT_SCANNED = frozenset({
    "EXCLUDED_BY_TAG", "IMAGE_ARCHIVED", "INVALID_ARTIFACT", "NO_SCAN_CONFIGURATION_ASSOCIATED",
    "SCAN_ELIGIBILITY_EXPIRED", "SCAN_FREQUENCY_MANUAL", "UNSUPPORTED_CODE_ARTIFACTS",
    "UNSUPPORTED_LANGUAGE", "UNSUPPORTED_MEDIA_TYPE", "UNSUPPORTED_OS", "UNSUPPORTED_RUNTIME",
})
COVERAGE_SCOPE_STATES = (
    "fresh_active", "stale_active", "future_active", "unknown_active", "active_unverified", "inactive",
    "not_scanned_reported", "unknown_status", "conflicting_observations",
)
COVERAGE_REPOSITORY = r"repository/[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*"
COVERAGE_REPOSITORY_ID = re.compile(COVERAGE_REPOSITORY, re.ASCII)
COVERAGE_ECR_ID = re.compile(COVERAGE_REPOSITORY + r"/sha256:[0-9a-f]{64}", re.ASCII)
COVERAGE_EC2_ID = re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})", re.ASCII)
COVERAGE_LAMBDA_ID = re.compile(r"function:[A-Za-z0-9_.-]+(?::(?:[$]LATEST|[A-Za-z0-9_-]+))?", re.ASCII)


def coverage_text(value):
    return value if isinstance(value, str) and value and value == value.strip() else ""


def coverage_partition(region):
    # Explicitly scope AWS regional identifiers; do not merge isolated partitions.
    for prefix, partition in (("cn-", "aws-cn"), ("us-gov-", "aws-us-gov"),
                              ("us-iso-", "aws-iso"), ("us-isob-", "aws-iso-b"),
                              ("eu-isoe-", "aws-iso-e"), ("us-isof-", "aws-iso-f"),
                              ("eusc-", "aws-eusc")):
        if region.startswith(prefix):
            return partition
    return "aws"


def coverage_identity(row):
    """Use AWS scope or a bound ARN; a missing region cannot identify a bare instance ID."""
    kind, resource, scan = (coverage_text(row.get(field)) for field in ("resourceType", "resourceId", "scanType"))
    aws_account = coverage_text(row.get("accountId"))
    provider = coverage_text(row.get("provider"))
    account = coverage_text(row.get("providerAccountId"))
    region = coverage_text(row.get("providerRegion"))
    partition = coverage_text(row.get("providerPartition"))
    arn = AWS_ARN.fullmatch(resource)
    if not provider and (kind.startswith("AWS_") or kind in {"MACHINE_IMAGE", "CODE_REPOSITORY"} or arn):
        provider = "AWS"
    identity = {"provider": provider, "account": account or (aws_account if provider == "AWS" else ""),
                "region": region, "partition": partition, "resource_type": kind, "resource_id": resource, "scan_type": scan}
    scope_fields = ("provider", "providerAccountId", "providerRegion", "providerPartition", "accountId")
    if any(row.get(field) is not None and not coverage_text(row[field]) for field in scope_fields):
        return "incomplete_identity", identity
    if provider != "AWS":
        # Keep other provider observations private without assuming their resource locator rules.
        return "unsupported_provider" if provider else "incomplete_identity", identity
    if account and aws_account and account != aws_account:
        return "conflicting_identity", identity
    if arn:
        if ((account or aws_account) not in ("", arn[4]) or region not in ("", arn[3])
                or partition not in ("", arn[1])):
            return "conflicting_identity", identity
        identity.update(account=arn[4], region=arn[3], partition=arn[1])
    scoped_region = identity["region"]
    if scoped_region:
        expected_partition = coverage_partition(scoped_region)
        if identity["partition"] and identity["partition"] != expected_partition:
            return "conflicting_identity", identity
        identity["partition"] = expected_partition
    if not all(identity.values()) or scan not in {"PACKAGE", "NETWORK", "CODE"}:
        return "incomplete_identity", identity
    if not ACCOUNT_ID.fullmatch(identity["account"]) or not AWS_REGION.fullmatch(identity["region"]):
        return "incomplete_identity", identity
    if kind == EC2:
        locator = arn[5].removeprefix("instance/") if arn and arn[2] == "ec2" and arn[5].startswith("instance/") else resource
        if not COVERAGE_EC2_ID.fullmatch(locator):
            return "unverified_resource_id", identity
        identity["resource_id"] = locator
    elif kind == ECR:
        if not arn or arn[2] != "ecr" or not COVERAGE_ECR_ID.fullmatch(arn[5]):
            return "unverified_resource_id", identity
    elif not arn or "*" in resource:
        return "unverified_resource_id", identity
    elif kind == "AWS_ECR_REPOSITORY" and (arn[2] != "ecr" or not COVERAGE_REPOSITORY_ID.fullmatch(arn[5])):
        return "conflicting_identity", identity
    elif kind == "AWS_LAMBDA_FUNCTION" and (arn[2] != "lambda" or not COVERAGE_LAMBDA_ID.fullmatch(arn[5])):
        return "conflicting_identity", identity
    elif kind not in {"AWS_ECR_REPOSITORY", "AWS_LAMBDA_FUNCTION"}:
        return "unsupported_resource_type", identity
    return "identified", identity


def coverage_snapshot(paths, now, max_age):
    if not paths:
        return {"state": "not_provided"}
    statuses, scopes, unidentified = Counter(), {}, []
    scope_counts = dict.fromkeys(COVERAGE_SCOPE_STATES, 0)
    unidentified_counts = dict.fromkeys(COVERAGE_SCOPE_STATES, 0)
    fresh_active = total = duplicate = 0
    for path in paths:
        for row in export_rows(path, "coveredResources"):
            total += 1
            status = obj(row.get("scanStatus") or {}, "coverage.scanStatus")
            code = status.get("statusCode") or "UNKNOWN"
            if not isinstance(code, str):
                code = "UNKNOWN"
            statuses[code] += 1
            reason = coverage_text(status.get("reason")) or None
            last_scan = optional_time(row.get("lastScannedAt"), "coverage.lastScannedAt")
            stamp = ("unknown" if last_scan is None else "future" if last_scan > now
                     else "fresh" if fresh(last_scan, now, max_age) else "stale")
            fresh_active += code == "ACTIVE" and stamp == "fresh"
            if reason in COVERAGE_NOT_SCANNED:
                state = "conflicting_observations" if code == "ACTIVE" else "not_scanned_reported"
            elif code == "ACTIVE":
                # lastScannedAt is a check timestamp, not a guarantee the scan succeeded.
                state = f"{stamp}_active" if reason == "SUCCESSFUL" else "active_unverified"
            else:
                state = "inactive" if code == "INACTIVE" else "unknown_status"
            observation = {"state": state, "status_code": code, "status_reason": reason,
                           "last_scanned_at": last_scan.isoformat() if last_scan is not None else None,
                           "timestamp_state": stamp, "scan_mode": coverage_text(row.get("scanMode")) or None}
            identity_state, identity = coverage_identity(row)
            if identity_state != "identified":
                unidentified_counts[state] += 1
                unidentified.append({"identity_state": identity_state, "identity": identity, "observation": observation})
                continue
            variants = scopes.setdefault(tuple(identity.values()), (identity, {}))[1]
            observation_key = json.dumps(observation, sort_keys=True)
            duplicate += observation_key in variants
            variants[observation_key] = observation
    evidence = []
    for _, (identity, variants) in sorted(scopes.items()):
        observations = [variants[key] for key in sorted(variants)]
        claims = {(row["state"], row["status_code"], row["status_reason"]) for row in observations}
        state = observations[0]["state"] if len(claims) == 1 else "conflicting_observations"
        scope_counts[state] += 1
        evidence.append({"identity": identity, "state": state, "observations": observations})
    return {
        "state": "scan_rows_only",
        "reported_scan_rows": total,
        "by_status": dict(sorted(statuses.items())),
        "fresh_active_scan_rows": fresh_active,
        "percent_covered": None,
        "identified_scan_scopes": len(evidence),
        "unidentified_scan_rows": len(unidentified),
        "duplicate_scan_rows": duplicate,
        "scan_scope_counts": scope_counts,
        "unidentified_scan_row_counts": unidentified_counts,
        "scan_scope_evidence": evidence,
        "unidentified_scan_evidence": sorted(unidentified, key=lambda entry: json.dumps(entry, sort_keys=True)),
    }
