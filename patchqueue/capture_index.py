"""Bounded verification receipts for an explicit set of local Inspector captures."""

from collections import Counter
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
import re

from .adapters import SEVERITIES
from .inputs import AWS_ARN, AWS_REGION, InputError, coverage_partition, obj, time
from .pages import HASH, Capture, CaptureBudget, CaptureLimitError, capture_json

FORMAT = "patch-raccoon/inspector-capture-index/v1"
REPORT_FORMAT = "patch-raccoon/inspector-capture-index-report/v1"
MAX_SCOPES = 64
MAX_INDEX_BYTES = 256 * 1024
MAX_PAGES = 10_000
MAX_ROWS = 150_000
MAX_CAPTURE_BYTES = 1024 * 1024 * 1024
ACCOUNT = re.compile(r"[0-9]{12}")
DIRECTORY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}")


class _ScopeMismatch(InputError):
    pass


class _CaptureTimeMismatch(InputError):
    pass


@dataclass(frozen=True)
class Scope:
    account: str
    region: str
    state: str
    directory: str | None = None
    manifest_sha256: str | None = None
    expected_total: int | None = None
    counted_at: datetime | None = None


def _matches(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value)


def _read_index(path):
    index = capture_json(path, budget=CaptureBudget(MAX_INDEX_BYTES, 0, 0))
    if set(index) != {"format", "scopes"} or index["format"] != FORMAT:
        raise InputError("unsupported capture index format")
    entries = index["scopes"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SCOPES:
        raise InputError(f"capture index requires 1 to {MAX_SCOPES} explicit scopes")
    scopes = []
    identities, directories = set(), set()
    basic = {"account", "region", "state"}
    for row in entries:
        obj(row, "capture index scope")
        account, region, state = (row.get(key) for key in ("account", "region", "state"))
        if not _matches(account, ACCOUNT) or not _matches(region, AWS_REGION):
            raise InputError("capture index needs a 12-digit account and valid region for each scope")
        identity = account, region
        if identity in identities:
            raise InputError("capture index repeats an account and region")
        identities.add(identity)
        if state in ("failed", "unavailable") and set(row) == basic:
            scopes.append(Scope(*identity, state))
            continue
        if state != "capture" or set(row) != basic | {"directory", "manifestSha256", "expectedTotal", "countedAt"}:
            raise InputError("invalid capture index scope fields")
        path, checksum, total, counted = (row[key] for key in ("directory", "manifestSha256", "expectedTotal", "countedAt"))
        if not _matches(path, DIRECTORY) or not _matches(checksum, HASH):
            raise InputError("capture index needs a child directory name and SHA-256 manifest digest")
        # Even on case-insensitive filesystems, one directory belongs to one scope.
        if path.lower() in directories:
            raise InputError("capture index repeats a capture directory")
        directories.add(path.lower())
        if type(total) is not int or total < 0:
            raise InputError("capture index expects an independent nonnegative finding count")
        if not isinstance(counted, str):
            raise InputError("capture index count time requires an ISO timestamp with offset")
        scopes.append(Scope(*identity, state, path, checksum, total, time(counted, "capture index count time")))
    return scopes


def _filters(account):
    return {key: [{"comparison": "EQUALS", "value": value}] for key, value in (
        ("awsAccountId", account), ("findingStatus", "ACTIVE"), ("findingType", "PACKAGE_VULNERABILITY"),
    )}


def _verify_scope(scope, root, as_of, cutoff, budget, project_scope):
    result = {"account": scope.account, "region": scope.region}
    if scope.state != "capture":
        return dict(result, status=scope.state, reason="reported_" + scope.state)

    timing = {}

    def check_manifest(manifest):
        if manifest.get("region") != scope.region or manifest.get("filterCriteria") != _filters(scope.account):
            raise _ScopeMismatch("capture scope disagrees with the index")
        expected = manifest.get("expectedTotal")
        if type(expected) is not int or expected != scope.expected_total:
            raise _ScopeMismatch("capture independent count disagrees with the index")
        start = time(manifest.get("startedAt"), "capture.startedAt")
        end = time(manifest.get("completedAt"), "capture.completedAt")
        if not cutoff <= scope.counted_at <= start <= end <= as_of:
            raise _CaptureTimeMismatch("capture or independent count is outside the evaluation window")
        timing.update(started_at=start.isoformat(), completed_at=end.isoformat())

    counts = Counter()
    partition = coverage_partition(scope.region)
    exhausted = False

    def verified_rows():
        nonlocal exhausted
        # Rows are provisional until the native reader verifies its terminal page and total.
        capture = Capture(root / scope.directory, expect_total=scope.expected_total)
        for _, findings in capture.pages(manifest_sha256=scope.manifest_sha256,
                                         check_manifest=check_manifest, budget=budget):
            for row in findings:
                arn = AWS_ARN.fullmatch(row["findingArn"])
                # The page reader binds account and region. Also refuse contradictory
                # partitions and missing finding IDs before counting or projecting.
                if (not arn or arn[1] != partition or not arn[5].removeprefix("finding/").strip() or
                        row.get("awsAccountId") != scope.account or
                        row.get("status") != "ACTIVE" or row.get("type") != "PACKAGE_VULNERABILITY"):
                    raise _ScopeMismatch("finding disagrees with the verified Inspector scope")
                severity = row.get("severity")
                if not isinstance(severity, str) or severity not in SEVERITIES:
                    raise InputError("capture has an invalid Inspector severity")
                counts[severity] += 1
                yield row
        exhausted = True

    try:
        with closing(verified_rows()) as rows:
            if project_scope is None:
                for _ in rows:
                    pass
            else:
                projection = project_scope(scope.account, scope.region, rows)
                if not exhausted:
                    raise ValueError("capture index projector must exhaust its finding iterator")
    except _ScopeMismatch:
        reason = "scope_mismatch"
    except _CaptureTimeMismatch:
        reason = "capture_or_count_outside_window"
    except CaptureLimitError:
        reason = "replay_budget_exceeded"
    except (InputError, OSError, UnicodeError):
        reason = "capture_unverified"
    else:
        complete = dict(result, status="complete", reason=None, manifest_sha256=scope.manifest_sha256,
                        expected_total=scope.expected_total, counted_at=scope.counted_at.isoformat(), **timing,
                        findings=sum(counts.values()), severity_counts={key: counts[key] for key in sorted(SEVERITIES)})
        if project_scope is not None:
            complete["projection"] = projection
        return complete
    return dict(result, status="failed", reason=reason)


def verify_index(index_path, *, as_of, max_age_hours=48, project_scope=None):
    """Verify explicit local scopes. A partial result never has a complete total.

    A trusted project_scope(account, region, rows) function must consume the
    iterator and return a private, compact JSON-compatible projection without
    writing output or retaining source rows. Its value is credited only after
    successful end-to-end verification of that scope.
    """
    if not isinstance(as_of, datetime) or as_of.utcoffset() is None:
        raise InputError("capture index requires a timezone-aware as_of")
    if type(max_age_hours) is not int or max_age_hours < 1:
        raise InputError("capture index requires positive max_age_hours")
    try:
        as_of = as_of.astimezone(UTC)
        cutoff = as_of - timedelta(hours=max_age_hours)
    except OverflowError as exc:
        raise InputError("capture index freshness window is out of range") from exc
    path = Path(index_path)
    requested = _read_index(path)
    budget = CaptureBudget(MAX_CAPTURE_BYTES, MAX_PAGES, MAX_ROWS)
    scopes = [_verify_scope(scope, path.parent, as_of, cutoff, budget, project_scope) for scope in requested]
    statuses = Counter(scope["status"] for scope in scopes)
    complete = statuses["complete"] == len(requested)
    verified_findings = sum(scope.get("findings", 0) for scope in scopes)
    return {
        "format": REPORT_FORMAT, "as_of": as_of.isoformat(), "max_age_hours": max_age_hours,
        "all_requested_scopes_complete": complete, "verified_findings": verified_findings,
        "complete_total": verified_findings if complete else None,
        "scope_counts": {"requested": len(scopes), **{state: statuses[state] for state in (
            "complete", "failed", "unavailable",
        )}},
        "scopes": scopes,
    }
