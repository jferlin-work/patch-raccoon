"""Validate an ordered, local capture of native Inspector ListFindings pages."""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from .inputs import ACCOUNT_ID, MAX_JSON_BYTES, InputError, obj, reject_nonfinite, rows, string, time, unique_keys

FORMAT = "patch-raccoon/inspector-pages/v1"
HASH = re.compile(r"[0-9a-f]{64}")
MAX_CAPTURE_BYTES = 1024 * 1024 * 1024
MAX_CAPTURE_PAGES = 10_000
MAX_CAPTURE_ROWS = 150_000
MAX_NATIVE_PAGE_ROWS = 100


class CaptureLimitError(InputError):
    """A scoped replay exceeded a configured processing budget."""


@dataclass(slots=True)
class CaptureBudget:
    """Limits shared by an offline replay of one or more authorized captures."""
    bytes_left: int
    pages_left: int
    rows_left: int

    def page(self):
        if self.pages_left < 1:
            raise CaptureLimitError("capture page budget exhausted")
        self.pages_left -= 1

    def batch(self, findings):
        if not isinstance(findings, list):
            raise InputError("capture findings must be an array")
        if len(findings) > self.rows_left:
            raise CaptureLimitError("capture finding row budget exhausted")
        self.rows_left -= len(findings)


def capture_json(path, checksum=None, *, budget=None):
    # Hash and parse the same bytes. On POSIX, refuse links and avoid blocking on a FIFO.
    if path.is_symlink() or not path.is_file():
        raise InputError(f"capture requires a regular file: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    limit = min(MAX_JSON_BYTES, budget.bytes_left) if budget is not None else MAX_JSON_BYTES
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_JSON_BYTES:
            raise InputError(f"invalid capture file type or size: {path.name}")
        if info.st_size > limit:
            raise CaptureLimitError("capture byte budget exhausted")
        raw = stream.read(limit + 1)
    if budget is not None:
        if len(raw) > budget.bytes_left:
            budget.bytes_left = 0
            raise CaptureLimitError("capture byte budget exhausted")
        budget.bytes_left -= len(raw)
    if len(raw) > MAX_JSON_BYTES:
        raise InputError(f"capture file exceeds size limit: {path.name}")
    if checksum is not None and sha256(raw).hexdigest() != checksum:
        raise InputError(f"capture page checksum mismatch: {path.name}")
    try:
        text = raw.decode("utf-8-sig")
        del raw
        return obj(json.loads(text, object_pairs_hook=unique_keys,
                              parse_constant=reject_nonfinite), path.name)
    except (ValueError, RecursionError) as exc:
        raise InputError(f"invalid JSON in capture: {path.name}") from exc


@dataclass(frozen=True, slots=True)
class Capture:
    directory: Path
    expect_total: int | None = None

    def __post_init__(self):
        try:
            object.__setattr__(self, "directory", Path(self.directory))
        except TypeError as exc:
            raise InputError("Capture.directory requires a local path") from exc
        if self.expect_total is not None and (type(self.expect_total) is not int or self.expect_total < 0):
            raise InputError("Capture.expect_total requires a nonnegative integer")

    def pages(self, timing=None, snapshot=None, *, manifest_sha256=None, check_manifest=None, budget=None):
        """Yield verified (path, findings) pairs. Exhaust the iterator before publishing."""
        if budget is None:
            budget = CaptureBudget(MAX_CAPTURE_BYTES, MAX_CAPTURE_PAGES, MAX_CAPTURE_ROWS)
        if self.directory.is_symlink() or not self.directory.is_dir():
            raise InputError("findings directory must be a local directory")
        manifest = capture_json(self.directory / "manifest.json", manifest_sha256, budget=budget)
        if manifest.get("format") != FORMAT:
            raise InputError("unsupported Inspector capture manifest format")
        if check_manifest is not None:
            check_manifest(manifest)
        expected = self.expect_total
        if "expectedTotal" in manifest:
            declared = manifest["expectedTotal"]
            if type(declared) is not int or declared < 0:
                raise InputError("capture.expectedTotal must be a nonnegative integer")
            if expected is not None and expected != declared:
                raise InputError("capture.expectedTotal disagrees with --expect-total")
            expected = declared
        region = string(manifest.get("region"), "capture.region")
        filters = obj(manifest.get("filterCriteria"), "capture.filterCriteria")
        account_rules = list(rows(filters.get("awsAccountId", []), "capture.filterCriteria.awsAccountId"))
        allowed_accounts = None
        if account_rules and all(rule.get("comparison") == "EQUALS" for rule in account_rules):
            allowed_accounts = {string(rule.get("value"), "capture account filter") for rule in account_rules}
        start = time(manifest.get("startedAt"), "capture.startedAt")
        completed = time(manifest.get("completedAt"), "capture.completedAt")
        if completed < start:
            raise InputError("capture completed before it started")
        entries = manifest.get("pages")
        if not isinstance(entries, list) or not entries:
            raise InputError("capture needs at least one page, including for an empty result")
        if len(entries) > budget.pages_left or (expected is not None and expected > budget.rows_left):
            raise CaptureLimitError("capture exceeds the remaining page or row budget")

        finding_arns = {}
        tokens = set()
        request_hash = None
        for index, entry in enumerate(rows(entries, "capture.pages"), 1):
            name = f"page-{index:06d}.json"
            if entry.get("file") != name:
                raise InputError(f"capture page sequence must include {name}")
            if "requestTokenSha256" not in entry or entry["requestTokenSha256"] != request_hash:
                raise InputError(f"capture request token chain mismatch at {name}")
            checksum = entry.get("sha256")
            if not isinstance(checksum, str) or not HASH.fullmatch(checksum):
                raise InputError(f"capture requires a SHA-256 checksum for {name}")
            path = self.directory / name
            budget.page()
            page = capture_json(path, checksum, budget=budget)
            if "NextToken" in page:
                raise InputError("capture pages must use native ListFindings nextToken")
            token = page.get("nextToken")
            if token is not None and (not isinstance(token, str) or not token.strip()):
                raise InputError(f"invalid continuation token in {name}")
            if (token is None) != (index == len(entries)):
                raise InputError(f"capture terminal page mismatch at {name}")
            if token is not None:
                request_hash = sha256(token.encode("utf-8")).hexdigest()
                if request_hash in tokens:
                    raise InputError(f"capture repeated a continuation token at {name}")
                tokens.add(request_hash)
            findings = page.get("findings")
            if not isinstance(findings, list):
                raise InputError("capture findings must be an array")
            if len(findings) > MAX_NATIVE_PAGE_ROWS:
                raise InputError("capture exceeds the native 100-row page size")
            budget.batch(findings)
            for finding in rows(findings, name):
                arn = string(finding.get("findingArn"), "capture.findingArn")
                parts = arn.split(":", 5)
                if (len(parts) != 6 or parts[0] != "arn" or parts[2] != "inspector2"
                        or parts[3] != region or not parts[5].startswith("finding/")):
                    raise InputError(f"finding ARN outside capture region or service in {name}")
                account = parts[4]
                if not ACCOUNT_ID.fullmatch(account) or finding.get("awsAccountId", account) != account:
                    raise InputError(f"finding account disagrees with its ARN in {name}")
                if allowed_accounts is not None and account not in allowed_accounts:
                    raise InputError(f"finding outside capture account filter in {name}")
                if arn in finding_arns:
                    raise InputError(f"duplicate finding ARN in capture at {name}")
                finding_arns[arn] = finding.get("status")
                if expected is not None and len(finding_arns) > expected:
                    raise InputError("capture exceeded its independent expected total")
            yield path, findings
        if expected is not None and len(finding_arns) != expected:
            raise InputError(f"distinct finding count {len(finding_arns)} differs from expected {expected}")
        if snapshot is not None:
            snapshot.update(
                region=region, filter_criteria=filters, started_at=start.isoformat(),
                completed_at=completed.isoformat(), expected_total=expected,
                findings={arn: {"status": status, "priority": None, "reason": None}
                          for arn, status in finding_arns.items()},
            )
        if timing is not None:
            timing.completed = completed
