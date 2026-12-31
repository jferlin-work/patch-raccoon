"""Opt-in local observation ledger for exact-identity finding age without scanner timestamps."""

import argparse
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import stat
import sys
from tempfile import NamedTemporaryFile

from .adapters import GCP_SOURCE, UNKNOWN_VALUE, Record, gcp_claim_manager, read_records, stable_key
from .inputs import (
    MAX_JSON_BYTES, InputError, obj, optional_time, reject_nonfinite, time, unique_keys, validate_output_parent,
)
from .pages import Capture

OBSERVATION_HISTORY_SCHEMA = "patch-raccoon/observation-history/v1"
SCOPE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", re.ASCII)
KEY_PATTERN = re.compile(r"[0-9a-f]{64}", re.ASCII)
MAX_HISTORY_ENTRIES = 250_000
_TOP_LEVEL_KEYS = frozenset({"schema", "scope", "capture_count", "last_recorded_at", "entries"})
_ENTRY_KEYS = frozenset({
    "first_recorded_at", "last_recorded_at", "observation_count",
    "scanner", "asset", "advisory", "package",
})


def validate_scope(value: object, label: str = "observation_scope") -> str:
    if not isinstance(value, str) or not SCOPE_PATTERN.fullmatch(value):
        raise InputError(f"{label}: expected 1-128 ASCII letters, digits, ., _, :, /, or -")
    return value


def _require_aware_utc(value: object, label: str = "recorded_at") -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise InputError(f"{label} requires a timezone-aware datetime")
    try:
        return value.astimezone(UTC)
    except OverflowError as exc:
        raise InputError(f"{label} is outside the supported range") from exc


def observation_key(record: Record) -> str | None:
    """Return a stable exact-identity key, or None for unbound/incomplete findings."""
    if not record.identity_exact:
        return None
    pkg = record.package
    for value in (record.advisory, pkg.name, pkg.version):
        if not value or not value.strip() or value.strip().lower() in UNKNOWN_VALUE:
            return None
    manager_key = gcp_claim_manager(pkg.manager) if record.source == GCP_SOURCE else pkg.manager
    return stable_key([
        record.source, record.asset.account, record.asset.region, record.asset.kind, record.asset.id,
        record.advisory, pkg.name, pkg.version, manager_key, pkg.arch, pkg.path,
        pkg.affected_cpe, pkg.epoch, pkg.release,
    ])


def _require_owner_only(info: os.stat_result, path: Path) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"{path}: observation history must be a regular file")
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and (info.st_uid != geteuid() or (info.st_mode & 0o077)):
        raise InputError(f"{path}: observation history must be owned by you with owner-only (0600) permissions")


def _read_history_json(path: Path) -> dict[str, object]:
    """Open without following symlinks and verify owner-only permissions on the opened fd."""
    if path.parent.is_symlink():
        raise InputError(f"{path}: observation history parent directory must not be a symbolic link")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if isinstance(exc, FileNotFoundError):
            raise
        if path.is_symlink():
            raise InputError(f"{path}: observation history must not be a symbolic link") from exc
        raise InputError(f"{path}: {exc}") from exc
    stream = os.fdopen(fd, "rb")
    try:
        info = os.fstat(stream.fileno())
        _require_owner_only(info, path)
        if info.st_size > MAX_JSON_BYTES:
            raise InputError(f"{path}: observation history exceeds {MAX_JSON_BYTES} bytes")
        raw = stream.read(MAX_JSON_BYTES + 1)
    finally:
        stream.close()
    if len(raw) > MAX_JSON_BYTES:
        raise InputError(f"{path}: observation history exceeds {MAX_JSON_BYTES} bytes")
    try:
        parsed = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=unique_keys,
            parse_constant=reject_nonfinite,
        )
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InputError(f"{path}: {exc}") from exc
    return obj(parsed, str(path))


@contextmanager
def _history_lock(target: Path):
    """Serialize writers on POSIX without removing the lock file while held."""
    if sys.platform == "win32":
        yield
        return
    import fcntl

    lock_path = target.parent / f".{target.name}.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if lock_path.is_symlink():
            raise InputError(f"{lock_path}: observation history lock must not be a symbolic link") from exc
        raise InputError(f"{lock_path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        _require_owner_only(info, lock_path)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise InputError(f"{target}: observation history is locked by another writer") from exc
        yield
    finally:
        os.close(fd)


@dataclass(frozen=True, slots=True)
class ObservationHistory:
    scope: str
    capture_count: int
    last_recorded_at: datetime | None
    first_by_key: dict[str, datetime]

    @classmethod
    def _load_document(cls, path: Path, expected_scope: str) -> tuple["ObservationHistory", dict[str, object]]:
        expected = validate_scope(expected_scope)
        data = _read_history_json(path)
        if set(data) != _TOP_LEVEL_KEYS or data.get("schema") != OBSERVATION_HISTORY_SCHEMA:
            raise InputError(f"{path}: unsupported observation history schema or fields")
        scope = validate_scope(data.get("scope"), "history.scope")
        if scope != expected:
            raise InputError(f"observation history scope {scope!r} does not match requested scope {expected!r}")
        capture_count = data.get("capture_count")
        if not isinstance(capture_count, int) or isinstance(capture_count, bool) or capture_count < 0:
            raise InputError("history.capture_count: expected a nonnegative integer")
        last_recorded = optional_time(data.get("last_recorded_at"), "history.last_recorded_at")
        raw_entries = obj(data.get("entries"), "history.entries")
        if len(raw_entries) > MAX_HISTORY_ENTRIES:
            raise InputError(f"history.entries exceeds {MAX_HISTORY_ENTRIES} entries")
        if capture_count == 0:
            if last_recorded is not None or raw_entries:
                raise InputError("history.capture_count=0 requires empty entries and null last_recorded_at")
        elif last_recorded is None:
            raise InputError("history.capture_count >= 1 requires last_recorded_at")
        first_by_key: dict[str, datetime] = {}
        validated_entries: dict[str, object] = {}
        for key, raw_entry in raw_entries.items():
            if not isinstance(key, str) or not KEY_PATTERN.fullmatch(key):
                raise InputError("history.entries: expected 64-char lowercase hex keys")
            entry = obj(raw_entry, "history.entry")
            if not set(entry) <= _ENTRY_KEYS:
                raise InputError("history.entry: unsupported entry fields")
            first_ts = time(entry.get("first_recorded_at"), "entry.first_recorded_at")
            last_ts = time(entry.get("last_recorded_at"), "entry.last_recorded_at")
            count = entry.get("observation_count")
            if not isinstance(count, int) or isinstance(count, bool) or count < 1 or count > capture_count:
                raise InputError("entry.observation_count: expected an integer from 1 to capture_count")
            if first_ts > last_ts or (last_recorded is not None and last_ts > last_recorded):
                raise InputError("history.entry timestamps are inconsistent with history.last_recorded_at")
            first_by_key[key] = first_ts
            validated_entries[key] = dict(entry)
        return cls(scope, capture_count, last_recorded, first_by_key), validated_entries

    @classmethod
    def load(cls, path: Path, expected_scope: str) -> "ObservationHistory":
        history, _ = cls._load_document(path, expected_scope)
        return history

    def first_recorded_at(self, record: Record) -> datetime | None:
        key = observation_key(record)
        return self.first_by_key.get(key) if key is not None else None


def _entry_metadata(record: Record) -> dict[str, object]:
    pkg = record.package
    return {
        "scanner": record.source,
        "asset": record.asset.to_dict(),
        "advisory": record.advisory,
        "package": {
            "name": pkg.name,
            "version": pkg.version,
            "manager": pkg.manager,
            "arch": pkg.arch,
            "path": pkg.path,
            "affected_cpe": pkg.affected_cpe,
            "epoch": pkg.epoch,
            "release": pkg.release,
        },
    }


def _atomic_write_json(target: Path, document: dict[str, object]) -> None:
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise InputError(f"observation history must be a regular file path: {target}")
    payload = (json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    if len(payload) > MAX_JSON_BYTES:
        raise InputError(
            f"observation history would exceed {MAX_JSON_BYTES} bytes; narrow the scope before recording"
        )
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="wb", dir=target.parent, prefix=f".{target.name}.", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            fchmod = getattr(os, "fchmod", None)
            if fchmod is not None:
                fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if target.is_symlink():
            raise InputError(f"observation history must not be a symbolic link: {target}")
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _normalize_inputs(
    findings: str | os.PathLike[str] | Sequence[str | os.PathLike[str]] | Capture,
    target: Path,
) -> Capture | list[Path]:
    if isinstance(findings, Capture):
        if target.resolve().is_relative_to(findings.directory.resolve()):
            raise InputError("observation history path must be outside the findings capture directory")
        return findings
    if isinstance(findings, (str, os.PathLike)):
        input_paths = [Path(findings)]
    elif isinstance(findings, Sequence) and not isinstance(findings, (bytes, bytearray, memoryview)):
        try:
            input_paths = [Path(item) for item in findings]
        except TypeError as exc:
            raise InputError("findings requires local paths") from exc
    else:
        raise InputError("findings requires a path, sequence of paths, or Capture")
    if not input_paths:
        raise InputError("at least one finding input is required")
    if target.resolve() in {p.resolve() for p in input_paths}:
        raise InputError("observation history path cannot match a finding input file")
    return input_paths


def record_observations(
    findings: str | os.PathLike[str] | Sequence[str | os.PathLike[str]] | Capture, *,
    history_path: str | os.PathLike[str],
    scope: str,
    recorded_at: datetime,
    max_runtime_age_hours: int = 48,
) -> dict[str, object]:
    """Explicitly record exact finding observations at recorded_at into a private 0600 ledger."""
    validated_scope = validate_scope(scope)
    now = _require_aware_utc(recorded_at, "recorded_at")
    if not isinstance(max_runtime_age_hours, int) or isinstance(max_runtime_age_hours, bool) or max_runtime_age_hours < 1:
        raise InputError("max_runtime_age_hours requires a positive integer")
    target = Path(history_path)
    if target.is_symlink() or target.parent.is_symlink():
        raise InputError("observation history path and parent directory must not be symbolic links")
    if not target.parent.is_dir():
        raise InputError(f"observation history directory does not exist: {target.parent}")
    validate_output_parent(target)
    try:
        target_info = os.lstat(target)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise InputError(f"{target}: {exc}") from exc
    else:
        if stat.S_ISLNK(target_info.st_mode):
            raise InputError("observation history path and parent directory must not be symbolic links")
        _require_owner_only(target_info, target)

    resolved_inputs = _normalize_inputs(findings, target)
    records, _, _ = read_records(resolved_inputs, now, max_runtime_age_hours)
    with _history_lock(target):
        try:
            existing, raw_entries = ObservationHistory._load_document(target, validated_scope)
        except FileNotFoundError:
            if target.is_symlink():
                raise InputError(f"{target}: observation history must not be a symbolic link") from None
            existing = ObservationHistory(validated_scope, 0, None, {})
            raw_entries = {}
        if existing.last_recorded_at is not None and now < existing.last_recorded_at:
            raise InputError("recorded_at precedes the observation history's last_recorded_at; backdating is refused")
        existing_keys = set(raw_entries)
        seen_keys: set[str] = set()
        eligible_refs: set[str] = set()
        ineligible_refs: set[str] = set()
        new_entries = 0
        retained_entries = 0
        now_iso = now.isoformat()

        for record in records:
            key = observation_key(record)
            if key is None:
                ineligible_refs.add(record.ref)
                continue
            eligible_refs.add(record.ref)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            if key not in raw_entries:
                raw_entries[key] = {
                    "first_recorded_at": now_iso,
                    "last_recorded_at": now_iso,
                    "observation_count": 1,
                    **_entry_metadata(record),
                }
                new_entries += 1
            else:
                entry = obj(raw_entries[key], "history.entry")
                last_seen = time(entry.get("last_recorded_at"), "entry.last_recorded_at")
                if now > last_seen:
                    count = entry["observation_count"]
                    raw_entries[key] = {**entry, "last_recorded_at": now_iso, "observation_count": count + 1}
                retained_entries += 1

        if len(raw_entries) > MAX_HISTORY_ENTRIES:
            raise InputError(f"observation history would exceed {MAX_HISTORY_ENTRIES} entries")

        capture_count = max(1, existing.capture_count) if existing.last_recorded_at == now else existing.capture_count + 1
        document: dict[str, object] = {
            "schema": OBSERVATION_HISTORY_SCHEMA,
            "scope": validated_scope,
            "capture_count": capture_count,
            "last_recorded_at": now_iso,
            "entries": {key: raw_entries[key] for key in sorted(raw_entries)},
        }
        _atomic_write_json(target, document)
    return {
        "schema": OBSERVATION_HISTORY_SCHEMA,
        "scope": validated_scope,
        "recorded_at": now_iso,
        "capture_count": capture_count,
        "eligible_findings_observed": len(eligible_refs),
        "ineligible_findings_skipped": len(ineligible_refs - eligible_refs),
        "new_entries": new_entries,
        "retained_entries": retained_entries,
        "unseen_retained_entries": len(existing_keys - seen_keys),
        "total_entries": len(raw_entries),
    }


def _safe_error(value: object) -> str:
    text = str(value)
    if len(text) > 512:
        text = text[:252] + " ... " + text[-252:]
    if text.isascii() and text.isprintable() and '"' not in text and "\\" not in text:
        return text
    return json.dumps(text, ensure_ascii=True)[1:-1]


class _ObserveParser(argparse.ArgumentParser):
    def error(self, message: str):
        super().error(_safe_error(message))


def main(argv: Sequence[str] | None = None, *, prog: str | None = None) -> int:
    resolved_prog = prog or "patch-raccoon observe"
    parser = _ObserveParser(
        prog=resolved_prog,
        description="Record exact finding observations into a private local age ledger.",
        allow_abbrev=False,
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--findings", type=Path, action="append",
                        help="Inspector v2, Trivy v2 JSON, or Patch Raccoon v1; repeatable")
    source.add_argument("--findings-dir", type=Path, help="verified local Inspector page capture directory")
    parser.add_argument("--history", type=Path, required=True, help="private local observation history JSON path")
    parser.add_argument("--scope", required=True, help="operator-declared scope label pinned in the ledger")
    parser.add_argument("--as-of", required=True, help="explicit ISO timestamp with offset for this observation")
    args = parser.parse_args(argv)
    try:
        findings: Capture | list[Path] = Capture(args.findings_dir) if args.findings_dir else list(args.findings)
        receipt = record_observations(
            findings, history_path=args.history, scope=args.scope, recorded_at=time(args.as_of, "--as-of"),
        )
    except (InputError, OSError, ValueError, RuntimeError) as exc:
        print(f"{resolved_prog}: {_safe_error(exc)}", file=sys.stderr)
        return 2
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
