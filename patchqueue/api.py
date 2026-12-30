"""Supported file-based interface to the offline diagnostic engine."""

from collections.abc import Sequence
import csv
from datetime import UTC, datetime
from os import PathLike
from pathlib import Path

from .inputs import InputError
from .pages import Capture
from .triage import Policy, run

PathInput = str | PathLike[str]


def _path(value, label):
    try:
        return Path(value)
    except TypeError as exc:
        raise InputError(f"{label} requires a local path") from exc


def _paths(value, label):
    if isinstance(value, (str, PathLike)):
        return [_path(value, label)]
    if not isinstance(value, Sequence) or isinstance(value, (bytes, bytearray)):
        raise InputError(f"{label} requires a path or an ordered sequence of paths")
    return [_path(item, label) for item in value]


def diagnose(
    findings: PathInput | Sequence[PathInput] | Capture, *,
    policy: Policy | None = None,
    workloads: PathInput | None = None,
    kev: PathInput | None = None,
    epss: PathInput | None = None,
    coverage: PathInput | Sequence[PathInput] = (),
    digest_map: PathInput | None = None,
    base_lineage: PathInput | None = None,
    package_graph: PathInput | None = None,
    retirement_scope: PathInput | None = None,
    ecr_image_evidence: PathInput | None = None,
    previous: PathInput | None = None,
    expected_finding_drop: int | None = None,
    suppression_review: PathInput | None = None,
    observation_history: PathInput | None = None,
    observation_scope: str | None = None,
    expect_total: int | None = None,
    max_finding_age_hours: int | None = None,
) -> dict:
    """Read local inputs and return the private, JSON-compatible diagnostic report."""
    if policy is None:
        policy = Policy(datetime.now(UTC))
    elif not isinstance(policy, Policy):
        raise InputError("policy requires a Policy instance")
    if expect_total is not None and (type(expect_total) is not int or expect_total < 0):
        raise InputError("expect_total requires a nonnegative integer")
    if expected_finding_drop is not None and (
        type(expected_finding_drop) is not int or expected_finding_drop < 0
        or previous is None or not isinstance(findings, Capture)
    ):
        raise InputError("expected_finding_drop requires a nonnegative integer, a verified capture and previous")
    if max_finding_age_hours is not None and (type(max_finding_age_hours) is not int or max_finding_age_hours < 1):
        raise InputError("max_finding_age_hours requires a positive integer")
    if workloads is None and (digest_map is not None or retirement_scope is not None):
        raise InputError("digest_map and retirement_scope require a workload inventory")
    if (observation_history is None) != (observation_scope is None):
        raise InputError("observation_history and observation_scope must be supplied together")

    if isinstance(findings, Capture):
        if expect_total is not None:
            if findings.expect_total is not None and expect_total != findings.expect_total:
                raise InputError("expect_total disagrees with Capture.expect_total")
            findings = Capture(findings.directory, expect_total)
    else:
        findings = _paths(findings, "findings")
        if not findings:
            raise InputError("at least one finding input is required")
    inputs = {key: _path(value, key) if value is not None else None for key, value in (
        ("workloads", workloads), ("kev_path", kev), ("epss_path", epss), ("digest_map", digest_map),
        ("base_lineage", base_lineage), ("package_graph", package_graph), ("retirement_scope", retirement_scope), ("previous", previous),
        ("ecr_image_evidence", ecr_image_evidence),
        ("suppression_review_path", suppression_review),
        ("observation_history", observation_history),
    )}
    try:
        report = run(findings=findings, coverage=_paths(coverage, "coverage"), policy=policy, **inputs,
                     observation_scope=observation_scope,
                     max_finding_age_hours=max_finding_age_hours)
    except (OSError, EOFError, UnicodeError, csv.Error) as exc:
        raise InputError(str(exc)) from exc
    if expected_finding_drop is not None:
        action_delta = report["delta"]["actions"]
        observed = action_delta["observed_net_active_finding_drop"]
        if observed is None:
            raise InputError("expected_finding_drop requires equivalent capture filters that include ACTIVE findings")
        action_delta["expected_finding_drop"] = expected_finding_drop
        action_delta["observed_minus_expected"] = observed - expected_finding_drop
    if expect_total is not None and not isinstance(findings, Capture):
        if set(report["sources"]["finding_files"]) != {"inspector"}:
            raise InputError("expect_total requires Inspector findings only")
        diagnostics = report["diagnostics"]
        distinct = diagnostics.get("input_findings", 0) - diagnostics.get("duplicate_finding_rows", 0)
        if distinct != expect_total:
            raise InputError(f"distinct finding count {distinct} differs from expected {expect_total}")
    return report
