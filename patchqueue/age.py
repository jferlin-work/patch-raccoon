"""Finding age uses the scanner's first observation and elapsed 24-hour days."""

from datetime import timedelta

from .adapters import SEVERITIES
from .inputs import InputError


def parse_sla(raw):
    if raw is None:
        return None
    days = {}
    for clause in raw.split(","):
        severity, _, limit = clause.partition("=")
        severity = severity.strip().upper()
        limit = limit.strip()
        if severity not in SEVERITIES or not limit.isascii() or not limit.isdecimal():
            raise InputError("--sla expects severity=nonnegative_days, for example critical=15,high=30")
        if severity in days:
            raise InputError("--sla contains a duplicate severity")
        days[severity] = int(limit)
    return days


def validate_sla(days):
    if days is not None and (not isinstance(days, dict) or not days or any(
        severity not in SEVERITIES or type(limit) is not int or not 0 <= limit <= timedelta.max.days
        for severity, limit in days.items()
    )):
        raise InputError("sla_days must map supported uppercase severities to valid nonnegative day limits")


def finding_age(record, as_of, sla_days, history=None):
    scanner_first = record.first_observed_at
    limit = sla_days.get(record.severity) if sla_days else None
    if history is None:
        elapsed = as_of - scanner_first if scanner_first is not None and scanner_first <= as_of else None
        return {
            "first_observed_at": scanner_first.isoformat() if scanner_first is not None else None,
            "age_days": elapsed.days if elapsed is not None else None,
            "sla_days": limit,
            "sla_overdue": elapsed > timedelta(days=limit) if elapsed is not None and limit is not None else None,
        }
    local_first = history.first_recorded_at(record)
    if scanner_first is not None:
        # Scanner first-observed takes strict precedence; never mask a future scanner clock.
        elapsed = as_of - scanner_first if scanner_first <= as_of else None
        age_source = "scanner" if elapsed is not None else None
    else:
        elapsed = as_of - local_first if local_first is not None and local_first <= as_of else None
        age_source = "local_history" if elapsed is not None else None
    return {
        "first_observed_at": scanner_first.isoformat() if scanner_first is not None else None,
        "local_first_observed_at": local_first.isoformat() if local_first is not None else None,
        "age_source": age_source,
        "age_days": elapsed.days if elapsed is not None else None,
        "sla_days": limit,
        "sla_overdue": elapsed > timedelta(days=limit) if elapsed is not None and limit is not None else None,
    }


def age_summary(ages, sla_enabled, *, include_sources=False):
    """Summarize a collection with one observation per distinct ranked finding."""
    rows_list = list(ages)
    known = unknown = applicable = unknown_sla_age = overdue = 0
    oldest = None
    has_sources = include_sources
    by_source = {
        "scanner": {"known_age_findings": 0, "oldest_age_days": None, "applicable_findings": 0, "overdue_findings": 0},
        "local_history": {"known_age_findings": 0, "oldest_age_days": None, "applicable_findings": 0, "overdue_findings": 0},
    }
    for row in rows_list:
        age = row["age_days"]
        source = row.get("age_source")
        if "age_source" in row:
            has_sources = True
        if age is None:
            unknown += 1
        else:
            known += 1
            oldest = age if oldest is None else max(oldest, age)
            if source in by_source:
                bucket = by_source[source]
                bucket["known_age_findings"] += 1
                prev = bucket["oldest_age_days"]
                bucket["oldest_age_days"] = age if prev is None else max(prev, age)
        if row["sla_days"] is not None:
            applicable += 1
            unknown_sla_age += age is None
            overdue += row["sla_overdue"] is True
            if source in by_source:
                bucket = by_source[source]
                bucket["applicable_findings"] += 1
                bucket["overdue_findings"] += row["sla_overdue"] is True
    result = {"oldest_age_days": oldest, "known_age_findings": known, "unknown_age_findings": unknown}
    if sla_enabled:
        result["sla"] = {"applicable_findings": applicable, "unknown_age_findings": unknown_sla_age,
                         "overdue_findings": overdue}
    if has_sources:
        summary_sources = {}
        for name, bucket in by_source.items():
            entry = {
                "known_age_findings": bucket["known_age_findings"],
                "oldest_age_days": bucket["oldest_age_days"],
            }
            if sla_enabled:
                entry["applicable_findings"] = bucket["applicable_findings"]
                entry["overdue_findings"] = bucket["overdue_findings"]
            summary_sources[name] = entry
        result["by_source"] = summary_sources
    return result
