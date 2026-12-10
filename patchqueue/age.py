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


def finding_age(record, as_of, sla_days):
    first = record.first_observed_at
    elapsed = as_of - first if first is not None and first <= as_of else None
    limit = sla_days.get(record.severity) if sla_days else None
    return {
        "first_observed_at": first.isoformat() if first is not None else None,
        "age_days": elapsed.days if elapsed is not None else None,
        "sla_days": limit,
        "sla_overdue": elapsed > timedelta(days=limit) if elapsed is not None and limit is not None else None,
    }


def age_summary(ages, sla_enabled):
    """Summarize a collection with one observation per distinct ranked finding."""
    known = unknown = applicable = unknown_sla_age = overdue = 0
    oldest = None
    for row in ages:
        age = row["age_days"]
        if age is None:
            unknown += 1
        else:
            known += 1
            oldest = age if oldest is None else max(oldest, age)
        if row["sla_days"] is not None:
            applicable += 1
            unknown_sla_age += age is None
            overdue += row["sla_overdue"] is True
    result = {"oldest_age_days": oldest, "known_age_findings": known, "unknown_age_findings": unknown}
    if sla_enabled:
        result["sla"] = {"applicable_findings": applicable, "unknown_age_findings": unknown_sla_age,
                         "overdue_findings": overdue}
    return result
