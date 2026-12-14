"""Allowlisted evidence in opt-in issue observations, never a raw scan or configuration."""

import re

DETAILS = {"reference-only", "package-and-fix", "full-evidence"}
VISIBILITIES = {"confidential", "public"}
OPAQUE_PROVIDERS = {"gitlab", "jira"}
SENSITIVE = re.compile(r"github_pat_|gh[pousr]_|glpat-|ATATT|AIza|(?:AKIA|ASIA)[A-Z0-9]{16}", re.I)
PACKAGE = re.compile(r"@?[A-Za-z0-9][A-Za-z0-9_.+-]*(?:/[A-Za-z0-9][A-Za-z0-9_.+-]*)?")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]*")
ADVISORY = re.compile(r"CVE-[0-9]{4}-[0-9]{4,16}")
LIMIT = 5
OPAQUE_RECEIPT = re.compile(
    r"Patch Raccoon reference: ([0-9a-f]{24})\n"
    r"Delivery receipt: [0-9a-f]{32}"
)


def opaque_title(ref):
    return "Patch Raccoon review · " + ref


def opaque_delivery(dest):
    return dest["type"] in OPAQUE_PROVIDERS and dest.get("detail", "reference-only") == "reference-only"


def label(value, pattern):
    """Reject unexpected or secret-like text rather than sanitizing it into something plausible."""
    return (value if isinstance(value, str) and 0 < len(value) <= 96 and pattern.fullmatch(value)
            and not SENSITIVE.search(value) else None)


def ticket_evidence(row):
    """Keep package candidate and bounded, non-identifying facts; exclude asset IDs, paths and owners."""
    advisories = {clean for r in row["evidence"] for value in (*r.get("cves", ()), r.get("advisory"))
                  if (clean := label(value, ADVISORY))}
    return {
        "package": label(row["package"], PACKAGE), "candidate_fix": label(row["fixed_version"], VERSION),
        "findings": row["findings"], "assets": row["assets"],
        "advisories": sorted(advisories)[:LIMIT], "advisory_count": len(advisories),
    }


def validate_ticket_evidence(value):
    if (not isinstance(value, dict) or set(value) != {
            "package", "candidate_fix", "findings", "assets", "advisories", "advisory_count"}):
        return False
    if any(value[k] is not None and label(value[k], rule) is None for k, rule in (
            ("package", PACKAGE), ("candidate_fix", VERSION))):
        return False
    for field in ("findings", "assets", "advisory_count"):
        if type(value[field]) is not int or not 0 <= value[field] <= 10_000_000:
            return False
    advisories = value["advisories"]
    return (isinstance(advisories, list) and len(advisories) == min(LIMIT, value["advisory_count"])
            and all(label(item, ADVISORY) for item in advisories) and sorted(set(advisories)) == advisories)


def ticket_detail_lines(dest, action):
    detail = dest.get("detail", "reference-only")
    if detail == "reference-only" or dest.get("visibility", "confidential") != "confidential":
        return ()
    value = action.get("evidence")
    if not validate_ticket_evidence(value):
        raise ValueError("The selected disclosure level requires a new, validated private plan.")
    package = value["package"] or "not disclosed"
    if package.startswith("@"):
        package = chr(96) + package + chr(96)  # Render npm scope names as data, not a tracker mention.
    lines = (f"Package: {package}",
             f"Candidate fix: {value['candidate_fix'] or 'not disclosed / not available'}")
    if detail == "full-evidence":
        lines += (f"Distinct input findings: {value['findings']}", f"Scoped assets: {value['assets']}")
        if value["advisories"]:
            lines += (f"CVEs ({len(value['advisories'])} of {value['advisory_count']}): "
                      + ", ".join(value["advisories"]),)
    return lines
