"""Join reviewed local metadata to findings explicitly suppressed in the inputs."""

import re

from .inputs import AWS_ARN, InputError, complete_rows, read_json, time

FORMAT = "patch-raccoon/suppression-review/v1"
UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|\+00:00)")


def suppression_review(path, observed, as_of):
    document = read_json(path)
    if set(document) != {"format", "reviews"} or document["format"] != FORMAT:
        raise InputError("suppression review: unsupported format or fields")
    reviews = {}
    for row in complete_rows(document, "reviews", "suppression review"):
        if set(row) - {"finding_arn", "reason", "review_by"}:
            raise InputError("suppression review: unsupported review fields")
        ref = row.get("finding_arn")
        arn = AWS_ARN.fullmatch(ref) if isinstance(ref, str) else None
        if not arn or arn[2] != "inspector2" or not re.fullmatch(r"finding/[A-Za-z0-9_-]+", arn[5]):
            raise InputError("suppression review: expected an exact Inspector finding ARN")
        if ref in reviews:
            raise InputError("suppression review: duplicate finding ARN")
        reason = row.get("reason")
        if "reason" in row and (not isinstance(reason, str) or len(reason) > 512):
            raise InputError("suppression review: reason must be a string of at most 512 characters")
        due = row.get("review_by")
        if due is not None and (not isinstance(due, str) or not UTC_TIMESTAMP.fullmatch(due)):
            raise InputError("suppression review: review_by must be an ISO UTC timestamp")
        reviews[ref] = (reason, time(due, "suppression review: review_by") if due is not None else None)

    counts = dict.fromkeys(("matched", "missing_metadata", "reason_unknown", "explicit_no_reason",
                           "review_by_unknown", "past_review", "not_matched"), 0)
    counts["not_matched"] = len(reviews.keys() - observed)
    findings = {}
    for ref in sorted(observed):
        reason, due = reviews.get(ref, (None, None))
        reason_state = "unknown" if reason is None else "recorded" if reason.strip() else "explicit_no_reason"
        flags = []
        if ref not in reviews:
            flags.append("missing_metadata")
        else:
            counts["matched"] += 1
        if reason_state != "recorded":
            flags.append("reason_unknown" if reason_state == "unknown" else reason_state)
        if due is None:
            flags.append("review_by_unknown")
        elif due < as_of:
            flags.append("past_review")
        for flag in flags:
            counts[flag] += 1
        findings[ref] = {"reason_state": reason_state, "reason": reason,
                         "review_by": due.isoformat() if due else None, "flags": flags}
    return {"counts": counts, "findings": findings}
