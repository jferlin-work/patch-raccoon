"""Offline ECR observations, deliberately separate from remediation decisions."""

from collections import defaultdict
from datetime import timedelta
from fnmatch import fnmatchcase
import re

from .inputs import AWS_REGION, ECR, InputError, optional_time, read_json, rows, time
from .inventory import scoped_image

SCHEMA = "patch-raccoon/ecr-image-evidence/v1"
ACCOUNT = re.compile(r"[0-9]{12}")
REPOSITORY = re.compile(r"[a-z0-9]+(?:(?:\.|__?|-+|/)[a-z0-9]+)*")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
PATTERN = re.compile(r"[A-Za-z0-9_.*-]{1,128}")
MAX_TAGS_PER_IMAGE = 1_000
MAX_PROTECTED_PATTERNS = 1_000
MAX_TAG_COMPARISONS = 1_000_000


def repo_key(row):
    scope = tuple(row.get(k) for k in ("account", "region", "repository"))
    for value, expr in zip(scope, (ACCOUNT, AWS_REGION, REPOSITORY), strict=True):
        if not isinstance(value, str) or not expr.fullmatch(value):
            raise InputError("ECR evidence requires an exact account, region and repository")
    if not 2 <= len(scope[2]) <= 256:
        raise InputError("ECR evidence repository must have 2 to 256 characters")
    return scope


def tag_list(values, matcher, label, limit):
    if not isinstance(values, list) or len(values) > limit:
        raise InputError(f"ECR evidence: {label} must be an array of at most {limit} entries")
    if any(not isinstance(v, str) or not matcher.fullmatch(v) for v in values):
        raise InputError(f"ECR evidence: invalid {label}")
    return sorted(set(values))


def observation(value, capture, now, label):
    stamp = optional_time(value, label)
    if stamp is None:
        return {"state": "missing", "recorded_at": None, "age_days": None}
    future = stamp > min(capture, now)
    return {"state": "future" if future else "recorded", "recorded_at": stamp.isoformat(),
            "age_days": None if future else (now - stamp).days}


def evidence_report(path, records, kev, kev_state, policy):
    data = read_json(path)
    if data.get("schema") != SCHEMA:
        raise InputError(f"ECR evidence requires schema {SCHEMA}")
    observed = time(data.get("observed_at"), "ECR evidence.observed_at")
    now = policy.as_of
    capture_state = ("future" if observed > now else
                     "stale" if now - observed > timedelta(hours=policy.max_runtime_age_hours) else "fresh")
    patterns = None
    if "reviewed_protected_tag_patterns" in data:
        patterns = tag_list(data["reviewed_protected_tag_patterns"], PATTERN, "reviewed tag patterns",
                            MAX_PROTECTED_PATTERNS)
    lifecycle = {}
    for row in rows(data.get("lifecycle_receipts", []), "ECR evidence.lifecycle_receipts"):
        key = repo_key(row)
        if key in lifecycle:
            raise InputError("ECR evidence has duplicate lifecycle receipts")
        if row.get("operation") != "GetLifecyclePolicy":
            raise InputError("ECR lifecycle receipt requires GetLifecyclePolicy")
        result = row.get("result")
        if not isinstance(result, str) or not re.fullmatch(r"[A-Za-z0-9]{1,100}", result):
            raise InputError("ECR lifecycle receipt requires a result")
        state = {"Success": "present", "LifecyclePolicyNotFoundException": "absent"}.get(result, "unknown")
        lifecycle[key] = {"state": state, "receipt_result": result}

    known = defaultdict(set)
    for record in records:
        if record.source == "inspector" and record.asset.kind == ECR and record.identity_exact:
            for cve in kev.intersection(record.cves):
                known[record.asset].add((record.ref, cve))

    images, diagnostics = {}, []
    comparisons_left = MAX_TAG_COMPARISONS
    for row in rows(data.get("images"), "ECR evidence.images"):
        scope = repo_key(row)
        asset = scoped_image(row, scope[2], row.get("digest"))
        if asset in images:
            raise InputError("ECR evidence has duplicate exact images")
        tags = None if "tags" not in row else tag_list(row["tags"], TAG, "image tags", MAX_TAGS_PER_IMAGE)
        comparisons_left -= len(tags or ()) * len(patterns or ())
        if comparisons_left < 0:
            raise InputError("ECR evidence exceeds the protected-tag comparison budget")
        matches = None if tags is None or patterns is None else [
            tag for tag in tags if any(fnmatchcase(tag, pattern) for pattern in patterns)
        ]
        identity = {"account": scope[0], "region": scope[1], "repository": scope[2], "digest": row["digest"]}
        images[asset] = {
            **identity,
            "last_pushed": observation(row.get("pushed_at"), observed, now, "ECR evidence.pushed_at"),
            "last_recorded_pull": observation(row.get("last_recorded_pull_at"), observed, now,
                                              "ECR evidence.last_recorded_pull_at"),
            "lifecycle_policy": lifecycle.get(scope, {"state": "unknown", "receipt_result": None}),
            "protection_state": ("unknown" if matches is None else "matched" if matches else "no_match"),
            "matched_protected_tags": matches,
        }
        if capture_state == "fresh" and matches and asset in known:
            diagnostics.append({
                **identity, "code": "known_exploited_on_protected_ecr_image",
                "findings": [{"finding_ref": ref, "cve": cve} for ref, cve in sorted(known[asset])],
            })
    identity_key = lambda item: (item["account"], item["region"], item["repository"], item["digest"])
    return {
        "observed_at": observed.isoformat(), "capture_state": capture_state,
        "max_age_hours": policy.max_runtime_age_hours, "kev_catalog_state": kev_state,
        "reviewed_protected_tag_patterns": patterns,
        "images": sorted(images.values(), key=identity_key),
        "diagnostics": sorted(diagnostics, key=identity_key),
    }
