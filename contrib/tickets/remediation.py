"""Offline evidence gate for one operator-reviewed ECS Python remediation."""

from datetime import timedelta
import os
from pathlib import Path
import re
import stat

from patchqueue import Capture
from patchqueue.adapters import INSPECTOR_MANAGER_ALIASES, no_fix_hint, optional_path, package_evidence
from patchqueue.inputs import (
    AWS_ARN, AWS_REGION, DIGEST, EC2, ECR, InputError, complete_rows, coverage_identity,
    coverage_partition, read_json, resource_asset, rows, time,
)
from ..ecs_inventory import TASK, task_observation

PROOF = "patch-raccoon/ticket-remediation-proof/v1"
INSTALL = "patch-raccoon/installed-distribution-review/v1"
HASH = re.compile("[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+!-]{0,127}")
ECR_REPO = re.compile(r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*")
PYTHON = {"PYTHON", "PYTHONPKG", "PIP"}
ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,127}")
NOTE = ("Verified gone for the reviewed ECS workload and tracked advisories: the successor ran with "
        "the reviewed installed fix and completed an eligible package scan. Inspector reported the original "
        "findings CLOSED. Verify scope before closing this issue.")


def require(valid, reason):
    if not valid:
        raise InputError(reason)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def pkg(name):
    return re.sub(r"[-_.]+", "-", name).lower() if matches(NAME, name) else ""


def valid_image(image):
    return (set(image) == {"account", "region", "repository", "digest"}
            and matches("[0-9]{12}", image["account"]) and matches(AWS_REGION, image["region"])
            and matches(ECR_REPO, image["repository"]) and matches(DIGEST, image["digest"]))


def private_size(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and (os.name != "posix" or
            (info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)),
            "Evidence requires operator-private regular files.")
    return info.st_size


def read_remediation(path, approved_hash):
    path = Path(path)
    require(matches(HASH, approved_hash) and private_size(path) <= 128 * 1024,
            "Supply the independently approved SHA-256 for the proof manifest.")
    proof = read_json(path, expected_sha256=approved_hash)
    require(set(proof) == {"schema", "reviewed_by", "reviewed_at", "approval", "image", "package",
                          "change_completed_at", "observed_at", "artifacts"}
            and proof["schema"] == PROOF and matches(NAME, proof["reviewed_by"]),
            "Expected a reviewed remediation proof.")
    inputs = proof["artifacts"]
    require(set(inputs) == {"list_tasks", "service", "coverage", "installed", "describe_tasks"}
            and isinstance(inputs["describe_tasks"], list) and 1 <= len(inputs["describe_tasks"]) <= 20,
            "Supply all reviewed evidence sources and 1 to 20 complete ECS batches.")
    remaining = 32 * 1024 * 1024

    def read_source(ref):
        nonlocal remaining
        require(set(ref) == {"filename", "sha256"} and matches(NAME, ref["filename"]) and matches(HASH, ref["sha256"]),
                "Proof input must be a basename and raw hash.")
        artifact = path.parent / ref["filename"]
        require(artifact.resolve().parent == path.parent.resolve(), "Proof input escaped its directory.")
        remaining -= private_size(artifact)
        require(remaining >= 0, "Approved evidence exceeds the size budget.")
        return read_json(artifact, expected_sha256=ref["sha256"])

    docs = {k: read_source(v) if k != "describe_tasks" else [read_source(ref) for ref in v] for k, v in inputs.items()}
    return proof, docs, approved_hash


def checked_http(receipt):
    if "ResponseMetadata" in receipt:
        obs = receipt["ResponseMetadata"]
        require(isinstance(obs, dict) and type(obs.get("HTTPStatusCode")) is int and obs["HTTPStatusCode"] == 200,
                "Reviewed provider response has a non-success HTTP status.")


def verify_running(docs, workload, successor):
    cluster, sep, rest = workload.partition("/service/")
    service, sep2, container = rest.partition("#")
    scope = re.fullmatch(r"(arn:aws[^:]*:ecs:[a-z0-9-]+:[0-9]{12}):cluster/([A-Za-z0-9_-]+)", cluster)
    require(sep and sep2 and scope and matches(NAME, service) and matches(NAME, container),
            "Prior action needs one exact ECS service and named container.")
    services = list(complete_rows(docs["service"], "services", Path("service")))
    require(len(services) == 1 and docs["service"].get("failures") == [],
            "Need a scoped successful ECS service export.")
    srv, = services
    deploys = list(rows(srv["deployments"], "deployments"))
    count = srv["desiredCount"]
    require(srv["clusterArn"] == cluster and srv["serviceArn"] == f"{scope[1]}:service/{scope[2]}/{service}"
            and srv["status"] == "ACTIVE" and type(count) is int and 1 <= count <= 500
            and type(srv["pendingCount"]) is int and srv["pendingCount"] == 0
            and type(srv["runningCount"]) is int and srv["runningCount"] == count
            and len(deploys) == 1 and deploys[0]["status"] == "PRIMARY"
            and deploys[0]["rolloutState"] == "COMPLETED" and deploys[0]["taskDefinition"] == srv["taskDefinition"],
            "Need one completed service deployment with all desired tasks running.")
    listed = docs["list_tasks"]
    ids = listed.get("taskArns")
    require(not set(listed) - {"taskArns", "ResponseMetadata"} and isinstance(ids, list)
            and all(matches(TASK, id_) for id_ in ids) and len(set(ids)) == len(ids) == count,
            "Native task listing is incomplete or does not match the service count.")
    expected, seen = set(ids), set()
    identity = (successor["account"], successor["region"], successor["repository"] + "@" + successor["digest"])
    for batch in docs["describe_tasks"]:
        require(not set(batch) - {"tasks", "failures", "ResponseMetadata"} and batch.get("failures") == [],
                "Description batch failed or is incomplete.")
        for task in complete_rows(batch, "tasks", Path("described")):
            id_ = task["taskArn"]
            require(id_ in expected - seen and task.get("taskDefinitionArn") == srv["taskDefinition"],
                    "Task listing differs from described deployment.")
            status, prefix, _, containers = task_observation(task, TASK.fullmatch(id_), None)
            observed = [item for item in containers if item[0] == container]
            require(status == "RUNNING" and f"{prefix}#{container}" == workload
                    and observed == [(container, "RUNNING", identity, None)],
                    "A service task lacks the observed successor digest.")
            seen.add(id_)
    require(seen == expected, "At least one listed task is missing its description.")


def advisories(details):
    related = details.get("relatedVulnerabilities", [])
    require(isinstance(related, list) and len(related) <= 50
            and all(matches(ADVISORY, v) for v in [details.get("vulnerabilityId"), *related]),
            "Original or successor advisory identity is malformed.")
    return {v.upper() for v in [details["vulnerabilityId"], *related]}


def original_scope(previous, issue, claim):
    require(issue["kind"] == "change" and len(issue["action_ids"]) == 1,
            "Only a single prior patch is supported.")
    selected = [a for a in previous["queue"] if a["id"] == issue["action_ids"][0]]
    require(len(selected) == 1, "The prior queue lacks the exact action.")
    original, = selected
    require(original["action"] == "PATCH" and pkg(original["package"]) == claim["name"]
            and original["fixed_version"] == claim["fixed_version"] and original["evidence"],
            "Proof differs from the original candidate patch.")
    scope = set()
    for row in original["evidence"]:
        asset = row["asset"]
        require(asset["kind"] == ECR and row["scanner"] == "inspector" and row["manager"] in PYTHON
                and row["evidence_kind"] == "installed" and row["installed_version"] == claim["prior_version"]
                and row["deployment_source"] == "ecs_describe_tasks" and row["workload_live_confirmed"] is True
                and row.get("image_identity_basis", "exact") == "exact"
                and row["remediation_evidence"]["basis"] == "inspector_repository_digest",
                "Original package needs an exact observed ECR image and installed Python evidence.")
        repo, _, digest = asset["id"].partition("@")
        scope.add((row["workload"], asset["account"], asset["region"], repo, digest))
    require(len(scope) == 1, "Original action spans more than one workload or exact image.")
    workload, account, region, repository, digest = next(iter(scope))
    image = dict(account=account, region=region, repository=repository, digest=digest)
    require(valid_image(image) and bool(workload), "Original image/workload cannot be identified.")
    return workload, image


def check_finding_identity(row, image):
    parsed = AWS_ARN.fullmatch(row["findingArn"])
    require(parsed and parsed[1] == coverage_partition(image["region"]) and parsed[2] == "inspector2"
            and (parsed[3], parsed[4]) == (image["region"], image["account"])
            and matches(r"finding/[a-f0-9]{32}", parsed[5])
            and row.get("awsAccountId") == image["account"],
            "Native finding identity conflicts with the reviewed partition, account or region.")


def exact_ecr_image(finding, resource):
    if not isinstance(resource, dict) or resource.get("type") != ECR:
        return None
    try:
        asset, _, exact = resource_asset(finding, resource)
    except (InputError, KeyError, TypeError):
        return None
    repository, _, digest = asset.id.partition("@")
    candidate = {"repository": repository, "digest": digest, "region": asset.region, "account": asset.account}
    if not exact or not valid_image(candidate) or resource.get("id") not in (digest, ecr_image_arn(candidate)):
        return None
    return candidate


def track_original(directory, manifest, issue, old_image, claim):
    found = {}
    for _, page in Capture(directory).pages(manifest_sha256=manifest):
        for row in page:
            check_finding_identity(row, old_image)
            ref = row["findingArn"]
            if ref not in issue["finding_refs"]:
                continue
            details = row["packageVulnerabilityDetails"]
            packages = list(rows(details["vulnerablePackages"], "original packages"))
            resources = list(rows(row["resources"], "original resources"))
            require(row["status"] == "ACTIVE" and len(packages) == len(resources) == 1,
                    "Original finding is not a single active asset/package observation.")
            raw = packages[0]
            manager = INSPECTOR_MANAGER_ALIASES.get(raw["packageManager"], raw["packageManager"])
            require(pkg(raw["name"]) == claim["name"] and raw["version"] == claim["prior_version"]
                    and raw.get("fixedInVersion") == claim["fixed_version"] and raw["packageManager"] in PYTHON
                    and package_evidence(manager, optional_path(raw.get("filePath"), "installed package"),
                                         raw["name"], raw["version"]) == "installed"
                    and no_fix_hint(raw["fixedInVersion"], row.get("fixAvailable")) is None,
                    "Original raw path does not establish a matching installation and fix.")
            require(exact_ecr_image(row, resources[0]) == old_image,
                    "Original scanner asset differs from the reviewed old image.")
            found[ref] = advisories(details)
    require(found.keys() == set(issue["finding_refs"]), "Original capture does not contain all tracked findings.")
    return found


def ecr_image_arn(image):
    partition = coverage_partition(image["region"])
    return (f"arn:{partition}:ecr:{image['region']}:{image['account']}:"
            f"repository/{image['repository']}/{image['digest']}")


def live_scope_may_match(row, successor):
    """An unscoped live finding cannot prove the tracked advisory is gone."""
    resources = row.get("resources")
    if not isinstance(resources, list) or not resources:
        return True
    for resource in resources:
        if not isinstance(resource, dict):
            return True
        locator = resource.get("id")
        kind = resource.get("type")
        if not isinstance(locator, str) or not locator:
            return True
        if kind == ECR:
            candidate = exact_ecr_image(row, resource)
            if candidate is None or candidate == successor:
                return True
            continue
        # Only well-formed explicitly different resource types establish unrelated scope.
        region = resource.get("region")
        account = row.get("awsAccountId")
        if not matches(AWS_REGION, region) or not matches("[0-9]{12}", account):
            return True
        if kind == EC2 and matches(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})", locator):
            continue
        parsed = AWS_ARN.fullmatch(locator)
        if not parsed or (parsed[1], parsed[3], parsed[4]) != (coverage_partition(region), region, account):
            return True
        if kind == EC2 and parsed[2] == "ec2" and matches(r"instance/i-(?:[0-9a-f]{8}|[0-9a-f]{17})", parsed[5]):
            continue
        if kind == "AWS_LAMBDA_FUNCTION" and parsed[2] == "lambda" and matches(r"function:[A-Za-z0-9_.-]+", parsed[5]):
            continue
        return True
    return False


def check_successor(directory, manifest, tracked, old_image, image):
    live, closed = set(), set()
    for _, page in Capture(directory).pages(manifest_sha256=manifest):
        for row in page:
            check_finding_identity(row, image)
            ref = row["findingArn"]
            if ref in tracked:
                require(row["type"] == "PACKAGE_VULNERABILITY" and row["status"] == "CLOSED",
                        "Tracked original no longer has a package closure observation.")
                resources = list(rows(row.get("resources"), "later tracked CLOSED resources"))
                require(len(resources) == 1 and exact_ecr_image(row, resources[0]) == old_image,
                        "Tracked closure does not establish the original image identity.")
                aliases = advisories(row["packageVulnerabilityDetails"])
                require(bool(tracked[ref] & aliases), "Tracked advisory identity changed.")
                tracked[ref].update(aliases)
                closed.add(ref)
            if (row.get("type") == "PACKAGE_VULNERABILITY" and row["status"] != "CLOSED"
                    and live_scope_may_match(row, image)):
                live.update(advisories(row["packageVulnerabilityDetails"]))
    require(closed == tracked.keys() and not any(ids & live for ids in tracked.values()),
            "A tracked advisory is still active/suppressed or has ambiguous scope on the replacement.")


def corroborate(proof, *, approval, issue, receipt, previous, old, new, old_capture, capture, now, emitted):
    review, docs, checksum = proof
    require(review["approval"] == approval, "Proof does not pin this receipt and both exact captures.")
    image, claim = review["image"], review["package"]
    require(valid_image(image) and set(claim) == {"name", "prior_version", "fixed_version"}
            and matches(NAME, claim["name"]) and pkg(claim["name"]) == claim["name"]
            and matches(VERSION, claim["prior_version"]) and matches(VERSION, claim["fixed_version"])
            and claim["prior_version"] != claim["fixed_version"],
            "Need exact old and fixed Python distribution versions and successor image.")
    workload, original = original_scope(previous, issue, claim)
    require(all(original[k] == image[k] for k in ("account", "region", "repository"))
            and original["digest"] != image["digest"], "Successor digest must differ within the same registry scope.")
    for capture_row in (old, new):
        criteria = capture_row["filter_criteria"]
        require(set(criteria) <= {"awsAccountId", "findingStatus"}
                and criteria["awsAccountId"] == [{"comparison": "EQUALS", "value": image["account"]}]
                and {r["value"] for r in criteria.get("findingStatus", ())} == {"ACTIVE", "CLOSED", "SUPPRESSED"},
                "Require full regional account scope with explicit ACTIVE, CLOSED and SUPPRESSED filters.")
    rollout = time(review["change_completed_at"], "rollout")
    start = time(new["started_at"], "capture start")
    end = time(new["completed_at"], "capture end")
    observed = time(review["observed_at"], "observed")
    reviewed = time(review["reviewed_at"], "reviewed")
    require(time(receipt["accepted_at"], "accepted") < rollout <= start <= end <= observed <= reviewed <= now <= emitted
            and emitted - rollout <= timedelta(hours=24), "Fresh evidence required at queue evaluation and actual emission.")
    for key in ("coverage", "service", "list_tasks"):
        checked_http(docs[key])
    for receipt_ in docs["describe_tasks"]:
        checked_http(receipt_)
    verify_running(docs, workload, image)

    exact_rows = []
    expected_arn = ecr_image_arn(image)
    for row in complete_rows(docs["coverage"], "coveredResources", Path("coverage")):
        if row.get("scanType") != "PACKAGE" or row.get("resourceId") != expected_arn:
            continue
        identified, identity = coverage_identity(row)
        require(identified == "identified" and identity["resource_type"] == ECR
                and identity["account"] == image["account"] and identity["region"] == image["region"]
                and identity["partition"] == coverage_partition(image["region"]),
                "Ambiguous successor coverage identity.")
        exact_rows.append(row)
    require(len(exact_rows) == 1 and exact_rows[0]["scanStatus"] == {"statusCode": "ACTIVE", "reason": "SUCCESSFUL"}
            and rollout <= time(exact_rows[0]["lastScannedAt"], "successor scan") <= start,
            "Require successful exact successor package scan before findings capture.")

    installed = docs["installed"]
    require(set(installed) == {"schema", "method", "image", "distributions", "inspected_at"}
            and installed["schema"] == INSTALL and installed["method"] == "python-install-metadata"
            and installed["image"] == image and rollout <= time(installed["inspected_at"], "inspect") <= reviewed
            and [r["version"] for r in rows(installed["distributions"], "installed distributions")
                 if pkg(r["name"]) == claim["name"]] == [claim["fixed_version"]],
            "Need a verified, operator-reviewed installed fixed version on the exact successor.")
    tracked = track_original(old_capture, approval["previous_manifest_sha256"], issue, original, claim)
    check_successor(capture, approval["current_manifest_sha256"], tracked, original, image)
    return checksum
