"""Private ownership preview over an immutable ranked queue. Never delivers work."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import timedelta
import re

from .adapters import INSPECTOR_LANGUAGE_MANAGERS, NODE_MANAGERS, PYTHON_MANAGERS, UNKNOWN_VALUE
from .diagnostics import BUNDLED_TOOL, GUIDANCE
from .ecr_evidence import ACCOUNT, REPOSITORY
from .impact import BOUND_BASES
from .inputs import (
    AWS_ARN, AWS_REGION, DIGEST, EC2, ECR, SCOPED_ASSET_FIELDS, InputError,
    canonical_sha256, fresh, obj, read_json, rows, scoped_asset_key, time,
)

MANIFEST = "patch-raccoon/resource-tags-manifest/v1"
RESOURCES = "patch-raccoon/resource-tags/v1"
POLICY = "patch-raccoon/routing-policy/v1"
PREVIEW = "patch-raccoon/routing-preview/v1"
ECR_REPOSITORY = "AWS_ECR_REPOSITORY"
KINDS = {EC2, ECR_REPOSITORY, ECR}
COVERAGE = {"complete", "partial", "unsupported", "not_requested"}
FIX_KINDS = {"app_dependency", "base_rebuild", "likely_base_image", "host_patch", "bundled_binary", "retirement", "no_fix"}
ASSET_FIELDS = SCOPED_ASSET_FIELDS
OWNER_ROLES = ("owner", "team", "app")
SEMANTICS = {*OWNER_ROLES, "environment", "criticality"}
ENVIRONMENTS = {"prod", "nonprod"}
CRITICALITIES = {"crown_jewel", "standard"}
MAX_RESOURCES = 50_000
MAX_ITEMS = 50_000
MAX_TAGS = 64
MAX_RULES = 128
MAX_LABELS = 16
MAX_ASSIGNEES = 8
HASH = re.compile(r"[0-9a-f]{64}")
INSTANCE = re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")
TAG_KEY = re.compile(r"[^\x00-\x1f\x7f]{1,128}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/ -]{0,95}")
ASSIGNEE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}")
ASSIGNEE_TOKEN = re.compile(r"github_pat_|gh[pousr]_|glpat-|ATATT|AIza|(?:AKIA|ASIA)[A-Z0-9]{16}", re.I)
# "gitlab-host:" (12) + DNS host (253) + "/" (1) + repo path (512)
MAX_DESTINATION_LENGTH = 778
DESTINATION = re.compile(rf"[A-Za-z0-9][A-Za-z0-9_.:/-]{{0,{MAX_DESTINATION_LENGTH - 1}}}")
SELECTOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@ -]{0,511}")
LANGUAGES = INSPECTOR_LANGUAGE_MANAGERS | PYTHON_MANAGERS | NODE_MANAGERS | {
    "PYTHON", "GO", "PYPI", "MAVEN", "NPM", "GEM", "PIP", "RUBYGEMS", "PACKAGIST",
}


def fields(value, label, *, required=(), optional=()):
    value = obj(value, label)
    if not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise InputError(f"{label}: unexpected or missing fields")
    return value


def matches(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def named(value, label):
    if (not matches(value, LABEL) or value != value.strip()
            or value.casefold() in UNKNOWN_VALUE | {"unassigned"}):
        raise InputError(f"{label}: expected a known, printable label")
    return value


def checked_destination(value, label):
    if (not matches(value, DESTINATION) or value != value.strip()
            or "//" in value or value.endswith(("/", ":"))
            or value.casefold() in UNKNOWN_VALUE | {"unassigned"}
            or ASSIGNEE_TOKEN.search(value) is not None):
        raise InputError(f"{label}: expected a valid destination identifier")
    return value


def checked_assignee(value, label):
    if (not matches(value, ASSIGNEE) or value != value.strip()
            or value.casefold() in UNKNOWN_VALUE | {"unassigned"}
            or ASSIGNEE_TOKEN.search(value) is not None):
        raise InputError(f"{label}: expected a valid assignee identifier")
    return value


def assignee_list(values, label, *, allow_empty=True):
    minimum = 0 if allow_empty else 1
    if not isinstance(values, list) or not minimum <= len(values) <= MAX_ASSIGNEES:
        raise InputError(f"{label}: assignees must be a bounded array")
    cleaned = sorted({checked_assignee(item, label) for item in values})
    if len(cleaned) < minimum:
        raise InputError(f"{label}: assignees must be non-empty")
    return cleaned


canonical_hash = canonical_sha256
asset_key = scoped_asset_key


def asset_resource(asset):
    """Resolve resource tag identity from an already verified scanner asset."""
    kind, account, region, identity = asset_key(asset)
    if not matches(account, ACCOUNT) or not matches(region, AWS_REGION):
        return None
    if kind == ECR:
        repository, _, digest = identity.partition("@")
        if matches(repository, REPOSITORY) and matches(digest, DIGEST):
            return ECR_REPOSITORY, account, region, repository
    if kind == EC2:
        arn = AWS_ARN.fullmatch(identity)
        if arn and arn.group(2, 3, 4) == ("ec2", region, account) and arn[5].startswith("instance/"):
            identity = arn[5].removeprefix("instance/")
        if matches(identity, INSTANCE):
            return EC2, account, region, identity
    return None


@dataclass(slots=True)
class ResourceTags:
    info: dict
    by_resource: dict
    captured_keys: frozenset | None = None

    @classmethod
    def load(cls, directory, policy, expected_scope_sha256=None):
        if expected_scope_sha256 is not None and (directory is None or not matches(expected_scope_sha256, HASH)):
            raise InputError("tag scope pin requires a tag receipt and a lowercase SHA-256")
        if directory is None:
            return cls({"state": "not_supplied"}, {})
        if any((directory / name).is_symlink() for name in ("manifest.json", "resources.json")):
            raise InputError("tag receipt files must not be symbolic links")
        manifest = fields(read_json(directory / "manifest.json"), "tag manifest",
                          required=("schema", "account", "region", "observed_at", "resources_sha256",
                                    "resource_count", "complete", "coverage"),
                          optional=("requested", "sources", "tag_keys", "scope_sha256"))
        account, region = manifest["account"], manifest["region"]
        checksum, count = manifest["resources_sha256"], manifest["resource_count"]
        if (manifest["schema"] != MANIFEST or not matches(account, ACCOUNT) or not matches(region, AWS_REGION)
                or not matches(checksum, HASH) or type(count) is not int or not 0 <= count <= MAX_RESOURCES):
            raise InputError("tag manifest: invalid schema, scope, checksum or resource count")
        scope_sha256 = manifest.get("scope_sha256")
        if "scope_sha256" in manifest and not matches(scope_sha256, HASH):
            raise InputError("tag manifest: invalid scope SHA-256")
        if expected_scope_sha256 is not None and scope_sha256 != expected_scope_sha256:
            raise InputError("tag manifest: scope SHA-256 differs from the reviewed roster pin")
        coverage = fields(manifest["coverage"], "tag coverage", required=KINDS)
        if any(not isinstance(value, str) or value not in COVERAGE for value in coverage.values()):
            raise InputError("tag manifest: unknown coverage state")
        if coverage[ECR] not in {"not_requested", "unsupported"}:
            raise InputError("tag manifest: ECR image reference labels are not AWS resource tags")
        complete = all(value in {"complete", "not_requested"} for value in coverage.values())
        if manifest["complete"] is not complete:
            raise InputError("tag manifest: completeness disagrees with coverage")
        observed_at = time(manifest["observed_at"], "tag manifest observed_at")
        captured_keys = None
        if "tag_keys" in manifest:
            keys = manifest["tag_keys"]
            if (not isinstance(keys, list) or len(keys) > MAX_TAGS or
                    any(not matches(key, TAG_KEY) for key in keys) or len(set(keys)) != len(keys)):
                raise InputError("tag manifest: invalid reviewed tag keys")
            captured_keys = frozenset(keys)

        data = fields(read_json(directory / "resources.json", expected_sha256=checksum),
                      "tag resources", required=("schema", "resources"))
        if data["schema"] != RESOURCES or not isinstance(data["resources"], list) or len(data["resources"]) != count:
            raise InputError("tag resources: invalid schema or count differs from manifest")
        by_resource = {}
        received = Counter()
        for row in rows(data["resources"], "tag resources"):
            fields(row, "tag resource", required=("kind", "id", "tags"))
            kind, identity = row["kind"], row["id"]
            patterns = {EC2: INSTANCE, ECR_REPOSITORY: REPOSITORY}
            if (not isinstance(kind, str) or kind not in patterns or not matches(identity, patterns[kind])
                    or coverage[kind] not in {"complete", "partial"}):
                raise InputError("tag resources: unsupported or uncovered resource identity")
            tags = obj(row["tags"], "resource tags")
            if len(tags) > MAX_TAGS or any(
                not matches(key, TAG_KEY) or not isinstance(value, str) or len(value) > 256
                for key, value in tags.items()
            ) or (captured_keys is not None and tags.keys() - captured_keys):
                raise InputError("tag resources: invalid or oversized tag map")
            key = kind, account, region, identity
            if key in by_resource:
                raise InputError("tag resources: duplicate scoped resource")
            by_resource[key] = tags
            received[kind] += 1
        if "requested" in manifest:
            requested = fields(manifest["requested"], "requested tag resources", required=KINDS)
            for kind, total in requested.items():
                state = coverage[kind]
                if (type(total) is not int or not 0 <= total <= MAX_RESOURCES or total < received[kind]
                        or (state == "complete" and (total != received[kind] or not total))
                        or (state == "not_requested" and total != 0)
                        or (state in {"partial", "unsupported"} and total == 0)):
                    raise InputError("tag manifest: requested counts disagree with coverage or captured rows")
        if "sources" in manifest:
            methods = {EC2: "ec2:DescribeInstances", ECR_REPOSITORY: "ecr:ListTagsForResource"}
            sources = fields(manifest["sources"], "tag sources", optional=methods)
            if any(operation != methods[kind] for kind, operation in sources.items()):
                raise InputError("tag manifest: source API does not match resource kind")
        now = time(policy["as_of"], "analysis time")
        state = ("fresh" if fresh(observed_at, now, timedelta(hours=policy["max_context_age_hours"]))
                 else "future" if observed_at > now else "stale")
        return cls({"state": state, "account": account, "region": region,
                    "observed_at": observed_at.isoformat(), "resource_count": count,
                    "coverage": coverage, "resources_sha256": checksum, "scope_sha256": scope_sha256,
                    "scope_pin_state": "matched" if expected_scope_sha256 is not None else "unpinned"},
                   by_resource, captured_keys)

    def lookup(self, resource):
        if self.info["state"] != "fresh":
            return self.info["state"], {}
        if self.info["scope_pin_state"] != "matched":
            return "scope_unpinned", {}
        if resource is None:
            return "resource_identity_unavailable", {}
        kind, account, region, _ = resource
        if (account, region) != (self.info["account"], self.info["region"]):
            return "outside_capture_scope", {}
        if self.info["coverage"][kind] != "complete":
            return self.info["coverage"][kind], {}
        return ("captured", self.by_resource[resource]) if resource in self.by_resource else ("not_captured", {})

    def covers_keys(self, keys, raw):
        return keys <= (self.captured_keys if self.captured_keys is not None else raw.keys())


def _read_rules_full(path):
    data = fields(read_json(path), "routing policy", required=("schema", "default_owner"),
                  optional=("tags", "rules", "owner_precedence", "owner_assignees"))
    if data["schema"] != POLICY:
        raise InputError("routing policy: unsupported schema")
    default = named(data["default_owner"], "default owner")
    precedence = data.get("owner_precedence")
    if "owner_precedence" in data and (not isinstance(precedence, list) or len(precedence) != len(OWNER_ROLES)
            or any(not isinstance(role, str) for role in precedence) or set(precedence) != set(OWNER_ROLES)):
        raise InputError("routing policy: owner_precedence must list owner, team and app once each")
    owner_assignees = {}
    if "owner_assignees" in data:
        raw_map = obj(data["owner_assignees"], "owner_assignees")
        if len(raw_map) > MAX_RULES:
            raise InputError("routing policy: too many owner_assignees entries")
        for owner_key, values in raw_map.items():
            owner_assignees[named(owner_key, "owner_assignees owner")] = assignee_list(
                values, "owner_assignees", allow_empty=False,
            )
    tags = fields(data.get("tags", {}), "tag mappings", optional=FIX_KINDS | {"default"})
    for config in tags.values():
        config = fields(config, "fix kind tag mappings", optional=SEMANTICS)
        for semantic, mapping in config.items():
            mapping = obj(mapping, "semantic tag mapping")
            if len(mapping) > MAX_TAGS:
                raise InputError("routing policy: too many tag keys")
            for key, values in mapping.items():
                if not matches(key, TAG_KEY):
                    raise InputError("routing policy: invalid tag key")
                values = obj(values, "tag value mapping")
                if not 0 < len(values) <= 256 or any(not raw or len(raw) > 256 for raw in values):
                    raise InputError("routing policy: invalid or oversized tag value mapping")
                for value in values.values():
                    value = named(value, "mapped tag value")
                    if ((semantic == "environment" and value not in ENVIRONMENTS)
                            or (semantic == "criticality" and value not in CRITICALITIES)):
                        raise InputError("routing policy: invalid environment or criticality")
    rules = data.get("rules", [])
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise InputError("routing policy: invalid or oversized rules")
    seen = set()
    for rule in rows(rules, "routing rules"):
        fields(rule, "routing rule",
               required=("id", "fix_kind", "owner", "labels", "issue_type", "destination"),
               optional=("match", "assignees"))
        id_ = named(rule["id"], "rule ID")
        if id_ in seen or not isinstance(rule["fix_kind"], str) or rule["fix_kind"] not in FIX_KINDS:
            raise InputError("routing policy: duplicate rule ID or unknown fix kind")
        seen.add(id_)
        for label in ("owner", "issue_type"):
            named(rule[label], f"rule {label}")
        checked_destination(rule["destination"], "rule destination")
        labels = rule["labels"]
        if not isinstance(labels, list) or len(labels) > MAX_LABELS:
            raise InputError("routing policy: rule labels must be a bounded array")
        rule["labels"] = sorted({named(label, "issue label") for label in labels})
        if "assignees" in rule:
            rule["assignees"] = assignee_list(rule["assignees"], "rule assignees", allow_empty=True)
        selector = fields(rule.get("match", {}), "rule selector", optional=(*ASSET_FIELDS, "resource_kind", "resource_id"))
        if any(not matches(value, SELECTOR) or value != value.strip() for value in selector.values()):
            raise InputError("routing policy: invalid exact scope selector")
    return default, tags, rules, precedence, owner_assignees


def read_rules(path):
    default, tags, rules, precedence, _owner_assignees = _read_rules_full(path)
    return default, tags, rules, precedence


def verified_asset(row):
    # A Scanner can preserve an image surface and digest-shaped identity even when its bindings disagree.
    return ("unverified_resource" not in row
            and row["remediation_surface"] != "verify_artifact_source"
            and row["remediation_evidence"]["basis"] in BOUND_BASES)


def classify_with_reason(row, verified_base=False):
    if not verified_asset(row):
        return "unclassified", "artifact_identity_unverified"
    if BUNDLED_TOOL in row.get("diagnostic_codes", ()):
        # This is a verification route, not a claim that a tool release exists.
        return "bundled_binary", BUNDLED_TOOL
    if row["action"] in {"MITIGATE", "VERIFY_FIX"}:
        return "no_fix", None
    evidence = row["evidence_kind"]
    if evidence == "binary" or "dependency_bundled_in_npm" in row.get("diagnostic_codes", ()):
        return "bundled_binary", None
    surface = row["remediation_surface"]
    if surface in {"ec2_instance_package", "host_package"}:
        return "host_patch", None
    manager = (row["manager"] or "").upper()
    if surface == "application_dependency" or (evidence in {"installed", "declared_manifest"} and manager in LANGUAGES):
        return "app_dependency", None
    if row["asset"]["kind"] not in {ECR, "CONTAINER_IMAGE"} or surface not in {
        "ecr_image_build", "container_image_build",
    }:
        return "unclassified", "unsupported_remediation_surface"
    if verified_base:
        return "unclassified", "covered_by_verified_base_rebuild"
    if row["action"] != "PATCH":
        return "unclassified", "not_a_patch_action"
    # RPM and Debian are explicit OS package formats. Don't guess from a distro
    # name or APK alone (which may refer to an Android package).
    scanner_os_package = manager in {"RPM", "DEB", "DPKG"} or (
        row["scanner"] == "inspector" and manager == "OS"
    ) or (
        row["scanner"] == "trivy" and (row.get("package_context") or {}).get("trivy_package_class") == "os-pkgs"
    )
    if manager in LANGUAGES or evidence == "declared_manifest":
        return "unclassified", "language_package_evidence_not_confirmed"
    if evidence == "os_database" or (evidence in {"installed", "unknown"} and scanner_os_package):
        return "likely_base_image", None
    return "unclassified", "os_package_origin_not_established"


def classify(row, verified_base=False):
    return classify_with_reason(row, verified_base)[0]


def claims(mapping, concepts, tags):
    values, keys = set(), set()
    mapped_keys = {key for concept in concepts for key in mapping.get(concept, {})}
    found = mapped_keys.intersection(tags)
    for concept in concepts:
        for key, allowed in mapping.get(concept, {}).items():
            if tags.get(key) in allowed:
                keys.add(key)
                values.add(allowed[tags[key]])
    return values, sorted(keys), found - keys


def field_preview(value, mapping, semantic, tags):
    options, keys, unmapped = claims(mapping, [semantic], tags)
    if value != "unknown":
        return {"value": value, "source": "inventory",
                **({"state": "conflict"} if options - {value} else {})}
    if unmapped or len(options) > 1:
        return {"value": "unknown", "source": None, "state": "conflict" if len(options) > 1 else "unmapped"}
    if options:
        return {"value": next(iter(options)), "source": "tag", "keys": keys}
    return {"value": "unknown", "source": None}


def known_owner(value):
    return value if value and value.strip().casefold() not in UNKNOWN_VALUE | {"unassigned", ""} else None


@dataclass(frozen=True, slots=True)
class Scope:
    asset: tuple
    verified: bool
    owner: str | None = None
    environment: str = "unknown"
    criticality: str = "unknown"
    workload: str | None = None
    base: bool = False

    def details(self):
        return dict(zip(ASSET_FIELDS, self.asset, strict=True))


def action_scopes(group):
    scopes = {}
    for row in group["evidence"]:
        asset = asset_key(row["asset"])
        scope = Scope(asset, False)
        if verified_asset(row):
            scope = Scope(asset, True, known_owner(row["owner"]), row["environment"], row["criticality"],
                          row["workload"] if row["context_state"] == "fresh" else None)
        scopes[scope] = None
    return scopes


def propose(scope, kind, config, rules, tags, default, review, precedence, owner_assignees=None):
    asset = scope.details()
    resource = asset_resource(asset) if scope.verified else None
    if resource is not None:
        selector = {**asset, "resource_kind": resource[0], "resource_id": resource[3]}
    else:
        selector = asset
    matches = [rule for rule in rules if scope.verified and rule["fix_kind"] == kind and
               all(selector.get(key) == value for key, value in rule.get("match", {}).items())]
    routes = {
        (rule["destination"], rule["issue_type"], tuple(rule["labels"]), tuple(rule.get("assignees", ())))
        for rule in matches
    }
    rule_owners = {rule["owner"] for rule in matches}
    triage, conflict = False, len(routes) > 1 or len(rule_owners) > 1
    tag_state, raw = ("not_applicable", {}) if scope.base else tags.lookup(resource)
    concepts = OWNER_ROLES
    owner_keys = {key for concept in concepts for key in config.get(concept, {})}
    if tag_state == "captured" and not tags.covers_keys(owner_keys, raw):
        owner_tag_state = "tag_keys_not_captured"
    else:
        owner_tag_state = tag_state
    owner_tags = raw if owner_tag_state == "captured" else {}
    details = [
        {"role": role, "key": key, "value": owner_tags[key], "mapped_owner": values.get(owner_tags[key])}
        for role in concepts for key, values in sorted(config.get(role, {}).items()) if key in owner_tags
    ]
    selected_role = next((role for role in precedence or () if any(t["role"] == role for t in details)), None)
    options, keys, unmapped = claims(config, (selected_role,) if selected_role else concepts, owner_tags)
    all_options = {tag["mapped_owner"] for tag in details if tag["mapped_owner"] is not None}
    # Only expose explicitly mapped values when they explain a disagreement.
    # Unknown raw strings may contain private information outside the policy allowlist.
    disagreement = len(all_options) > 1 or bool(scope.owner and all_options - {scope.owner})
    conflict_values = [tag for tag in details if tag["mapped_owner"] is not None] if disagreement else []
    owner, source = scope.owner, "base_lineage" if scope.base else "inventory"
    reasons = set()
    resolution_reasons = []
    if len(rule_owners) > 1:
        resolution_reasons.append("routing_rule_owners_conflict")
    if len(routes) > 1:
        resolution_reasons.append("routing_rule_destinations_or_fields_conflict")
    if not scope.base and owner_keys:
        if owner_tag_state != "captured":
            reasons.add("owner_tags_unavailable")
        elif len(options) > 1:
            reasons.add("owner_tags_conflicting")
        elif unmapped:
            reasons.add("owner_tags_unmapped")
        elif not options:
            reasons.add("owner_tags_missing")
    if len(options) > 1:
        resolution_reasons.append("owner_tag_values_conflict")
    if unmapped:
        resolution_reasons.append("owner_tag_values_unmapped")
    if owner and not scope.base:
        if options - {owner}:
            reasons.add("owner_tags_conflict_with_inventory")
            resolution_reasons.append("owner_tags_conflict_with_inventory")
        if len(options) > 1 or unmapped or options - {owner}:
            conflict = True
    if not owner:
        if len(options) > 1 or unmapped:
            owner, source, conflict = None, None, True
        elif options:
            owner, source = next(iter(options)), "tag"
        elif len(rule_owners) > 1:
            owner, source, conflict = None, None, True
        elif rule_owners:
            owner, source = next(iter(rule_owners)), "rule"
        else:
            owner, source, triage = default, "default", True
    route = None
    if not conflict and not triage and routes:
        destination, issue_type, labels, rule_assignees = next(iter(routes))
        resolved_assignees = (
            list(rule_assignees)
            if rule_assignees
            else list((owner_assignees or {}).get(owner, ())) if owner else []
        )
        route = (
            {"destination": destination, "issue_type": issue_type, "labels": list(labels), "assignees": resolved_assignees}
            if resolved_assignees
            else {"destination": destination, "issue_type": issue_type, "labels": list(labels)}
        )
    if reasons:
        review[scope.asset].update(reasons)
    def metadata(semantic, value):
        if tag_state == "captured" and not tags.covers_keys(set(config.get(semantic, {})), raw):
            return {"value": value, "source": "inventory" if value != "unknown" else None,
                    "state": "tag_keys_not_captured"}
        return field_preview(value, config, semantic, raw)

    selected_mapped = [tag for tag in details if tag["mapped_owner"] is not None
                       and (selected_role is None or tag["role"] == selected_role)]
    proposal = {"asset": asset, "workload": scope.workload, "owner": owner, "owner_source": source,
            "status": "conflict" if conflict else "triage" if triage else "resolved",
            "route": route, "rule_ids": sorted(rule["id"] for rule in matches),
            "tag_resource": dict(zip(ASSET_FIELDS, resource, strict=True)) if resource and not scope.base else None,
            "tag_capture_state": owner_tag_state, "owner_tag_keys": keys, "owner_review_reasons": sorted(reasons),
            "resolution_reasons": resolution_reasons,
            "owner_tag_resolution": {"selected_role": selected_role, "conflicting_values": conflict_values,
                                     "unmapped_keys": sorted(unmapped)},
            "environment": metadata("environment", scope.environment),
            "criticality": metadata("criticality", scope.criticality)}
    return proposal, selected_mapped


def component_key(row, layer):
    fields = ("finding_ref", "package", "reported_version", "arch", "epoch", "release", "path", "fixed_version")
    return asset_key(row["asset"]), layer, *(row[field] for field in fields)


def verified_base_components(report):
    return {component_key(row, build["source_layer_hash"])
            for build in report.get("base_layers", {}).get("rebuild_recommendations", ())
            for row in build["components"]}


def classify_group_with_reasons(group, components):
    classifications = {classify_with_reason(row, component_key(row, row.get("source_layer_hash"))
                                            in components) for row in group["evidence"]}
    kinds = {kind for kind, _ in classifications}
    kind = next(iter(kinds)) if len(kinds) == 1 else "unclassified"
    return kind, kinds, classifications


def classify_group(group, components):
    return classify_group_with_reasons(group, components)[0]


def preview(report, policy_path, tag_directory=None, expected_scope_sha256=None):
    default, configs, rules, precedence, owner_assignees = _read_rules_full(policy_path)
    tags = ResourceTags.load(tag_directory, report["policy"], expected_scope_sha256)
    review, items = defaultdict(set), []
    scope_count = 0

    def add(id_, kind, priority, scopes, **extra):
        nonlocal scope_count
        scope_count += len(scopes)
        if len(items) >= MAX_ITEMS or scope_count > MAX_ITEMS:
            raise InputError("routing preview exceeds its item or scoped proposal limit; narrow the input")
        config = configs.get("default", {}) | configs.get(kind, {})
        scoped, selected_tags = zip(*(
            propose(scope, kind, config, rules, tags, default, review, precedence, owner_assignees=owner_assignees)
            for scope in scopes
        ), strict=True)
        owners = {row["owner"] for row in scoped}
        sources = {row["owner_source"] for row in scoped}
        routes = {canonical_hash(row["route"]) for row in scoped}
        conflict = len(owners) != 1 or len(routes) != 1 or any(row["status"] == "conflict" for row in scoped)
        triage = any(row["status"] == "triage" for row in scoped)
        reasons = []
        if len(owners) > 1:
            reasons.append("scope_owner_conflict")
            # The same key can be valid and unambiguous within each scope but disagree across scopes.
            # Expose only mapped winning-role evidence here, not arbitrary values from the tag receipt.
            for row, tags_in_scope in zip(scoped, selected_tags, strict=True):
                row["owner_tag_resolution"]["scope_owner_values"] = tags_in_scope
        if len(routes) > 1:
            reasons.append("scope_route_conflict")
        if any(row["status"] == "conflict" for row in scoped):
            reasons.append("scope_review_required")
        if conflict:
            owner_conflicts = []
            for index, row in enumerate(scoped, 1):
                detail = row["owner_tag_resolution"]
                selected_values = detail.get("scope_owner_values", [])
                conflicting = detail["conflicting_values"] or selected_values
                if conflicting or detail["unmapped_keys"] or len(owners) > 1:
                    owner_conflicts.append({"scope_number": index, "owner": row["owner"],
                                            "mapped_values": conflicting, "unmapped_keys": detail["unmapped_keys"]})
            if owner_conflicts:
                extra["owner_conflicts"] = owner_conflicts
        status = "conflict" if conflict else "triage" if triage else "resolved"
        if extra.get("binary_verified") is False:
            reasons.append(BUNDLED_TOOL)
            extra["review_next_step"] = GUIDANCE[BUNDLED_TOOL]
            if status == "resolved":
                status = "review_required"
        if kind == "likely_base_image":
            reasons.append("base_lineage_unverified")
            extra["lineage_verified"] = False
            extra["review_next_step"] = "Ask the image owner to trace this OS package to its build layer."

            # Retain the proposed destination for manual review, but it is not a resolved delivery route.
            if status == "resolved":
                status = "review_required"
        items.append({"id": id_, "fix_kind": kind, "priority": priority,
                      "status": status,
                      "owner": scoped[0]["owner"] if len(owners) == 1 else None,
                      "owner_source": scoped[0]["owner_source"] if len(sources) == 1 else "mixed",
                      "route": None if conflict or triage else scoped[0]["route"],
                      "rule_ids": sorted({id_ for row in scoped for id_ in row["rule_ids"]}),
                      "review_reasons": reasons, "scopes": list(scoped), **extra})

    builds = report.get("base_layers", {}).get("rebuild_recommendations", ())
    components = verified_base_components(report)
    for group in report["queue"]:
        kind, kinds, classifications = classify_group_with_reasons(group, components)
        extra = {}
        if kind == "unclassified":
            unresolved = {reason for _, reason in classifications if reason is not None}
            if len(kinds) > 1:
                unresolved.add("mixed_remediation_kinds")
                extra["component_fix_kinds"] = sorted(kinds)
            extra["unclassified_reasons"] = sorted(unresolved or {"no_evidence"})
        if kind == "bundled_binary" and ("bundled_binary", BUNDLED_TOOL) in classifications:
            extra["binary_verified"] = False
        add(group["id"], kind, group["priority"], action_scopes(group), **extra)
    for build in builds:
        key = [build[field] for field in ("base_manifest_digest", "source_layer_hash", "base_target", "base_owner")]
        scopes = dict.fromkeys(Scope(asset_key(row["asset"]), True, build["base_owner"], base=True)
                              for row in build["components"])
        add("base:" + canonical_hash(key)[:20], "base_rebuild", None, scopes, base_target=build["base_target"])
    for candidate in report.get("retirement_review", {}).get("candidates", ()):
        key = asset_key(candidate["asset"])
        add("retire:" + canonical_hash(key)[:20], "retirement", None, [Scope(key, True)])

    review_items = [{"asset": dict(zip(ASSET_FIELDS, key, strict=True)), "reasons": sorted(reasons)}
                    for key, reasons in sorted(review.items())]
    return {"schema": PREVIEW, "as_of": report["policy"]["as_of"], "queue_sha256": canonical_hash(report["queue"]),
            "resource_tags": tags.info, "items": items, "owner_review": review_items,
            "counts": {"items": len(items), "by_status": dict(sorted(Counter(row["status"] for row in items).items())),
                       "owner_review_assets": len(review_items),
                       "unclassified_by_reason": dict(sorted(Counter(
                           reason for item in items for reason in item.get("unclassified_reasons", ())).items())),
                       "owner_review_by_reason": dict(sorted(Counter(
                           reason for row in review_items for reason in row["reasons"]).items()))}}
