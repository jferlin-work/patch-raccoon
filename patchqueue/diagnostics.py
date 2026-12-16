"""Explain common cases where a scanner's package location changes the next check."""

from collections import Counter, defaultdict

from .adapters import INSPECTOR_MANAGER_ALIASES, NODE_MANAGERS, PYTHON_DIST_SEP, PYTHON_MANAGERS, inspector_generic_executable
from .inputs import ECR

BUNDLED_TOOL = "generic_executable_unverified"
BUNDLED_TOOL_NEXT = "Verify which tool ships this copy, then update the upstream tool release (for example the Docker or Helm version) if a fix is available"

GUIDANCE = {
    BUNDLED_TOOL: BUNDLED_TOOL_NEXT + ".",
    "declared_installed_versions_differ": "Compare the declaration with the installed copies on this asset. Check their paths and environments before selecting a fix.",
    "dependency_bundled_in_npm": "Verify the copy shipped inside npm. Check whether an npm or base-image update addresses that bundled copy.",
    "image_kernel_package_scope": "Verify whether this finding concerns image headers or a shipped package, and check the host kernel separately.",
}


SURFACE_CHECKS = {
    "ecr_image_build": "Find the build that supplies this copy and rescan its replacement platform digest.",
    "ec2_instance_package": "Verify the host package after patching the instance or replacing it from a rebuilt AMI.",
    "container_image_build": "Locate the package in the image build and rescan the replacement digest.",
    "host_package": "Verify the package on the target host after the change.",
    "application_dependency": "Trace the dependency to its source manifest or bundled copy and check the rebuilt artifact.",
    "filesystem_artifact": "Identify which build ships the scanned path and check the replacement artifact.",
    "verify_artifact_source": "Bind this scan to a specific artifact before assigning a rollout.",
}


def verification_steps(members):
    # Action is part of the group key. Availability evidence can differ among members.
    action = members[0]["action"]
    unavailable = 0
    checks = []
    for row in members:
        context = row["remediation_evidence"]
        if context["basis"] == "inspector_image_without_digest_binding":
            checks.append("Verify the registry, repository and platform digest before matching a deployment.")
        if action == "PATCH" and (row["evidence_kind"] == "declared_manifest"
                                  or "manifest_provenance_unknown" in row["reasons"]):
            checks.append("Check the version actually installed in the affected build or host.")
        checks.extend(GUIDANCE[code] for code in row.get("diagnostic_codes", ()))
        if action != "PATCH":
            unavailable += "package_fix_reported_unavailable" in row["reasons"]
            if row["remediation_surface"] == "verify_artifact_source":
                checks.append("Identify the scanned artifact before selecting a change.")
            continue
        checks.append(SURFACE_CHECKS[row["remediation_surface"]])
        if context.get("rollout_observation") == "ecs_running_image_digest":
            checks.append("After rollout, confirm that the intended running ECS containers report the replacement digest.")
        elif row["workload_live_confirmed"] and row["remediation_surface"] in {"ecr_image_build", "container_image_build"}:
            checks.append("After rollout, verify the replacement digest in the workload's runtime inventory.")
    if action != "PATCH":
        if "fix_scope_unverified" in members[0]["reasons"]:
            checks.append("Fix reports disagree. Check whether they refer to the same package copy "
                          "and compare the source claims before selecting a version.")
        elif "fix_observation" in members[0]:
            checks.append("Fix reports disagree for this package copy and advisory. "
                          "Compare the source findings before selecting a version.")
        elif unavailable == len(members):
            checks.append("The scanner reports that a version fix is unavailable for this package.")
        elif unavailable:
            checks.append("Some observations mark a version fix unavailable. "
                          "The others give no confirmed fixed version.")
        else:
            checks.append("The report gives no confirmed fixed version for this package.")
        checks.append("Check the installed copy and version against the vendor advisory for this release.")
        if action == "MITIGATE":
            checks.append("If the advisory documents a temporary protection, review it for this workload. "
                          "If approved and applied, verify its effective setting or behavior on the affected "
                          "workload and record the result. Otherwise, leave mitigation unverified.")
        else:
            checks.append("Schedule a patch only if the advisory identifies a fixed version for this release.")
    return list(dict.fromkeys(checks))


def comparison_key(record):
    pkg = record.package
    manager = (pkg.manager or "").upper()
    if record.source == "inspector":
        manager = INSPECTOR_MANAGER_ALIASES.get(manager, manager)
    if manager in PYTHON_MANAGERS or manager == "PYPI":
        return record.source, record.asset, "python", PYTHON_DIST_SEP.sub("-", pkg.name).lower()
    if manager in NODE_MANAGERS:
        return record.source, record.asset, "node", pkg.name
    if manager:
        return record.source, record.asset, manager, pkg.name
    return None


def package_diagnostics(records):
    # Compare recorded versions within one scanner and exact asset. Different
    # installation roots may legitimately carry different copies.
    opposite = {"declared_manifest": "installed", "installed": "declared_manifest"}
    versions = defaultdict(set)
    for record in records:
        pkg = record.package
        if record.identity_exact and pkg.evidence_kind in opposite:
            key = comparison_key(record)
            if key:
                versions[key, pkg.evidence_kind].add(pkg.version)

    observations = []
    counts = Counter()
    for record in records:
        pkg = record.package
        codes = []
        if (record.source == "inspector" and record.identity_exact and pkg.manager == "GENERIC"
                and pkg.evidence_kind == "unknown" and inspector_generic_executable(pkg.path)):
            codes.append(BUNDLED_TOOL)
        if record.identity_exact and pkg.evidence_kind in opposite:
            other = versions.get((comparison_key(record), opposite[pkg.evidence_kind]))
            if other and pkg.version not in other:
                codes.append("declared_installed_versions_differ")
        if pkg.path and (pkg.manager or "").upper() in NODE_MANAGERS and pkg.evidence_kind == "installed":
            path = "/" + pkg.path.replace("\\", "/").lstrip("/")
            if "/../" not in path and path.endswith("/node_modules/npm/node_modules/" + pkg.name + "/package.json"):
                codes.append("dependency_bundled_in_npm")
        if (record.source == "inspector" and record.asset.kind == ECR and pkg.manager == "OS"
                and pkg.name in {"linux", "kernel", "kernel-core", "kernel-headers", "linux-libc-dev", "linux-headers"}):
            codes.append("image_kernel_package_scope")
        if codes:
            observations.append(codes)
            counts.update(codes)
        else:
            observations.append(())
    summary = {code: {"package_observations": counts[code], "next_check": GUIDANCE[code]}
               for code in sorted(counts)}
    return observations, summary
