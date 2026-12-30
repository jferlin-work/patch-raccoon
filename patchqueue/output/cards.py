"""Display-only grouping and selection shared by the brief and reader scoring."""

from ..adapters import UNKNOWN_VALUE, file_locator_parts, inspector_language_label
from ..age import age_summary
from ..diagnostics import verification_steps
from ..impact import BOUND_BASES, IMAGE_KINDS, observed
from ..inputs import EC2
from ..triage import P0, P1
from .common import asset_key, image_parts, terminal


def package_labels(nodes):
    labels = set()
    for node in nodes:
        name = terminal(node["name"], limit=None)
        if "version" in node:
            name += "@" + terminal(node["version"], limit=None)
        labels.add(name)
    names = sorted(labels)
    listed = ", ".join(names[:4])
    return f"{listed} (+{len(names) - 4} more in the private JSON output)" if len(names) > 4 else listed


def package_guidance(row):
    context = row.get("package_context", {})
    if options := context.get("reported_fix_versions"):
        advisory = terminal(row["advisory"], limit=None)
        path = f" at {terminal(row['path'], limit=None)}" if row["path"] else ""
        conflict = " The finding also reports no fix available." if context.get("scanner_also_reports_no_fix") else ""
        yield (f"The scanner lists {', '.join(options)} for {advisory}{path}.{conflict} "
               "Check the vendor advisory for your installed release to see whether any applies.")
    if os := context.get("os_support"):
        yield (f"Trivy flags {terminal(os['family'])} {terminal(os['release'])} as past its support window. "
               "Check vendor or extended-support coverage. If coverage has ended, plan a move to a supported release.")
    if dep := context.get("dependency"):
        target = terminal(dep["target"], limit=None)
        source = "Trivy"
        if context.get("build_graph_match") == "exact_installed_copy":
            source = "The image build graph"
            yield "The build graph matches this installed path and version in the same platform image."
        if parents := dep.get("parents"):
            yield f"In {target}, these packages depend on this copy: {package_labels(parents)}."
        if dep["package"].get("relationship") == "direct":
            yield (f"{source} marks this as a direct dependency in {target}. "
                   "Check its version range in the project or workspace manifest.")
        if direct := dep.get("direct_introducers"):
            yield (f"From {target}, trace this copy to {package_labels(direct)}. "
                   "Check the allowed ranges in the project or workspace manifest.")
        elif dep["package"].get("relationship") != "direct":
            yield f"Use the project dependency tree for {target} to locate the declaration you control."
        if dep.get("search_limited"):
            yield f"Check the full dependency tree for {target}. The report exceeded the lookup limit."
    elif row["evidence_kind"] == "declared_manifest":
        yield "Check the source manifest and lockfile to see which dependency selects this version."
    elif context.get("build_graph_match") == "unconfirmed":
        yield "The supplied build evidence could not identify a parent for this installed copy. Check its source declaration."
    elif row["evidence_kind"] == "installed":
        yield "Trace this installed copy to the dependency declaration or build that supplied it."
    elif row["evidence_kind"] == "binary":
        yield "Locate the build or upstream distribution that supplied this binary."


def no_fix_card_key(group, history_state):
    """A presentation key only; never imply a shared operational change without routing evidence."""
    if (group["action"] not in {"MITIGATE", "VERIFY_FIX"} or group["change_target"]
            or group["fixed_version"] is not None or len(group["advisories"]) != 1
            or any("fix_observation" in row or "unverified_resource" in row for row in group["evidence"])):
        return ("action", group["id"])
    evidence = frozenset(
        (row["scanner"], row["asset"]["kind"], row["manager"], row["arch"], row["epoch"], row["release"],
         row["reported_version"], row["path"], row["remediation_surface"], row["severity"], row["priority"],
         row.get("affected_cpe"), tuple(row["reasons"]), tuple(package_guidance(row)),
         bool(row.get("source_layer_hash")), row["remediation_evidence"]["basis"],
         row["workload_live_confirmed"], row["asset_live_positive"], row.get("image_identity_basis"),
         row["exposure"], row["criticality"], row["privileged"], row.get("age_source"))
        for row in group["evidence"]
    )
    return (group["action"], group["priority"], group["owner"], group["package"], group["evidence_kind"],
            group["advisories"][0], group["overdue_findings"], group["sla_unknown_age_findings"],
            history_state, tuple(group["verification_steps"]), evidence)


def image_copy(row, *, allow_installed_python=False):
    """Comparable copy coordinates, without conflating different scanner or path evidence."""
    if (row["remediation_surface"] not in {"container_image_build", "ecr_image_build"}
            or row["remediation_evidence"]["basis"] not in BOUND_BASES or "unverified_resource" in row):
        return None
    manager, arch = row["manager"], row["arch"]
    installed_python = (
        allow_installed_python and row["scanner"] == "inspector" and row["evidence_kind"] == "installed"
        and inspector_language_label(manager, "installed") == "PYTHON"
    )
    if any(not value or value.lower() in UNKNOWN_VALUE for value in
           (row["package"], manager, row["reported_version"], row["advisory"])):
        return None
    if not (installed_python and arch is None) and (not arch or arch.lower() in UNKNOWN_VALUE):
        return None
    if (row["path"] is not None and not file_locator_parts(row["path"])
            or row["epoch"] is not None and type(row["epoch"]) is not int
            or row["release"] is not None and not isinstance(row["release"], str)):
        return None
    # The installed metadata, not the scanner's Python alias, identifies this copy.
    return (row["scanner"], row["package"], "PYTHON" if installed_python else manager, arch,
            row["epoch"], row["reported_version"],
            row["release"], row["path"], row["evidence_kind"], row.get("source_layer_hash"), row.get("affected_cpe"))


def patch_card_key(group, history_state):
    """Only compare reports for one OS package on one digest, never a whole build target."""
    separate = ("action", group["id"])
    if group["assets"] != 1:
        return separate
    copies = set()
    workloads = set()
    for row in group["evidence"]:
        if row["evidence_kind"] != "os_database" and not (row["scanner"] == "inspector" and row["manager"] == "OS"):
            return separate
        copy = image_copy(row)
        if not copy:
            return separate
        copies.add((asset_key(row["asset"]), copy))
        workloads.add((row["workload"], row["owner"], row["change_target"], row.get("image_identity_basis")))
    if len(copies) != 1:
        return separate
    return ("image_package", copies.pop(), frozenset(workloads), history_state)


def unmatched_patch_key(group, history_state):
    """Match a candidate, not a build. A stale, inferred or inactive mapping is not a missing mapping."""
    if group["assets"] != 1 or group["owner"] or group["change_target"]:
        return None
    evidence = set()
    for row in group["evidence"]:
        if (row["context_state"] != "missing" or row["workload"] or row["workload_live_confirmed"]
                or row.get("image_identity_basis") or "fix_observation" in row):
            return None
        copy = image_copy(row, allow_installed_python=True)
        if not copy:
            return None
        asset = row["asset"]
        repository, digest = image_parts(asset["id"])
        if not repository or not digest:
            return None
        evidence.add((asset["kind"], asset["account"], asset["region"], repository, copy,
                      row["remediation_evidence"]["basis"],
                      row["severity"], row["priority"], row["kev"], tuple(row["reasons"]), row["asset_live_positive"],
                      tuple(package_guidance(row)), row.get("age_source")))
    return (group["fixed_version"], group["priority"], history_state, group["overdue_findings"],
            group["sla_unknown_age_findings"], tuple(group["verification_steps"]), frozenset(evidence))


def brief_card(siblings):
    first = siblings[0]
    if len(siblings) == 1 or first["action"] != "PATCH":
        return first
    # Queue order supplies the most urgent timing, not a preferred fix. Keep all IDs and
    # count each finding once even if several workloads or targets reference it.
    rows = [row for group in siblings for row in group["evidence"]]
    findings = {row["finding_ref"]: row for row in rows}
    age = age_summary(findings.values(), first["overdue_findings"] is not None)
    sla = age.get("sla", {})
    assets = {asset_key(row["asset"]) for row in rows}
    multiple_fixes = len(assets) == 1
    return dict(first, fixed_version=None if multiple_fixes else first["fixed_version"],
                multiple_fixes=multiple_fixes, evidence=rows, findings=len(findings), assets=len(assets),
                overdue_findings=sla.get("overdue_findings"), sla_unknown_age_findings=sla.get("unknown_age_findings"),
                verification_steps=verification_steps(rows))


BRIEF_FIX_LIMIT = 8


def brief_fix_urgency(row):
    return row["priority"], row["kev"] is not True


def brief_card_actions(group, siblings):
    """The original actions whose IDs are printed on this card, in display order."""
    if group.get("multiple_fixes"):
        ordered = sorted(siblings, key=lambda item: min(map(brief_fix_urgency, item["evidence"])))
        return ordered[:BRIEF_FIX_LIMIT]
    if group["action"] == "PATCH":
        return siblings[:BRIEF_FIX_LIMIT]
    return siblings[:1]


def brief_card_sets(queue, history):
    cards = {}
    for group in queue:
        state = history.get(group["id"], {}).get("state")
        key = patch_card_key(group, state) if group["action"] == "PATCH" else no_fix_card_key(group, state)
        cards.setdefault(key, []).append(group)
    # Keep a multi-fix card intact. Only pool single candidates after that first pass.
    combined, result = {}, []
    for siblings in cards.values():
        group = siblings[0]
        if len(siblings) == 1 and group["action"] == "PATCH":
            key = unmatched_patch_key(group, history.get(group["id"], {}).get("state"))
            if key is not None:
                if key in combined:
                    combined[key].append(group)
                    continue
                combined[key] = siblings
        result.append(siblings)
    return result


def action_scope_keys(group):
    # Display scopes omit stale workload names; count underlying identities instead.
    return {(asset_key(row["asset"]), row["workload"]) for row in group["evidence"]}


def ec2_card(group):
    return all(row["asset"]["kind"] == EC2 for row in group["evidence"])


def brief_sections(card_sets, inventory):
    """Urgency wins before either the deployment partition or the card limit."""
    now, next_up, primary, hosts, inferred, unconfirmed = [], [], [], [], [], []
    for siblings in card_sets:
        first = siblings[0]
        if first["priority"] == P0:
            now.append(siblings)
        elif first["priority"] == P1:
            next_up.append(siblings)
        elif ec2_card(first):
            hosts.append(siblings)
        elif inventory != "provided" or any(
            row["asset"]["kind"] not in IMAGE_KINDS or observed(row) for row in first["evidence"]
        ):
            primary.append(siblings)
        elif any(row["workload_live_confirmed"] for row in first["evidence"]):
            inferred.append(siblings)
        else:
            unconfirmed.append(siblings)
    return [(None, now + next_up), (None, primary), ("EC2 host changes", hosts),
            ("Images with only platform-inferred matches", inferred),
            ("Images without a confirmed workload", unconfirmed)]


def brief_selection(report):
    history = report.get("delta", {}).get("actions")
    changes = history["changes"] if history and history["state"] == "compared" else {}
    card_sets = brief_card_sets(report["queue"], changes)
    sections = brief_sections(card_sets, report["sources"]["inventory"])
    selected, headings = [], {}
    limit = report["policy"]["top"]
    for title, section in sections:
        if title and section:
            headings[len(selected)] = title
        selected.extend(section[:limit - len(selected)])
        if len(selected) == limit:
            break
    return card_sets, sections, selected, headings
