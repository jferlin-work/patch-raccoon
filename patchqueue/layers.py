"""Relate ECR package observations to an independently verified base build."""

from collections import defaultdict
from dataclasses import asdict
from typing import NamedTuple

from .adapters import UNKNOWN_VALUE, file_locator_parts
from .inputs import DIGEST, ECR, InputError, complete_rows, read_json, string
from .inventory import scoped_image


class BaseBuild(NamedTuple):
    owner: str
    target: str
    manifest_digest: str


def digest(value, label):
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise InputError(f"{label}: expected a sha256 digest")
    return value


def read_lineage(path):
    document = read_json(path)
    if document.get("format") != "patch-raccoon/base-lineage/v1":
        raise InputError("base lineage: unsupported format")
    bindings = {}
    for row in complete_rows(document, "bindings", path):
        image = scoped_image(row, row.get("repository"), row.get("platform_digest"))
        layer = digest(row.get("source_layer_hash"), "binding.source_layer_hash")
        base = BaseBuild(string(row.get("base_owner"), "binding.base_owner"),
                         string(row.get("base_target"), "binding.base_target"),
                         digest(row.get("base_manifest_digest"), "binding.base_manifest_digest"))
        if any(label.casefold() in UNKNOWN_VALUE | {"unassigned"} for label in (base.owner, base.target)):
            raise InputError("base lineage: supply a known base owner and build target")
        key = image, layer
        if key in bindings and bindings[key] != base:
            raise InputError("base lineage: conflicting builds for the same platform image and layer")
        bindings[key] = base
    return bindings


def shared_unbound_layers(layers, bindings):
    """Point to shared scanner observations without inferring a shared build."""
    advisories = []
    for layer, group in sorted(layers.items()):
        by_image = defaultdict(list)
        for record in group:
            path = record.package.path
            if (record.asset, layer) in bindings or (path is not None and not file_locator_parts(path)):
                continue
            by_image[record.asset].append(record)
        if len(by_image) < 2:
            continue
        advisories.append({
            "source_layer_hash": layer,
            "platform_images": len(by_image),
            "distinct_findings": len({row.ref for rows in by_image.values() for row in rows}),
            "images": [{"asset": asdict(asset), "finding_refs": sorted({row.ref for row in rows})}
                       for asset, rows in sorted(by_image.items())],
        })
    return advisories


def layer_report(records, path):
    bindings = read_lineage(path) if path is not None else {}
    matched = set()
    layers, builds = defaultdict(list), defaultdict(list)
    total = missing_layer = unbound = 0
    for record in records:
        package = record.package
        if record.source != "inspector" or record.asset.kind != ECR or package.manager != "OS":
            continue
        total += 1
        layer = package.source_layer_hash
        if layer is None:
            missing_layer += 1
            continue
        if not record.identity_exact:
            unbound += 1
            continue
        layers[layer].append(record)
        key = record.asset, layer
        if key in bindings:
            matched.add(key)
            if package.fixed and record.has_groupable_package:
                builds[bindings[key], layer].append(record)

    summaries = [{"source_layer_hash": layer, "package_observations": len(group),
                  "distinct_findings": len({r.ref for r in group}), "platform_images": len({r.asset for r in group})}
                 for layer, group in sorted(layers.items())]
    recommendations = []
    for (base, layer), group in sorted(builds.items()):
        # Always retain the finding and image for each proposed component fix. A PARTIAL finding
        # may have another unfixable package in the same layer which remains in the main queue.
        components = [{"asset": asdict(r.asset), "finding_ref": r.ref, "advisory": r.advisory,
                       "package": r.package.name, "reported_version": r.package.version,
                       "arch": r.package.arch, "epoch": r.package.epoch, "release": r.package.release,
                       "path": r.package.path, "fixed_version": r.package.fixed}
                      for r in sorted(group, key=lambda record: (record.ref, record.asset))]
        recommendations.append({"action": "REBUILD_BASE", "base_owner": base.owner, "base_target": base.target,
                                "base_manifest_digest": base.manifest_digest, "source_layer_hash": layer,
                                "platform_images": len({r.asset for r in group}), "components": components})
    return {"os_package_observations": total, "without_valid_source_layer": missing_layer,
            "with_layer_but_unbound_image": unbound, "layers": summaries, "rebuild_recommendations": recommendations,
            "unmatched_bindings": len(bindings) - len(matched),
            "unbound_shared_layers": shared_unbound_layers(layers, bindings)}
