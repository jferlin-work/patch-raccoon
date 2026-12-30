"""Convert a scoped local Artifact Analysis v1 JSON export to Raccoon's portable input."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from .private_files import save_new
from patchqueue.adapters import (
    GCP_SOURCE, MAX_GCP_BASE_IMAGES, MAX_GCP_LAYER_COMMAND, MAX_GCP_LAYER_INDEX,
    MAX_GCP_LAYER_TOKEN, SEVERITIES, fix, validate_gcp_layer_details,
)
from patchqueue.inputs import (
    GCP_IMAGE_PATTERN as IMAGE_PATTERN,
    MAX_JSON_BYTES,
    InputError,
    obj,
    optional_bool,
    optional_string,
    read_json_value,
    rows,
    string,
)

IMAGE = re.compile(IMAGE_PATTERN)
OCCURRENCE = re.compile(r"projects/([^/]+)(?:/locations/[^/]+)?/occurrences/[^/]+")
NOTE = re.compile(r"projects/[^/]+(?:/locations/[^/]+)?/notes/([A-Za-z0-9_.:-]+)")
DEFAULT_SEVERITIES = {None, "", "SEVERITY_UNSPECIFIED"}


def occurrence_rows(document):
    if isinstance(document, list):
        for item in rows(document, "export"):
            if "vulnerabilities" in item and "kind" not in item:
                yield from occurrence_rows(item)
            else:
                yield item
        return
    data = obj(document, "export")
    if data.get("nextPageToken"):
        raise InputError("Incomplete REST page: collect all pages into one occurrence array.")
    if data.get("unreachable", []) != []:
        raise InputError("Incomplete REST response: one or more source locations were unreachable.")
    if set(data) <= {"occurrences", "nextPageToken", "unreachable"} and "occurrences" in data:
        yield from rows(data["occurrences"], "occurrences")
    elif "vulnerabilities" in data:
        groups = obj(data["vulnerabilities"], "vulnerabilities")
        for group in groups.values():
            yield from rows(group, "vulnerabilities group")
    else:
        raise InputError("Expected an occurrence array, REST occurrences object, or gcloud vulnerability groups.")


def version(value):
    item = obj(value, "version")
    if item.get("kind") not in (None, "NORMAL"):
        raise InputError("Expected a concrete package version.")
    name = string(item.get("name"), "version.name")
    revision = optional_string(item.get("revision") or None, "version.revision")
    epoch = item.get("epoch", 0)
    if type(epoch) is not int or epoch < 0:
        raise InputError("Invalid package epoch.")
    return (f"{epoch}:" if epoch else "") + name + (f"-{revision}" if revision else "")


def patch_evidence(issue, affected_package, occurrence_available):
    """Retain the reported scope without offering a cross-package or cross-CPE upgrade."""
    target = issue.get("fixedVersion")
    available = optional_bool(issue.get("fixAvailable"), "package.fixAvailable")
    evidence = {}
    for key, field in (("affectedCpeUri", "affected_cpe"), ("fixedCpeUri", "fixed_cpe"),
                       ("fixedPackage", "fixed_package")):
        value = issue.get(key)
        if value not in (None, ""):
            evidence[field] = string(value, "package." + key)
    maximum = isinstance(target, dict) and target.get("kind") == "MAXIMUM"
    denied = available is False or occurrence_available is False
    if denied or maximum:
        evidence["fixed_version"] = "no fix"
    if (not target or maximum or evidence.get("fixed_package", affected_package) != affected_package
            or ("fixed_cpe" in evidence and evidence["fixed_cpe"] != evidence.get("affected_cpe"))):
        return evidence
    # A contradictory version is evidence only, even for older portable readers.
    candidate = version(target)
    if not denied:
        evidence["fixed_version"] = candidate
    elif fix(candidate):
        evidence["disputed_version"] = candidate
    return evidence


def severity(issue, vulnerability):
    for value in (issue.get("effectiveSeverity"), vulnerability.get("effectiveSeverity"),
                  vulnerability.get("severity")):
        if value == "MINIMAL":
            return "INFORMATIONAL"
        if value in SEVERITIES:
            return value
        if value not in DEFAULT_SEVERITIES:
            return "UNTRIAGED"
    return "UNTRIAGED"


RAW_LAYER_KEYS = frozenset({"index", "diffId", "chainId", "command", "baseImages"})
RAW_BASE_IMAGE_KEYS = frozenset({"name", "repository", "registry", "layerCount"})


def parse_layer_details(raw):
    """Validate and normalize Grafeas v1 FileLocation.layerDetails without inferring rebuild targets."""
    if raw is None:
        return None
    item = obj(raw, "package.fileLocation.layerDetails")
    if not set(item) <= RAW_LAYER_KEYS:
        raise InputError("Unsupported layerDetails fields.")
    result = {}
    if "index" in item and item["index"] is not None:
        idx = item["index"]
        if type(idx) is not int or not 0 <= idx <= MAX_GCP_LAYER_INDEX:
            raise InputError(f"layerDetails.index: expected an integer from 0 to {MAX_GCP_LAYER_INDEX}.")
        result["index"] = idx
    for src, dst in (("diffId", "diff_id"), ("chainId", "chain_id")):
        value = item.get(src)
        if value not in (None, ""):
            token = string(value, f"layerDetails.{src}")
            if len(token) > MAX_GCP_LAYER_TOKEN or "\x00" in token:
                raise InputError(f"layerDetails.{src}: expected a bounded string without NUL bytes.")
            result[dst] = token
    if "command" in item and item["command"] is not None:
        cmd = item["command"]
        if not isinstance(cmd, str) or len(cmd) > MAX_GCP_LAYER_COMMAND or "\x00" in cmd:
            raise InputError("layerDetails.command: expected a bounded string without NUL bytes.")
        if cmd != "":
            result["command"] = cmd
    if "baseImages" in item and item["baseImages"] is not None:
        raw_bases = item["baseImages"]
        if not isinstance(raw_bases, list) or len(raw_bases) > MAX_GCP_BASE_IMAGES:
            raise InputError(f"layerDetails.baseImages: expected up to {MAX_GCP_BASE_IMAGES} base images.")
        bases = []
        for entry in raw_bases:
            base = obj(entry, "layerDetails.baseImages")
            if not set(base) <= RAW_BASE_IMAGE_KEYS:
                raise InputError("Unsupported layerDetails.baseImages fields.")
            cleaned = {}
            for key in ("name", "repository", "registry"):
                value = base.get(key)
                if value not in (None, ""):
                    token = string(value, f"layerDetails.baseImages.{key}")
                    if len(token) > MAX_GCP_LAYER_TOKEN or "\x00" in token:
                        raise InputError(f"layerDetails.baseImages.{key}: expected a bounded string without NUL bytes.")
                    cleaned[key] = token
            if "layerCount" in base and base["layerCount"] is not None:
                count = base["layerCount"]
                if type(count) is not int or not 0 <= count <= MAX_GCP_LAYER_INDEX:
                    raise InputError(
                        f"layerDetails.baseImages.layerCount: expected an integer from 0 to {MAX_GCP_LAYER_INDEX}."
                    )
                cleaned["layer_count"] = count
            if cleaned:
                bases.append(cleaned)
        if bases:
            result["base_images"] = bases
    return result or None


def convert(document, image):
    image = image.removeprefix("https://")
    if not IMAGE.fullmatch(image):
        raise InputError("Use an exact Artifact Registry image with a full sha256 digest, not a tag.")
    project = image.split("/")[1]
    counts = {"vulnerability_occurrences": 0, "other_occurrences_skipped": 0, "package_records": 0}
    findings, seen = {}, set()
    for row in occurrence_rows(document):
        kind = string(row.get("kind"), "occurrence.kind")
        if kind != "VULNERABILITY":
            if "vulnerability" in row:
                raise InputError("Conflicting occurrence kind.")
            counts["other_occurrences_skipped"] += 1
            continue
        match = OCCURRENCE.fullmatch(string(row.get("name"), "occurrence.name"))
        asset = string(row.get("resourceUri"), "occurrence.resourceUri")
        if not match or match[1] != project or asset.removeprefix("https://") != image:
            raise InputError("Occurrence does not match the requested image digest and project.")
        origin = match[0]
        if origin in seen:
            raise InputError("Duplicate occurrence. Check page boundaries and export scope.")
        seen.add(origin)
        note = NOTE.fullmatch(string(row.get("noteName"), "occurrence.noteName"))
        if not note:
            raise InputError("Missing valid advisory note identity.")
        vulnerability = obj(row.get("vulnerability"), "vulnerability")
        assessments = vulnerability.get("vexAssessment")
        if assessments and obj(assessments, "vexAssessment").get("state") not in (None, "AFFECTED"):
            raise InputError("A publisher VEX state needs review before this export can be ranked.")
        packages = list(rows(vulnerability.get("packageIssue"), "packageIssue"))
        if not packages:
            raise InputError("Vulnerability occurrence lacks package details.")
        counts["vulnerability_occurrences"] += 1
        occurrence_available = optional_bool(vulnerability.get("fixAvailable"), "vulnerability.fixAvailable")
        for issue in packages:
            name = string(issue.get("affectedPackage"), "package.affectedPackage")
            installed = version(issue.get("affectedVersion"))
            manager = optional_string(issue.get("packageType"), "package.packageType")
            patch = patch_evidence(issue, name, occurrence_available)
            locations = list(rows(issue.get("fileLocation", []), "package.fileLocation"))
            by_path = {}
            for loc in locations:
                value = loc.get("filePath")
                optional_string(value, "package.fileLocation.filePath")  # Validate without trimming the path.
                by_path.setdefault(value, []).append(parse_layer_details(loc.get("layerDetails")))
            if not by_path:
                by_path[None] = [None]
            for path, layer_list in by_path.items():
                # Keep the source occurrence for lookup; hash package evidence to keep IDs stable across row order.
                key = [name, installed, manager, patch.get("affected_cpe"), path]
                identifier = origin + ":" + sha256(json.dumps(key).encode()).hexdigest()[:24]
                package = {"name": name, "reported_version": installed, "evidence_kind": "unknown"}
                package.update(patch)
                package.update({k: v for k, v in (("manager", manager), ("path", path)) if v is not None})
                unique_layers = {}
                for entry in layer_list:
                    if entry is not None:
                        unique_layers[json.dumps(entry, sort_keys=True, separators=(",", ":"))] = entry
                if unique_layers:
                    package["layer_details"] = validate_gcp_layer_details(
                        list(unique_layers.values()), "package.layer_details"
                    )
                    if any(entry is None for entry in layer_list):
                        package["layer_details_incomplete"] = True
                finding = {"id": identifier, "advisory": note[1], "severity": severity(issue, vulnerability),
                           "asset": {"resource_type": "CONTAINER_IMAGE", "resource_id": image}, "package": package}
                if identifier in findings and findings[identifier] != finding:
                    raise InputError("Conflicting package observations within one occurrence.")
                findings[identifier] = finding
    if not findings and counts["other_occurrences_skipped"]:
        raise InputError("No vulnerability occurrences in the supplied metadata. Export VULNERABILITY details.")
    counts["package_records"] = len(findings)
    return {"format": "patch-raccoon/v1", "source": GCP_SOURCE,
            "findings": [findings[key] for key in sorted(findings)],
            "conversion": {"scope": "supplied_occurrences_only", **counts}}, counts


def write_portable(stream, report):
    # The private temporary file is only published if the ranker can read its full JSON.
    size = 0
    for chunk in json.JSONEncoder(indent=2, ensure_ascii=True).iterencode(report):
        size += len(chunk)  # The encoder emits ASCII; bytes and characters agree.
        if size > MAX_JSON_BYTES:
            raise InputError("Converted JSON exceeds the findings input limit. Export a narrower set of occurrences.")
        stream.write(chunk)


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, allow_abbrev=False)
    parser.add_argument("export", type=Path)
    parser.add_argument("--image", required=True)
    parser.add_argument("--output-name", default="gcp-portable", help="new local filename stem under private/")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", args.output_name):
        parser.error("Use a simple output name containing letters, numbers, _ or -.")
    try:
        report, counts = convert(read_json_value(args.export), args.image)
        output = save_new(args.output_name + ".json", lambda stream: write_portable(stream, report))
    except (OSError, InputError, TypeError, RecursionError) as exc:
        # Input helpers can include a private filename in an error; don't echo the input path.
        if isinstance(exc, InputError) and str(exc).startswith(f"{args.export}:"):
            exc = "Cannot read a bounded local JSON export."
        elif not isinstance(exc, InputError):
            exc = "Invalid JSON fields or private output unavailable."
        print(f"Conversion failed: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {output}: {json.dumps(counts, sort_keys=True)}. Coverage has not been verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
