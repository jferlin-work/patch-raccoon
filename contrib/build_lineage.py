"""Build a private lineage map from reviewed build receipts and local OCI metadata."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys
from urllib.parse import unquote

from patchqueue.__main__ import atomic_output
from patchqueue.adapters import UNKNOWN_VALUE
from patchqueue.ecr import REFERENCE, registry_host
from patchqueue.inputs import DIGEST, InputError, complete_rows, obj, read_json, rows, string


class EvidenceError(ValueError):
    """Fixed diagnostic without identifiers from private evidence."""


OCI = "application/vnd.oci.image."
LAYERS = {OCI + "layer.v1.tar" + suffix for suffix in ("", "+gzip", "+zstd")}


def exact_string(value, label):
    result = string(value, label)
    if result != value or any(ord(char) < 32 or ord(char) == 127 for char in result):
        raise EvidenceError("An identity or route contains whitespace padding or a control character.")
    return result


def digest(value):
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise EvidenceError("Expected an immutable SHA-256 digest.")
    return value


def check_image_pin(reference, expected):
    # Docker references and image package URLs may carry a digest in the name too.
    path = unquote(reference).split("?", 1)[0].split("#", 1)[0]
    _, separator, version = path.rpartition("@")
    if separator and version.lower().startswith(("sha256:", "sha384:", "sha512:")) and version != expected:
        raise EvidenceError("An embedded image digest contradicts the reviewed SHA-256 identity.")


def blob(directory, identifier):
    hex_digest = digest(identifier).split(":")[1]
    path = directory / hex_digest
    if path.is_symlink():
        raise EvidenceError("Supply regular metadata blobs inside the local sha256 directory.")
    return read_json(path, expected_sha256=hex_digest)


def descriptor(value, media_types):
    desc = obj(value, "descriptor")
    size = desc.get("size")
    if desc.get("mediaType") not in media_types or type(size) is not int or size < 0:
        raise EvidenceError("Unsupported OCI descriptor media type or size.")
    return desc["mediaType"], digest(desc.get("digest")), size


@dataclass
class PlatformImage:
    annotations: dict
    platform: tuple
    layers: list
    diff_ids: list


def load_image(directory, identifier):
    manifest = blob(directory, identifier)
    if (manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != OCI + "manifest.v1+json"
            or "artifactType" in manifest or "subject" in manifest):
        raise EvidenceError("Supply a runnable OCI platform manifest for both final and base images.")
    _, config_id, size = descriptor(manifest.get("config"), {OCI + "config.v1+json"})
    config = blob(directory, config_id)
    if (directory / config_id.split(":")[1]).stat().st_size != size:
        raise EvidenceError("Config descriptor size differs from the local blob.")
    root = obj(config.get("rootfs"), "rootfs")
    if config.get("os") != "linux" or root.get("type") != "layers":
        raise EvidenceError("Only Linux OCI images with a layered root filesystem are supported.")
    platform = ("linux", exact_string(config.get("architecture"), "architecture"), config.get("variant"))
    if (platform[1] == "unknown" or (platform[2] is not None and not isinstance(platform[2], str))
            or "os.version" in config or "os.features" in config):
        raise EvidenceError("Unsupported or ambiguous image platform.")
    layers = [descriptor(layer, LAYERS) for layer in rows(manifest.get("layers"), "layers")]
    ids = root.get("diff_ids")
    if not isinstance(ids, list) or len(ids) != len(layers) or not layers:
        raise EvidenceError("Expected an ordered DiffID for each layer of a nonempty image.")
    diff_ids = [digest(value) for value in ids]
    by_blob = {}
    for (media, layer, _), diff_id in zip(layers, diff_ids, strict=True):
        if ((media == OCI + "layer.v1.tar" and layer != diff_id)
                or by_blob.setdefault(layer, diff_id) != diff_id):
            raise EvidenceError("An image assigns inconsistent uncompressed identities to a layer.")
    return PlatformImage(obj(manifest.get("annotations", {}), "annotations"), platform, layers, diff_ids)


def inherited_hashes(final, base):
    n = len(base.layers)
    if final.platform != base.platform or final.layers[:n] != base.layers or final.diff_ids[:n] != base.diff_ids:
        raise EvidenceError("Final image does not inherit the complete base prefix on the same platform.")
    inherited = {layer[1] for layer in base.layers} | set(base.diff_ids)
    appended = {layer[1] for layer in final.layers[n:]} | set(final.diff_ids[n:])
    return inherited - appended, len(inherited & appended)


def project_image(reference):
    host, _, suffix = exact_string(reference, "image").partition("/")
    registry, image = registry_host(host), REFERENCE.fullmatch(suffix)
    if not registry or not image or not image["pin"] or suffix != image["repo"] + "@" + image["pin"]:
        raise EvidenceError("Supply an ECR repository pinned to one platform digest without a tag.")
    return (host + "/" + image["repo"], *registry.groups(), image["repo"], image["pin"])


def read_rows(path, kind):
    doc = read_json(path)
    if doc.get("format") != f"patch-raccoon/build-{kind}/v1":
        raise EvidenceError("Unrecognized build receipts or routes format.")
    return complete_rows(doc, kind, path)


def routes(path):
    accepted = {}
    for row in read_rows(path, "routes"):
        key = (exact_string(row.get("image_repository"), "image_repository"), exact_string(row.get("builder_id"), "builder_id"),
               exact_string(row.get("build_type"), "build_type"), exact_string(row.get("base_uri"), "base_uri"),
               digest(row.get("base_digest")))
        route = tuple(exact_string(row.get(k), k) for k in ("base_owner", "base_target"))
        if key in accepted or any(v.casefold() in UNKNOWN_VALUE | {"unassigned"} for v in route):
            raise EvidenceError("Supply one known owner and target per reviewed route.")
        base_name = exact_string(row["base_name"], "base_name") if "base_name" in row else None
        check_image_pin(key[3], key[4])
        if base_name:
            check_image_pin(base_name, key[4])
        accepted[key] = (*route, base_name)
    return accepted


def build(receipts, route_file, directory):
    approved = routes(route_file)
    bindings, seen = [], {}
    ambiguous = 0
    for row in read_rows(receipts, "receipts"):
        repository, account, region, repo, final_id = project_image(row.get("image"))
        base_id = digest(row.get("final_base_digest"))
        if base_id == final_id:
            raise EvidenceError("The claimed base and final manifest are identical.")
        base_uri = exact_string(row.get("final_base_uri"), "final_base_uri")
        name = exact_string(row.get("subject_name"), "subject_name")
        check_image_pin(name, final_id)
        check_image_pin(base_uri, base_id)
        statement = blob(directory, row.get("statement_digest"))
        if (statement.get("_type") != "https://in-toto.io/Statement/v1"
                or statement.get("predicateType") != "https://slsa.dev/provenance/v1"):
            raise EvidenceError("Expected an authenticated in-toto v1 SLSA provenance v1 statement.")
        subject, = rows(statement.get("subject"), "subject")
        if subject.get("name") != name or obj(subject.get("digest"), "digest").get("sha256") != final_id[7:]:
            raise EvidenceError("Attestation subject does not match the promoted platform image.")
        predicate = obj(statement.get("predicate"), "predicate")
        definition = obj(predicate.get("buildDefinition"), "buildDefinition")
        builder = obj(obj(predicate.get("runDetails"), "runDetails").get("builder"), "builder")
        route = approved.get((repository, exact_string(builder.get("id"), "builder.id"),
                              exact_string(definition.get("buildType"), "buildType"), base_uri, base_id))
        if not route:
            raise EvidenceError("No reviewed route matches this repository, builder, build type and pinned base.")
        materials = [obj(m.get("digest"), "material.digest").get("sha256")
                     for m in rows(definition.get("resolvedDependencies"), "resolvedDependencies")
                     if m.get("uri") == base_uri]
        if not materials or any(value != base_id[7:] for value in materials):
            raise EvidenceError("The final-stage base is missing or disputed in the attested dependencies.")
        final = load_image(directory, final_id)
        if final.annotations.get("org.opencontainers.image.base.digest", base_id) != base_id:
            raise EvidenceError("The final manifest base annotation conflicts with the reviewed final-stage record.")
        if ("org.opencontainers.image.base.name" in final.annotations
                and (not route[2] or final.annotations["org.opencontainers.image.base.name"] != route[2])):
            raise EvidenceError("The final manifest base name was not approved by the route.")
        layers, collisions = inherited_hashes(final, load_image(directory, base_id))
        key, binding = (account, region, repo, final_id), (base_uri, base_id, route)
        if key in seen:
            if seen[key] != binding:
                raise EvidenceError("Two receipts disagree on the base or route for one scoped image.")
            continue
        seen[key] = binding
        ambiguous += collisions
        bindings.extend(dict(account=account, region=region, repository=repo, platform_digest=final_id,
                             source_layer_hash=layer, base_manifest_digest=base_id,
                             base_owner=route[0], base_target=route[1]) for layer in layers)
    if not seen:
        raise EvidenceError("Supply at least one reviewed build receipt.")
    bindings.sort(key=lambda b: (b["account"], b["region"], b["repository"], b["platform_digest"], b["source_layer_hash"]))
    return {"format": "patch-raccoon/base-lineage/v1", "bindings": bindings}, len(seen), ambiguous


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--receipts", required=True, type=Path, help="trusted promotion and final-stage records")
    parser.add_argument("--routes", required=True, type=Path, help="reviewed builder, image and base target mappings")
    parser.add_argument("--blobs", required=True, type=Path, help="local sha256 directory of OCI metadata and statements")
    parser.add_argument("--output", required=True, type=Path, help="private base-lineage JSON path")
    args = parser.parse_args(argv)
    try:
        out = args.output.resolve()
        if out in (args.receipts.resolve(), args.routes.resolve()) or out.is_relative_to(args.blobs.resolve()):
            raise EvidenceError("Choose an output distinct from the review inputs and outside the blob directory.")
        lineage, images, ambiguous = build(args.receipts, args.routes, args.blobs)
        atomic_output(args.output, lineage, "json")
    except EvidenceError as exc:
        print(f"Lineage conversion failed. {exc}", file=sys.stderr)
        return 2
    except (InputError, OSError, ValueError, TypeError, RuntimeError):
        print("Lineage conversion failed. Check the reviewed inputs, blob hashes and output directory.", file=sys.stderr)
        return 2
    print(f"Images checked: {images}. Layer hash bindings: {len(lineage['bindings'])}. "
          f"Ambiguous layer hashes omitted: {ambiguous}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
