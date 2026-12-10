"""Verify local, content-addressed Linux OCI image metadata for build evidence."""

from dataclasses import dataclass

from .ecr import REFERENCE, registry_host
from .inputs import DIGEST, InputError, obj, read_json, rows, string


class EvidenceError(InputError):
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


def load_image(directory, identifier, *, manifest=None):
    if manifest is None:
        manifest = blob(directory, identifier)
    if (type(manifest.get("schemaVersion")) is not int or manifest["schemaVersion"] != 2
            or manifest.get("mediaType") != OCI + "manifest.v1+json"
            or "artifactType" in manifest or "subject" in manifest or "manifests" in manifest):
        raise EvidenceError("Supply a runnable OCI platform manifest for each reviewed image.")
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


def project_image(reference):
    host, _, suffix = exact_string(reference, "image").partition("/")
    registry, image = registry_host(host), REFERENCE.fullmatch(suffix)
    if not registry or not image or not image["pin"] or suffix != image["repo"] + "@" + image["pin"]:
        raise EvidenceError("Supply an ECR repository pinned to one platform digest without a tag.")
    return (host + "/" + image["repo"], *registry.groups(), image["repo"], image["pin"])
