"""Match a protected build's dependency graph to the installed copy Inspector observed."""

from dataclasses import replace

from .adapters import INSPECTOR_MANAGER_ALIASES, NODE_MANAGERS, PYTHON_MANAGERS
from .inputs import Asset, ECR, InputError, complete_rows, read_json
from .oci import OCI, blob, digest, load_image, project_image
from .trivy_context import Dependencies, usable


def image_path(value):
    # Never resolve paths on the workstation. Producers give paths inside the final Linux image.
    if (usable(value) and value.startswith("/") and "\\" not in value
            and all(part not in ("", ".", "..") for part in value[1:].split("/"))):
        return value
    return None


def indexed_graph(graph):
    if graph.get("format") != "patch-raccoon/installed-dependencies/v1":
        raise InputError("Unsupported installed dependency graph format")
    copies = {}
    for project in complete_rows(graph, "projects", "package graph"):
        ecosystem = project.get("ecosystem")
        if ecosystem not in ("npm", "pypi"):
            continue
        target = image_path(project.get("target"))
        packages = list(complete_rows(project, "packages", "package graph project"))
        tree = Dependencies(packages)
        for node in packages:
            path = image_path(node.get("FilePath"))
            if path is None:
                continue
            key = ecosystem, path
            # Two node IDs or projects claiming one locator cannot tell us which copy was scanned.
            if key in copies or not usable(node.get("ID")) or target is None:
                copies[key] = None
            else:
                copies[key] = tree, node["ID"], target
    return copies


def attach_graphs(records, path):
    receipts = read_json(path)
    if receipts.get("format") != "patch-raccoon/package-graph-receipts/v1":
        raise InputError("Unsupported package graph receipt format")
    directory = path.parent / "sha256"
    if directory.is_symlink():
        raise InputError("Use a local directory of graph and image blobs")
    subjects = {}
    for row in complete_rows(receipts, "receipts", "package graph receipts"):
        image = row.get("image")
        try:
            _, account, region, repo, platform_digest = project_image(image)
        except InputError:
            continue  # A tag or an incomplete subject cannot identify a platform image.
        asset = Asset(account, region, ECR, repo + "@" + platform_digest)
        graph_digest = row.get("graph_digest")
        if graph_digest is not None:
            graph_digest = digest(graph_digest)
        subjects.setdefault(asset, set()).add((image, graph_digest))

    images = {}
    for asset, receipts_for_image in subjects.items():
        if len(receipts_for_image) != 1:
            continue  # Conflicting protected receipts withhold all parent claims for this image.
        (image, graph_digest), = receipts_for_image
        if not graph_digest:
            continue
        platform_digest = asset.id.rsplit("@", 1)[1]
        manifest = blob(directory, platform_digest)
        if manifest.get("mediaType") != OCI + "manifest.v1+json":
            continue
        platform = load_image(directory, platform_digest, manifest=manifest)
        graph = blob(directory, graph_digest)
        if graph.get("image") == image:
            images[asset] = graph_digest, platform.platform[1], indexed_graph(graph)

    for index, record in enumerate(records):
        pkg = record.package
        if record.source != "inspector" or record.asset.kind != ECR or pkg.evidence_kind != "installed":
            continue
        manager = INSPECTOR_MANAGER_ALIASES.get(pkg.manager, pkg.manager)
        ecosystem = "npm" if manager in NODE_MANAGERS else "pypi" if manager in PYTHON_MANAGERS else None
        metadata = {"build_graph_match": "unconfirmed"}
        image = images.get(record.asset) if record.identity_exact else None
        if image and ecosystem and record.build_architectures is not None:
            graph_digest, architecture, copies = image
            aliases = {"x86_64": "amd64", "aarch64": "arm64"}
            architectures = (alias.lower() for alias in record.build_architectures)
            copy = copies.get((ecosystem, image_path(pkg.path)))
            if copy and all(aliases.get(a, a) == architecture for a in architectures):
                tree, node_id, target = copy
                dep = tree.explain(node_id, pkg.name, pkg.version, target)
                if dep:
                    metadata = {"build_graph_match": "exact_installed_copy", "graph_digest": graph_digest,
                                "dependency": dep}
        records[index] = replace(record, package_context={**(record.package_context or {}), **metadata})
