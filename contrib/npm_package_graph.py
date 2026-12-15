"""Project installed npm query output from a verified platform image into a private dependency graph."""

import argparse
from pathlib import Path

from patchqueue.__main__ import atomic_output
from patchqueue.inputs import InputError, read_json_value, rows
from patchqueue.oci import project_image
from patchqueue.package_graph import image_path
from patchqueue.trivy_context import usable


def project(query):
    nodes = {}
    for node in rows(read_json_value(query), "npm query"):
        loc = node.get("location")
        if not isinstance(loc, str) or loc in nodes:
            raise InputError("Missing or duplicated npm location")
        nodes[loc] = node
    root = nodes.get("", {})
    base = root.get("path")
    if not (base == "/" or image_path(base)) or base != root.get("realpath"):
        raise InputError("Capture the installed project root inside the final Linux image")
    base = base.rstrip("/")
    # npm can return unreferenced installed packages and unresolved workspace links.
    # Only retain reciprocal, root-reachable edges at unambiguous physical locations.
    parents = {}
    for loc, node in nodes.items():
        incoming = node.get("from")
        if not isinstance(incoming, list) or not all(isinstance(x, str) for x in incoming):
            raise InputError("Missing or invalid npm incoming edges")
        parents[loc] = set(incoming)
    emitted = {}
    pending = [""]
    while pending:
        loc = pending.pop()
        if loc in emitted:
            continue
        node = nodes[loc]
        actual = node.get("path")
        if loc and (not image_path(actual) or actual != f"{base}/{loc}" or actual != node.get("realpath")
                    or not usable(node.get("name")) or not usable(node.get("version"))
                    or not actual.endswith("/node_modules/" + node["name"])):
            continue
        children = node.get("to")
        if not isinstance(children, list) or not all(isinstance(x, str) for x in children):
            raise InputError("Missing or invalid npm outgoing edges")
        edges = {child for child in children if child and loc in parents.get(child, ())}
        emitted[loc] = edges
        pending.extend(edges)
    packages = []
    for loc in sorted(emitted):
        node = nodes[loc]
        # Prefix node keys so the empty npm root becomes a valid graph ID.
        pkg = {"ID": "/" + loc, "Name": node.get("name"), "Version": node.get("version"),
               "FilePath": node["path"].rstrip("/") + "/package.json",
               "Relationship": "root" if not loc else "direct" if loc in emitted[""] else "indirect",
               "DependsOn": ["/" + child for child in sorted(emitted[loc]) if child in emitted]}
        packages.append(pkg)
    return {"ecosystem": "npm", "target": base + "/package.json", "packages": packages}


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, allow_abbrev=False)
    parser.add_argument("--image", required=True, help="verified ECR platform image reference")
    parser.add_argument("--query", required=True, action="append", type=Path, help="installed npm query JSON, once per project")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        project_image(args.image)
        if args.output.resolve() in {q.resolve() for q in args.query}:
            raise InputError("Output would overwrite input")
        graph = {"format": "patch-raccoon/installed-dependencies/v1", "image": args.image,
                 "projects": [project(q) for q in args.query]}
        atomic_output(args.output, graph, "json")
    except (OSError, ValueError):
        parser.exit(2, "Could not convert the installed graph. Check the image, npm query files and output path.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
