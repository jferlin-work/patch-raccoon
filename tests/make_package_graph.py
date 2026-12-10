"""Prepare a fictional, image-bound Inspector example without a registry or package manager."""

import hashlib
import json
from pathlib import Path
import sys

from make_demo import ACCOUNT, ECR, REGION, finding

OCI = "application/vnd.oci.image."
REPOSITORY = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/example/lantern"
LEAF = "/app/node_modules/lantern-parser/package.json"


def store_blob(directory, obj):
    raw = json.dumps(obj, sort_keys=True).encode()
    key = hashlib.sha256(raw).hexdigest()
    (directory / "sha256" / key).write_bytes(raw)
    return "sha256:" + key


def generate(directory):
    directory.mkdir(mode=0o700)
    (directory / "sha256").mkdir()
    layer = "sha256:" + hashlib.sha256(b"fictional layer").hexdigest()
    config = store_blob(directory, {"os": "linux", "architecture": "amd64", "rootfs": {"type": "layers", "diff_ids": [layer]}})
    manifest = {"schemaVersion": 2, "mediaType": OCI + "manifest.v1+json",
                "config": {"mediaType": OCI + "config.v1+json", "digest": config,
                           "size": (directory / "sha256" / config[7:]).stat().st_size},
                "layers": [{"mediaType": OCI + "layer.v1.tar", "digest": layer, "size": 15}]}
    platform = store_blob(directory, manifest)
    image = REPOSITORY + "@" + platform
    project = {"ecosystem": "npm", "target": "/app/package.json", "packages": [
        {"ID": "shell", "Name": "lantern-shell", "Version": "2.1.0", "Relationship": "direct", "DependsOn": ["parser"]},
        {"ID": "parser", "Name": "lantern-parser", "Version": "1.2.3", "Relationship": "indirect", "FilePath": LEAF},
    ]}
    graph = {"format": "patch-raccoon/installed-dependencies/v1", "image": image, "projects": [project]}
    receipt = {"image": image, "graph_digest": store_blob(directory, graph)}
    (directory / "receipts.json").write_text(json.dumps({"format": "patch-raccoon/package-graph-receipts/v1",
                                                         "receipts": [receipt]}))
    findings = [finding(i, "example/lantern@" + platform, kind=ECR, package="lantern-parser", manager="NPM", path=path)
                for i, path in enumerate((LEAF, "/other/node_modules/lantern-parser/package.json"), 1)]
    (directory / "findings.json").write_text(json.dumps({"findings": findings}))
    return receipt, graph, findings


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
