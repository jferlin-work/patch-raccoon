"""Write fictional inputs for the ECS rollout and base-lineage reader trial."""

import argparse
import json
from pathlib import Path

from make_demo import ACCOUNT, AS_OF, ECR, REGION, T, cve, finding


REPO = "example/seedling"
OLD, NEW, LAYER, BASE = ["sha256:" + digit * 64 for digit in "abcd"]
ECS = f"arn:aws:ecs:{REGION}:{ACCOUNT}"


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def task_arn(number):
    return f"{ECS}:task/demo/{number:032x}"


def task(number, digest):
    return {
        "taskArn": task_arn(number), "clusterArn": f"{ECS}:cluster/demo",
        "lastStatus": "RUNNING", "group": "service:seedling",
        "containers": [{"name": "worker", "lastStatus": "RUNNING",
                        "image": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{REPO}:demo",
                        "imageDigest": digest}],
    }


def capture(directory, observed_at, listed, batches):
    directory.mkdir()
    (directory / "observed-at.txt").write_text(observed_at + "\n", encoding="ascii")
    write(directory / "listed.json", {"taskArns": [task_arn(number) for number in listed]})
    for number, batch in enumerate(batches, 1):
        write(directory / f"tasks-{number}.json", {"tasks": batch, "failures": []})


def generate(directory):
    directory.mkdir(mode=0o700)
    # One old task is replaced. The second DescribeTasks batch replays a surviving task.
    capture(directory / "before", T, [1, 2, 3], [[task(1, OLD), task(2, OLD), task(3, NEW)]])
    capture(directory / "after", AS_OF.isoformat(), [1, 3, 4],
            [[task(1, OLD), task(3, NEW)], [task(4, NEW), task(3, NEW)]])
    findings, bindings = [], []
    for number, digest in enumerate((OLD, NEW), 1):
        row = finding(number, f"{REPO}@{digest}", kind=ECR, package="seedling-lib", advisory=cve(70),
                      manager="OS", path="/usr/lib/seedling-lib")
        row["resources"][0]["details"]["awsEcrContainerImage"]["registry"] = ACCOUNT
        row["packageVulnerabilityDetails"]["vulnerablePackages"][0]["sourceLayerHash"] = LAYER
        findings.append(row)
        bindings.append({"account": ACCOUNT, "region": REGION, "repository": REPO,
                         "platform_digest": digest, "source_layer_hash": LAYER,
                         "base_owner": "demo-build", "base_target": "demo/seedling-base",
                         "base_manifest_digest": BASE})
    write(directory / "findings.json", {"findings": findings})
    write(directory / "lineage.json", {"format": "patch-raccoon/base-lineage/v1", "bindings": bindings})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory for the fictional inputs")
    args = parser.parse_args()
    try:
        generate(args.directory)
    except OSError as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
