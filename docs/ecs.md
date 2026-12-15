# Use running ECS containers as ECR workload evidence

An Inspector ECR finding identifies an image in a registry. ECS can supply the digest actually reported for a running container, even when the task definition uses a mutable tag. Match the registry account, registry region, repository name and manifest digest. This works across accounts and for tasks on Fargate or EC2. It does not map a container finding to its EC2 host. [ECS container fields](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Container.html) · [ECR private registries](https://docs.aws.amazon.com/AmazonECR/latest/userguide/Registries.html)

## Convert existing DescribeTasks exports offline

From the checkout, pass complete JSON responses from the same collection window. Supply the time those observations were taken, with a time zone. For several batches use the start of a short collection window as a conservative timestamp. Record it during collection. An archive's modification time or the time you replay it can make old workloads look fresh.

```sh
python3 -m contrib.ecs_inventory \
  --observed-at "$(cat private/capture/observed-at.txt)" \
  --listed-tasks private/capture/listed.json \
  --output private/workloads.json private/capture/describe-*.json

python3 -m patchqueue --findings private/findings.json \
  --workloads private/workloads.json --output private/queue.json
```

The optional `--listed-tasks` takes the complete, automatically paginated AWS CLI `list-tasks` JSON. It checks exact set equality against the returned task ARNs and catches a missing, extra or substituted batch. An empty list can be passed without any DescribeTasks files. Without a list, scope is limited to the response files you supplied. Nonempty `failures`, unexpected continuation tokens, malformed responses and conflicting observations fail before replacing the previous output.

A successful conversion writes workload details to a private file and prints counts to stdout. `tasks_observed` counts distinct described tasks. `workload_rows` counts unique workload and image pairs. Nonzero skip counts distinguish stopped or pending tasks/containers, unrecognized registries, invalid ECR references and missing or invalid digests. The private inventory also retains those counters in `ecs_capture.counts`, alongside the capture timestamp and scope. Scope is `listed_tasks_reconciled` when every ARN in the supplied listing was reconciled, or `described_tasks_only` when only the supplied descriptions were checked. Keep the capture’s filters and cluster selection with the original listing. The private queue and unfiltered human views show a narrow capture summary: scope, age, task and workload-row counts, and skipped running observations with missing or invalid digests. Keep the original receipt for every skip reason. This is self-reported metadata from the supplied file, not independent proof of cluster or account coverage.

## Capture one cluster with the AWS CLI

Use a read-only CLI session in the task account, with `ecs:ListTasks` and `ecs:DescribeTasks` for the intended scope. Set `AWS_REGION` and `ECS_CLUSTER` in your shell. Cross-account pulls do not need a second registry session for this converter. Run from the checkout in Bash with AWS CLI v2 and Python 3.11+. The example limits the saved response to task and container identity, status and failure markers. Full unfiltered ECS responses can include network details, tags and task overrides. Keep the directory outside public artifacts and delete it according to your retention policy. [ListTasks](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ListTasks.html) · [DescribeTasks and its 100-task limit](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeTasks.html)

```bash
set -euo pipefail
umask 077
: "${AWS_REGION:?Set the task region}" "${ECS_CLUSTER:?Set the cluster name or ARN}"
export AWS_REGION ECS_CLUSTER
mkdir -p private
capture_dir=$(mktemp -d private/ecs.XXXXXXXX)
date -u +%Y-%m-%dT%H:%M:%SZ > "$capture_dir/observed-at.txt"
aws ecs list-tasks --cluster "$ECS_CLUSTER" --region "$AWS_REGION" \
  --desired-status RUNNING --output json --no-cli-pager > "$capture_dir/listed.json"

python3 - "$capture_dir" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys

capture = Path(sys.argv[1])
listed = capture / "listed.json"
task_arns = json.loads(listed.read_text())["taskArns"]
fields = ("{failures:failures[].{failed:`true`},tasks:tasks[].{taskArn:taskArn,"
          "clusterArn:clusterArn,group:group,taskDefinitionArn:taskDefinitionArn,lastStatus:lastStatus,containers:containers[]."
          "{name:name,image:image,imageDigest:imageDigest,lastStatus:lastStatus}}}")
files = []
for start in range(0, len(task_arns), 100):
    page = capture / f"describe-{start // 100:06d}.json"
    with page.open("xb") as output:
        result = subprocess.run(
            ["aws", "ecs", "describe-tasks", "--cluster", os.environ["ECS_CLUSTER"],
             "--region", os.environ["AWS_REGION"], "--output", "json", "--query", fields, "--no-cli-pager",
             "--tasks", *task_arns[start:start + 100]], stdout=output, stderr=subprocess.DEVNULL,
        )
    if result.returncode:
        raise SystemExit("DescribeTasks failed. Discard this capture and collect again.")
    files.append(page)

subprocess.run([sys.executable, "-m", "contrib.ecs_inventory", "--listed-tasks", listed,
                "--observed-at", (capture / "observed-at.txt").read_text().strip(),
                "--output", capture / "workloads.json", *files], check=True)
PY
```

Use `"$capture_dir/workloads.json"` as the queue's `--workloads` input. If tasks move during collection and a batch fails reconciliation, rerun the collection into a new directory. ECS list and describe requests span a time window.

## Interpret the join

- Both the task and the container must have `lastStatus=RUNNING`. `desiredStatus` alone expresses intent. The converter requires an identifiable private ECR image reference and a valid SHA-256 `imageDigest` on the container. The tag or digest embedded in the requested reference can identify an index. The emitted row uses the separately reported container manifest digest. If an explicit digest pin and the reported digest differ, the converter counts `digest_pin_membership_unverified`. Pass `--digest-map private/digest-map.json` to the converter to verify that the requested index contains the observed child in this registry and repository. The converter excludes known indexes and attestation digests as running platform manifests when that map is supplied. Without a map, matching is by exact reported digest and does not establish whether that digest is an index or a child. [Digest map format](ecr-image-evidence.md#multi-platform-digest-map)
- Standard AWS private registry hostnames and the documented `<registry-id>.dkr-ecr.<region>.on.aws` dual-stack form are recognized. Public registries, unqualified images, aliases and image paths without a reported digest stay out of the inventory. [ECR endpoint formats](https://docs.aws.amazon.com/AmazonECR/latest/userguide/ecr-requests.html)
- A task with an ECS service group uses cluster, service and container name as its workload identity. Each private row’s `observed_running_tasks` counts distinct running task ARNs for that workload and registry-scoped digest. Replaying a description does not add a replica. During a rollout, two digests produce two rows with separate counts. Older inventories can omit the count; its value is then unknown. Standalone tasks keep their task ARN and container name.
- ECS provenance requires a directly observed image digest. A hand-written ECS row that uses a platform hint to select a child also needs the observed `running_digest` and a matching digest map. A platform hint alone cannot establish that ECS ran that child.
- The row records `deployed=true` and `deployment_source=ecs_describe_tasks`. ECS saw the container running at collection time. Individual package loading and code execution require independent evidence. Ownership, exposure, environment, privilege and remediation target remain unknown until separately established.
- A missing row leaves the running-task count unknown for that service, container and digest. Check the listing scope and skip counters, especially for running containers with a missing digest. An explicitly empty, reconciled listing records zero described tasks for that listing. Other clusters and skipped containers can still have running copies.

## Which task definition should I check?

Two revisions can run the same image digest during a rollout. The optional `taskDefinitionArn` field on each running task supplies its actual family and revision. The converter validates the partition, account and region against the **task** ARN. This matters for cross-account registry pulls. A foreign or malformed definition, or conflicting observations for a replayed task, fails conversion and preserves the previous inventory. [ECS Task fields](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Task.html)

In the private brief, `example:7 (2), example:8 (1), revision unreported (1)` means four distinct running tasks were seen for this service, named container and digest. Check both named revisions when verifying a rollout. Identify the fourth task's definition before declaring that rollout complete. A new revision can reuse the same image and a change to a task definition alone does not establish a package fix. An older export that omitted task definitions still supplies its original task counts.

The private JSON field `task_definition_counts` maps the observed family and revision to counts within the row. Subtract their sum from `observed_running_tasks` to find the number without a reported revision. An absent breakdown with a known total means all those tasks lack revision evidence. An absent total leaves both counts unknown. Stale and future inventory can describe that capture in private JSON. Only confirmed workload matches show the breakdown in the brief.
