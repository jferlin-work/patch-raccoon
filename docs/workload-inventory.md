# Add workload inventory to an ECR review

An ECR finding identifies an image, not where it runs. Match runtime observations by **registry account, region, repository and digest**, not tag or inferred platform. The offline converters cover ECR images, not Artifact Registry or hosts.

| I have… | Use |
|---|---|
| ECS task descriptions | [Convert existing exports](#convert-existing-describetasks-exports-offline) or [capture one approved cluster](#capture-one-cluster-with-the-aws-cli). |
| Kubernetes Pods, including EKS | [Convert an existing Pod list](#convert-an-existing-pod-list-offline) or [capture one approved namespace](#capture-pods-in-one-approved-namespace). |

Use the installed `patch-raccoon` command in a private working directory. Record the UTC observation time during collection; don't substitute file modification time or replay time. Keep raw inputs and generated inventory private. After conversion pass that inventory to the ranker, using a new private output path:

```sh
patch-raccoon rank --findings private/findings.json \
  --workloads private/workloads.json --output private/queue.json
```

Use the path from your converter. For historical tests, set `--as-of` to the fixture time; for real runs, use fresh observations. Scope and skip counts describe supplied evidence only. No match does not establish absence; a match does not prove execution, ownership, exposure or a patch target.

ECS works for tasks on Fargate or EC2 and for cross-account registry pulls. It does not map a container finding to its host. [ECS container fields](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Container.html) · [ECR registries](https://docs.aws.amazon.com/AmazonECR/latest/userguide/Registries.html)

## Convert existing DescribeTasks exports offline

Pass complete responses from one collection window, using its start time for multiple batches.

```sh
patch-raccoon convert ecs \
  --observed-at "$(cat private/capture/observed-at.txt)" \
  --listed-tasks private/capture/listed.json \
  --output private/workloads.json private/capture/describe-*.json
```

Optional `--listed-tasks` reconciles exact task ARNs against the complete, automatically paginated list. For an empty list, omit DescribeTasks files. Without the list, only supplied descriptions count. Failures, continuation tokens, malformed responses or conflicting observations preserve the previous inventory.

The private `ecs_capture` records timestamp and scope (`listed_tasks_reconciled` or `described_tasks_only`). Counts include distinct tasks, workload/image pairs and skip reasons (stopped or pending, unrecognized registry, invalid reference or digest). The private queue and unfiltered human reports show scope, freshness, task and row counts and skipped running observations with bad digests. Preserve the listing, filters and full receipt.

## Capture one cluster with the AWS CLI

Use an approved [read-only ECS session](setup.md#aws-create-a-reader-not-an-inspector-service-role) with `ecs:ListTasks` and `ecs:DescribeTasks` in the task account. Cross-account pulls need no second registry session. Set `AWS_REGION` and `ECS_CLUSTER`; use Bash and AWS CLI v2. The recipe saves only identity, status and failure markers. Unfiltered responses may contain network details, tags and task overrides. Keep exports private under your retention policy. [ListTasks](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ListTasks.html) · [DescribeTasks](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeTasks.html)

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

subprocess.run(["patch-raccoon", "convert", "ecs", "--listed-tasks", str(listed),
                "--observed-at", (capture / "observed-at.txt").read_text().strip(),
                "--output", str(capture / "workloads.json"), *map(str, files)], check=True)
PY
printf 'Inventory saved to %s\n' "$capture_dir/workloads.json"
```

If tasks move between list and describe and reconciliation fails, capture again in a new directory.

## Interpret ECS evidence

- Require `lastStatus=RUNNING` for both task and container, a private ECR reference and the container's reported SHA-256 `imageDigest`. Without a map, exact digest matching cannot distinguish an index from a child. `--digest-map private/digest-map.json` verifies the child belongs to a pinned index and excludes known indexes and attestations. A differing pin without proof increments `digest_pin_membership_unverified`. [Digest map](ecr-image-evidence.md#multi-platform-digest-map)
- Standard and [dual-stack](https://docs.aws.amazon.com/AmazonECR/latest/userguide/ecr-requests.html) AWS private registries are recognized. Public, unqualified and aliased references stay out.
- Workload identity is cluster/service/container or standalone task ARN/container. Each row counts distinct tasks for the same workload and scoped digest in `observed_running_tasks`; replay does not add replicas. Rolling digests get separate rows; older exports may omit the count.
- ECS provenance requires a directly observed image digest. A hand-written ECS row that uses a platform hint to select a child also needs the observed `running_digest` and a matching digest map. A platform hint alone cannot establish that ECS ran that child.
- Rows contain `deployed=true` and `deployment_source=ecs_describe_tasks`, not package execution.
- With no row, that running-task count stays unknown. An empty reconciled listing records zero tasks only for that listing. Check scope and skipped digests.

## Which task definition should I check?

The optional running task's `taskDefinitionArn` identifies its actual family and revision. The account, region and partition must match the task ARN, not the registry. Foreign, malformed or conflicting definitions reject the capture. [ECS Task fields](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Task.html)

In `example:7 (2), example:8 (1), revision unreported (1)`, four running tasks share the digest, one lacks a revision. Verify both known revisions and identify the fourth before declaring rollout complete. A new revision alone does not prove a fix.

`task_definition_counts` breaks down `observed_running_tasks`; subtract its sum to get the unreported count. If the breakdown is absent, every known task lacks a revision. Without a total, both counts stay unknown. Only confirmed matches show revisions in the brief; private JSON may retain stale or future observations.

## Convert an existing Pod list offline

Supply the complete v1 Pod list, not a table, Watch event stream or partial page. The converter sees only the Pods supplied. It cannot verify the scope your identity could read or whether the cluster label is correct. It writes workload rows only to the destination, and prints aggregate counts.

```sh
patch-raccoon convert kubernetes private/capture/pods.json \
  --cluster review-cluster --observed-at "$(cat private/capture/observed-at.txt)" \
  --output private/workloads.json
```

## Capture Pods in one approved namespace

Use an [approved Pod reader](#kubernetes-one-namespace-first), the intended kubectl context in place of `review-context`, and your stable cluster label in place of `review-cluster`. Set `NAMESPACE` to the approved namespace. First confirm `kubectl --context review-context auth can-i list pods -n "$NAMESPACE"`:

```sh
(
  set -eu
  umask 077
  mkdir -p private
  capture_dir=$(mktemp -d private/kube.XXXXXXXX)
  date -u +%Y-%m-%dT%H:%M:%SZ > "$capture_dir/observed-at.txt"
  kubectl --context review-context -n "${NAMESPACE:?set an approved namespace}" get pods -o json > "$capture_dir/pods.json"
  patch-raccoon convert kubernetes "$capture_dir/pods.json" \
    --cluster review-cluster --observed-at "$(cat "$capture_dir/observed-at.txt")" \
    --output "$capture_dir/workloads.json"
  printf 'Inventory saved to %s\n' "$capture_dir/workloads.json"
)
```

Use `--all-namespaces` only with explicit approval and an appropriate binding for the entire cluster. Pod exports can contain plaintext environment values and confidential metadata.

## Interpret Kubernetes evidence

Require a non-terminating Running Pod with namespace, name and UID, and a matching spec/status container explicitly running. Its `imageID` must include the private ECR repository and SHA-256 digest, optionally prefixed by `docker-pullable://`. Account, region and repository are the registry identity and must match the reference. Tags never infer a digest. Mismatched pins are skipped even if the reported digest might be a child. Bare IDs, tags, missing or stopped containers and mismatches count as gaps. Duplicate identities reject the capture.

The cluster label, namespace, immediate controller and container name become the workload label. A ReplicaSet is not treated as its Deployment; without a controller use Pod name and UID. Invalid controllers are counted as gaps.

See Kubernetes' [Pod API](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/) and [owners and dependents](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/).

The private `kubernetes_capture` receipt records `supplied_pods_only`. The report summary retains counts, not the cluster label, and stays out of owner-filtered handoffs and aggregate metrics.

## Kubernetes: one namespace first

A reader needs only `list` on core `pods` in the selected namespace. **Only an authorized administrator** should use the example below to create and bind that role. Replace the context and use approved namespace and group values:

```sh
kubectl --context review-context -n "$NAMESPACE" create role patch-raccoon-pod-reader --verb=list --resource=pods
kubectl --context review-context -n "$NAMESPACE" create rolebinding patch-raccoon-pod-reader \
  --role=patch-raccoon-pod-reader --group="$READER_GROUP"
```

Do not grant Secrets, logs, exec, watch, or cluster-admin access. With an approved binding, return to the [namespace capture recipe](#capture-pods-in-one-approved-namespace). [Kubernetes Role and RoleBinding](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#role-and-clusterrole).
