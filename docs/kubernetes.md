# Add running Kubernetes Pods to an Inspector review

Patch Raccoon can join a local Kubernetes Pod export to Inspector ECR findings. That includes EKS Pods pulling from private ECR. The converter does not call Kubernetes, AWS or a registry. Run it from a checkout with Python 3.11+.

Use read-only Pod access to capture the cluster and scope you intend to review. Keep the export private: it can contain plaintext environment values. Use [namespace-only access](read-only-setup.md#kubernetes-one-namespace-first). Save the timestamp at capture, not when you replay the file. In the following example, `review-context` is your kubectl context and `review-cluster` is a stable, unique label you use for that cluster. Set `NAMESPACE` to the approved namespace:

```sh
(
  set -eu
  umask 077
  mkdir -p private
  capture_dir=$(mktemp -d private/kube.XXXXXXXX)
  date -u +%Y-%m-%dT%H:%M:%SZ > "$capture_dir/observed-at.txt"
  kubectl --context review-context -n "${NAMESPACE:?set an approved namespace}" get pods -o json > "$capture_dir/pods.json"
  python3 -m contrib.kube_inventory "$capture_dir/pods.json" \
    --cluster review-cluster --observed-at "$(cat "$capture_dir/observed-at.txt")" \
    --output "$capture_dir/workloads.json"
  python3 -m patchqueue --findings private/findings.json \
    --workloads "$capture_dir/workloads.json" --output "$capture_dir/queue.json"
)
```

The input must be a v1 Pod list, not a table, Watch event stream, or partial page. Replace `-n "$NAMESPACE"` with `--all-namespaces` only with explicit approval for the entire cluster. The converter can verify only the Pods supplied, not which namespaces the operator can see, whether the cluster label is correct, or whether an empty result proves nothing is deployed. Keep the source export private: full Pod definitions can contain confidential metadata and literal environment values. The converter writes workload details only to the destination and prints aggregate counts.

A deployment observation requires a non-terminating Running Pod with a namespace, name and UID, a matching container entry in the spec and status, and an explicitly running container. The runtime's `imageID` must contain the full private ECR repository and a SHA-256 digest, with an optional `docker-pullable://` prefix. The account, region and repository must match the configured registry and repository. These fields identify the **image registry**, not the Kubernetes account, region or IAM identity. A mutable tag may be present in the spec but its value is never used to infer a digest. If a digest is pinned and the runtime reports a different digest, the converter skips it, even if it might be a child-platform manifest. Bare runtime IDs, tags, unsupported registries, missing or stopped containers, and conflicting image identities are counted as gaps, not marked as safe or live. Duplicate Pod or container identities reject the capture. The converter does not infer package execution, broader registry coverage, or OCI index/child membership.

Workload labels use the cluster label, namespace, immediate controller reference, and container name. A ReplicaSet is not assumed to be a Deployment; there is no lookup of grandparents. Without a controlling owner reference, the label uses the Pod name and UID. An invalid controlling owner produces an explicit gap. The output uses the regular `workload_inventory` contract; source, scope and counts persist in the private `kubernetes_capture` summary. It does not infer the person who owns a service, a patch target, or exposure.

See Kubernetes' [Pod API](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/) and [owners and dependents](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/).

The private queue and unfiltered human views distinguish supplied Pods from cluster coverage. The capture summary retains counts, not the cluster label, and is omitted from owner-filtered handoffs and aggregate operational metrics.
