# Read vulnerability data without granting write access

**Already have a file?** No cloud role, token, or issue tracker is needed. Start with [file imports](#use-a-file-instead). Connect a provider only to obtain evidence you do not already have. The analysis engine reads files; it does not initiate scans, pull images, run commands in workloads, or change cloud IAM. Issue delivery is a separate opt-in with a separate identity.

## AWS: create a reader, not an Inspector service role

In [IAM Identity Center](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtocreatepermissionset.html), an administrator creates a **Custom permission set** named e.g. `PatchRaccoonInspectorRead`, with a short session duration and this inline policy. Under **AWS accounts**, they [assign it](https://docs.aws.amazon.com/singlesignon/latest/userguide/assignusers.html) to a reader group on the one account the pilot will read. Do not attach broad read-only, Inspector administrator or Inspector service-linked policies. The Inspector operations below do not support resource ARNs, so the policy uses `"Resource": "*"`; account assignment and the caller's actual Inspector visibility matter. The collector's account filter checks the requested capture; it is not an IAM boundary. A delegated administrator can already see member data, so prefer a member-account identity when possible.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "inspector2:ListFindings",
    "Resource": "*"
  }]
}
```

The reader uses [AWS CLI v2 SSO](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html): run `aws configure sso --profile raccoon-read`, choose the approved account and permission set, then `aws sso login --profile raccoon-read`. The SSO directory region is not necessarily the Inspector scan region. Check the actual identity with `aws sts get-caller-identity --profile raccoon-read` before collecting. Test the role with an authorized, scoped **read**, not by attempting a write. Do not share the output of identity checks or turn shell tracing on.

```sh
python3 start.py aws
python3 start.py aws --run --profile raccoon-read --region "$REGION" \
  --account "$ACCOUNT" --expect-total "$EXPECTED_TOTAL"
```

The first command is a plan; the second contacts AWS. Before running collection, set `EXPECTED_TOTAL` to a fresh, **independently verified** count of distinct active package vulnerability findings in the same account and region, across all severities and resource types. The collection command requires this count; `ListFindingAggregations` is only one way for an authorized counting identity to obtain it. That permission is not included in the minimum collector role above. If you cannot establish an independent count, stay in plan mode or analyze an existing export as an unverified local file. Raccoon reads every page through Inspector `ListFindings`, validates identities and distinct count, and saves a private capture with page hashes and the request scope. The checkout starter expects an SSO profile; the [advanced collector](collection.md#2-collect-and-rank) can use the AWS CLI's normal credential chain, including a short-lived workload identity supplied by your runner. Give that workload only the reader policy above, and scope its trust to the intended runner under your own cloud administration. Do not give the offline ranker the collector's credentials.

| Separate inputs and diagnostics | API and minimum addition for the identity collecting it | How Raccoon uses it |
|---|---|---|
| Required independent count for live collection | Optionally use Inspector `ListFindingAggregations` (`inspector2:ListFindingAggregations`) on the counting identity. Use equivalent scope and visibility, not the collector's own row count. | The collector receives a number, not the aggregation response. |
| Scan coverage | Inspector `ListCoverage` (`inspector2:ListCoverage`). Export `aws inspector2 list-coverage --profile raccoon-read --region "$REGION" --output json` under the approved identity and filters. | A separate private JSON file via `--coverage`. The collector does not fetch it automatically. |
| ECS running workload | ECS `ListTasks` and `DescribeTasks`; scope by `ecs:cluster` to the named cluster, and scope DescribeTasks to that cluster's task ARNs. AWS's authorization table lists container-instance resources for ListTasks; use `Resource: "*"` with an exact cluster condition for the cluster listing, not a guessed cluster resource ARN. | [Capture one cluster](ecs.md#capture-one-cluster-with-the-aws-cli), then convert locally into workload JSON. Read observed image digests, not credentials, task logs, or secrets. |
| ECR image age and retention | ECR `DescribeImages` and, if needed, `GetLifecyclePolicy`; scope to the intended repository ARN. `DescribeRepositories` is optional for separately reconciling repository existence. | [ECR metadata sidecar](ecr-image-evidence.md); not collected by the Inspector reader. No image layer download, registry password or scan-start permission. |

Read the provider references before deploying role changes: [Inspector](https://docs.aws.amazon.com/service-authorization/latest/reference/list_inspector2.html), [ECS](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecs.html), [ECR](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecr.html). If a read is denied, first check identity, account, region and organization policy. Add only the permission for the missing evidence, or stay with a file.

## GCP: project-scoped Artifact Analysis export

Have a project administrator open **IAM & Admin → IAM → Grant access** in the **one** project containing the occurrences, choose the already authorized human/group or workload principal, and add **Container Analysis Occurrences Viewer** (`roles/containeranalysis.occurrences.viewer`). This grants project-level occurrence visibility, not a per-image IAM boundary; the exact image digest scopes the command and converter. For automation, prefer an existing short-lived federated or attached identity; do not create downloaded service-account keys for Raccoon. This reads existing scan data; ask your administrator separately if scanning or API enablement is needed.

```sh
python3 start.py connect --source gcp --image "$IMAGE" --destination none
```

Run the generated `gcloud artifacts vulnerabilities list` command yourself with the approved identity; the wizard never runs it. The service is **Artifact Analysis / Container Analysis**: the [v1 ListOccurrences REST API](https://docs.cloud.google.com/artifact-analysis/docs/reference/rest/v1/projects.occurrences/list) is `GET https://containeranalysis.googleapis.com/v1/projects/PROJECT/occurrences` for the global route, filtered to `kind="VULNERABILITY"` and the exact HTTPS image URI. For an already regionalized setup use [the matching regional API](https://docs.cloud.google.com/artifact-analysis/docs/reference/rest/v1/projects.locations.occurrences/list). Do not substitute API access to Artifact Registry images for permission to read occurrences. [Provider role and filtering guide](https://docs.cloud.google.com/artifact-analysis/docs/investigate-vulnerabilities) · [gcloud command](https://docs.cloud.google.com/sdk/gcloud/reference/artifacts/vulnerabilities/list).

If Artifact Analysis occurrences are stored in a specific location, add `--location="$OCCURRENCE_LOCATION"` to the generated gcloud command, before its output redirection. Set that variable to the verified **occurrence** location; don't assume it from the Artifact Registry hostname. An empty listing is not proof that the image is clean. Check the principal, project, occurrence location and exact digest against a known-positive scan before interpreting it.

The wizard prints the export location; use its actual path in `EXPORT_JSON`. Convert and analyze without a network connection:

```sh
python3 -m contrib.gcp_occurrences "$EXPORT_JSON" --image "$IMAGE"
python3 start.py local private/gcp-portable.json
```

The converted file must fit the ranker's 64 MiB input limit; if it is larger, the converter keeps no output and asks for a narrower export. Choose a new `--output-name` for a later capture, and keep the raw export alongside the normalized file privately. The converter reads one digest from a local v1 REST occurrences response, a combined occurrence array, or the documented gcloud severity-group shape when it includes full package details. Follow REST pagination completely before combining the array; the converter refuses a single page with `nextPageToken`. Never flatten responses with nonempty `unreachable`; treat that capture as incomplete. Missing package details, duplicate occurrence IDs, and mismatched projects/digests fail instead of yielding a partial queue. A publisher VEX state other than AFFECTED needs manual review; the converter will not silently override it. The retained fields identify the advisory and source occurrence, affected package and version, package severity, and applicable reported fix (including explicit no-fix). A different-package or different-CPE replacement is not treated as a version upgrade. Occurrence creation time is not used as first-observed time. A report is artifact evidence, not a deployment observation, proof of package execution, or complete coverage.

## Kubernetes: one namespace first

The [offline converter](kubernetes.md) reads `kubectl get pods -o json` for running ECR image evidence. It does not scan Kubernetes, download images, or currently convert Artifact Registry workload inventory. Give a named principal only `list` on core `pods` in the selected namespace. For example, an administrator with approved RBAC authority can create and bind a namespaced role (replace the namespace and group with approved values):

```sh
kubectl -n "$NAMESPACE" create role patch-raccoon-pod-reader --verb=list --resource=pods
kubectl -n "$NAMESPACE" create rolebinding patch-raccoon-pod-reader \
  --role=patch-raccoon-pod-reader --group="$READER_GROUP"
```

The reader checks `kubectl auth can-i list pods -n "$NAMESPACE"`, then exports with `kubectl -n "$NAMESPACE" get pods -o json` in a private directory. Keep the observation time from collection. Pod JSON may reveal annotations, image names and plaintext environment values; keep it private even though this role cannot read Secret objects. Do not grant Secrets, logs, exec, watch, or cluster-admin permissions. Do not use `--all-namespaces` unless the scope and an appropriate binding are explicitly approved. [Kubernetes Role and RoleBinding](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#role-and-clusterrole).

## GitHub, GitLab and Jira are ticket destinations, not scanner sources

A connection check reads a GitHub repository's issue list, a GitLab project's issue list, or opens the Jira Cloud project REST v3 URL for manual verification. See the [exact read checks](connections.md) and [separate ticket-write permissions and endpoints](ticket-delivery.md). Offline analysis needs none of these. This version does not read GitHub code-scanning or Dependabot alerts, GitLab vulnerability reports, or Jira issues as vulnerability sources. A connected tracker does not authorize a ticket to be sent.

## Use a file instead

| Input | What to run |
|---|---|
| AWS Inspector `ListFindings` JSON containing a `findings` array, no pending page token | `python3 start.py local export.json` |
| Verified Raccoon Inspector capture directory | `python3 -m patchqueue --findings-dir DIR --format brief` |
| Trivy native SchemaVersion 2 JSON with vulnerability results, or `patch-raccoon/v1` JSON | `python3 start.py local export.json` |
| GCP Artifact Analysis v1 raw occurrences | Convert using the GCP instructions above; no credentials required for conversion. |
| Inspector console CSV, other CSV/XLSX, SARIF, PDF/text, or another scanner's raw JSON | Not read directly. Prefer the producing system's supported raw JSON, or map with [the portable format](inputs.md). |

For a new scanner adapter, start from one fictional or approved redacted sample. Map the scanner finding ID, exact asset, advisory, affected package and version, severity, and any explicitly reported fixed version. Keep a source-row locator and explain which rows could not be mapped. Preserve missing evidence as unknown: do not infer installed versions, digest, deployment, or a patch from prose or from an image tag. Reject unknown layouts rather than returning an empty success. CSV generated by Raccoon for handoff is not a scanner input. A successful conversion is not proof of coverage, current deployment, or a verified fix.
