# Set up Patch Raccoon

A local export needs no account or token. Add reader access only for missing evidence. The ranker does not start scans, pull images, run commands in workloads or change IAM. [Ticket writes](ticket-delivery.md) require separate approval and identity.

| I want to… | Start here |
|---|---|
| Rank a file I already have | [Supported exports](#use-a-file-instead) |
| Run the same setup again | [Save and reuse a setup](#save-and-reuse-a-setup) |
| Collect findings with reader access | [AWS Inspector](#aws-create-a-reader-not-an-inspector-service-role) · [GCP Artifact Analysis](#gcp-project-scoped-artifact-analysis-export) |
| See where those images run | [ECS or Kubernetes inventory](workload-inventory.md) |
| Check a ticket destination without writing | [Destination checks](#choose-where-to-track-the-work) |

## Use a file instead

Run from the checkout. For a native CLI report under `private/`, create the private directory first with `umask 077; mkdir -p private`.

| Input | What to run |
|---|---|
| AWS Inspector `ListFindings` JSON containing a `findings` array, no pending page token | `patch-raccoon local export.json` |
| Verified Raccoon Inspector capture directory | `patch-raccoon rank --findings-dir DIR --format brief --output private/capture-brief.txt` |
| Trivy native SchemaVersion 2 JSON with vulnerability results, or `patch-raccoon/v1` JSON | `patch-raccoon local export.json` |
| GCP Artifact Analysis v1 raw occurrences | Convert using the [GCP instructions](#gcp-project-scoped-artifact-analysis-export); no credentials required for conversion. |
| Inspector console CSV, other CSV/XLSX, SARIF, PDF/text, or another scanner's raw JSON | Not read directly. Prefer the producing system's supported raw JSON, or map with [the portable format](inputs.md). |

For a new adapter, use a fictional or approved redacted sample. Map finding ID, exact asset, advisory, affected package and version, severity and reported fix; retain source-row locators and identify unmapped rows. Reject unknown formats. Missing versions, digests, deployments or patches stay unknown, not inferred from prose or tags. Handoff CSV is output only. Conversion does not prove coverage, deployment or remediation.

## Save and reuse a setup

Run `patch-raccoon connect` from your private working directory for interactive setup, or follow the [runnable file example](README.md#save-a-setup-and-inspect-the-evidence). A saved name such as `team` creates `private/team.json` with scope and policy, not credentials. Relative paths resolve from the working directory. Use the same directory on later runs.

| Saved source | What to run |
|---|---|
| File | `patch-raccoon run team` writes a new private brief and queue; `patch-raccoon connect --config team --check source` validates the local evidence without running a provider check. |
| Inspector | Save with `--source aws --profile NAME --region REGION --account ACCOUNT`. For a new capture, use `patch-raccoon run team --collect --expect-total "$EXPECTED_TOTAL"`. For an existing verified capture, use `patch-raccoon run team --capture "$CAPTURE"`. [Scope, count and retry guidance](collection.md) |
| GCP | The wizard prints a scoped export command but never runs it. After [converting the export](#gcp-project-scoped-artifact-analysis-export), use a file setup. |

A successful run writes local files together; failures preserve prior runs. With a tracker selected, a run also drafts a ticket. For just the draft, use `patch-raccoon connect --config team --preview review`. Neither sends it. Use fresh names or edit the private setup locally. Each run revalidates it. POSIX outputs are owner-only; use private ACLs on Windows. Shell recipes use POSIX syntax.

## Set a policy once

There is no default SLA. Add `--policy path/to/policy.json` (for practice, try the bundled [fictional policy](../examples/setups/policy.json) with `--policy examples/setups/policy.json`) when saving to copy settings like these into the setup:

```json
{
  "sla_days": {"CRITICAL": 15, "HIGH": 30},
  "top": 5
}
```

Or use `--sla high=10,medium=45`. Choose any subset of CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL and UNTRIAGED. [Exact deadlines and unknown ages](outputs.md#finding-age-and-sla)

Policy JSON also accepts `max_context_age_hours`, `max_runtime_age_hours`, `max_epss_age_days` and `high_epss`. Omitted settings keep [engine defaults](inputs.md#python-api); thresholds need matching evidence.

For ECR images, attach a private rebuild map with `--base-lineage FILE`, an installed dependency graph with `--package-graph FILE`, or an index/tag manifest map with `--digest-map FILE` (requires `--workloads FILE`). Attach local threat and scan evidence with `--kev FILE`, `--epss FILE` (`.csv` or `.csv.gz`), and repeatable `--coverage FILE`. [Generate the map from build evidence](installed-dependencies.md#build-provenance)

## AWS: create a reader, not an Inspector service role

Have an administrator create a short-lived [custom IAM Identity Center permission set](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtocreatepermissionset.html) with the policy below and [assign it](https://docs.aws.amazon.com/singlesignon/latest/userguide/assignusers.html) to the reader group in the intended account. Prefer a member-account identity over a delegated admin. Do not attach broad read-only, Inspector admin or service-linked policies. Inspector needs `"Resource": "*"` because these operations do not support resource ARNs. The capture account filter is not an IAM boundary.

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

Using [AWS CLI v2 SSO](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html), run `aws configure sso --profile raccoon-read` for the approved account and permission set, then `aws sso login --profile raccoon-read`. Check with `aws sts get-caller-identity --profile raccoon-read` before collection. Keep identity output private and shell tracing off. The SSO directory region need not be the Inspector region. Test only an approved read.

Preview without contacting AWS: `patch-raccoon aws`.

Before collecting, independently count distinct **active package vulnerability findings** across all severities and resources in the same account and region. Supply that fresh count as `EXPECTED_TOTAL`. Without it, stay in plan mode or use an unverified file. The collector reads every `ListFindings` page and verifies identities and count, then retains private page hashes and scope. The [advanced collector](collection.md#2-collect-and-rank) can use the normal AWS CLI credential chain. For a runner, use a short-lived identity trusted only by that runner and grant only reader permissions. The ranker needs no credentials.

When authorized, set `REGION`, `ACCOUNT` and `EXPECTED_TOTAL` before running this read against AWS:

```sh
patch-raccoon aws --run --profile raccoon-read --region "$REGION" \
  --account "$ACCOUNT" --expect-total "$EXPECTED_TOTAL"
```

| Separate inputs and diagnostics | API and minimum addition for the identity collecting it | How Raccoon uses it |
|---|---|---|
| Independent count for collection | Optional Inspector `ListFindingAggregations` (`inspector2:ListFindingAggregations`) on a separate counting identity with equivalent visibility; not granted above. | Provide the count, not the aggregation files or the collector's own row count. |
| Scan coverage | Inspector `ListCoverage` (`inspector2:ListCoverage`). Export `aws inspector2 list-coverage --profile raccoon-read --region "$REGION" --output json` under the approved identity and filters. | A separate private JSON file via `--coverage`. The collector does not fetch it automatically. |
| ECS running workload | ECS `ListTasks` and `DescribeTasks`; scope by `ecs:cluster` to the named cluster, and scope DescribeTasks to that cluster's task ARNs. AWS's authorization table lists container-instance resources for ListTasks; use `Resource: "*"` with an exact cluster condition for the cluster listing, not a guessed cluster resource ARN. | [Capture one cluster](workload-inventory.md#capture-one-cluster-with-the-aws-cli), then convert locally into workload JSON. Read observed image digests, not credentials, task logs, or secrets. |
| ECR image age and retention | ECR `DescribeImages` and, if needed, `GetLifecyclePolicy`; scope to the intended repository ARN. `DescribeRepositories` is optional for separately reconciling repository existence. | [ECR metadata sidecar](ecr-image-evidence.md); not collected by the Inspector reader. No image layer download, registry password or scan-start permission. |

Read the provider references before deploying role changes: [Inspector](https://docs.aws.amazon.com/service-authorization/latest/reference/list_inspector2.html), [ECS](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecs.html), [ECR](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecr.html). If a read is denied, first check identity, account, region and organization policy. Add only the permission for the missing evidence, or stay with a file.

## GCP: project-scoped Artifact Analysis export

Have the administrator of the source project grant the approved principal **Container Analysis Occurrences Viewer** (`roles/containeranalysis.occurrences.viewer`). The role sees project occurrences; the digest filters the export, not IAM. Use an existing short-lived federated or attached identity, not downloaded keys. Scanning and API enablement are separate. Set `IMAGE` to `LOCATION-docker.pkg.dev/PROJECT/REPOSITORY/IMAGE@sha256:DIGEST` with the full immutable digest.

```sh
patch-raccoon connect --source gcp --image "$IMAGE" --destination none
```

Run the generated [`gcloud artifacts vulnerabilities list`](https://docs.cloud.google.com/sdk/gcloud/reference/artifacts/vulnerabilities/list) command in the approved session. It reads [Artifact Analysis v1 ListOccurrences](https://docs.cloud.google.com/artifact-analysis/docs/reference/rest/v1/projects.occurrences/list), globally `GET https://containeranalysis.googleapis.com/v1/projects/PROJECT/occurrences`, scoped to `kind="VULNERABILITY"` and the exact HTTPS image URI. For regional occurrences use the [regional endpoint](https://docs.cloud.google.com/artifact-analysis/docs/reference/rest/v1/projects.locations.occurrences/list) and add `--location="$OCCURRENCE_LOCATION"` before redirection. Confirm the occurrence location rather than guessing from the registry. [Provider permissions and filters](https://docs.cloud.google.com/artifact-analysis/docs/investigate-vulnerabilities).

Artifact Registry image access is not occurrence access. An empty result does not prove the image is clean. Check identity, project, occurrence location and digest against a known-positive scan.

The wizard prints the export location; use its actual path in `EXPORT_JSON`. Convert and analyze without a network connection:

```sh
patch-raccoon convert gcp "$EXPORT_JSON" --image "$IMAGE"
patch-raccoon local private/gcp-portable.json
```

Provide full package details for one digest as v1 REST occurrences, a combined array or the documented gcloud severity groups. Collect every REST page; a pending `nextPageToken` or nonempty `unreachable` means the export is incomplete. Missing package details, duplicate IDs, and mismatched projects or digests fail conversion. Publisher VEX states other than AFFECTED require manual review. Optionally include `kind="PACKAGE"` occurrences for the same exact image digest in the same export so unambiguous package-level `architecture` values can be attached; conflicting, unspecified, or missing `PACKAGE` entries leave architecture omitted.

The converter keeps the advisory and occurrence ID, affected package and version, unambiguous paired package architecture when supplied, package severity, and applicable fix or no-fix. A different package or CPE is not treated as a version upgrade, and occurrence creation is not first-observed time. The result is artifact evidence, not proof of coverage, deployment or execution. Exports over the normalized 64 MiB limit need a narrower capture; no oversized output is saved. Keep the raw export private and use a fresh `--output-name` for later captures.

## Choose where to track the work

GitHub, GitLab and Jira are ticket destinations, not scanner sources. The setup does not ingest code-scanning alerts, Dependabot, GitLab vulnerability reports or Jira issues.

**Configured** means the scope passed local validation. **Verified** names a particular successful read in the current invocation. A local source check validates the supplied evidence only. A destination check does not authorize ticket writes, code changes, branches or merges. Verification is never cached. **Not connected** means no destination was chosen.

| Destination | Credential and scope | What the operator can verify |
|---|---|---|
| `github` | Existing approved `gh` session on github.com, selected owner/repository, Issues read access for a private repo | Explicit `--check destination` reads one page of the repository issue list using GET. [Issues API](https://docs.github.com/en/rest/issues/issues#list-repository-issues) |
| `gitlab` | Existing approved `glab` session on gitlab.com, project path including subgroups, project issue visibility and read API scope | The same flag reads one page of that project's issue list. [Project issues API](https://docs.gitlab.com/api/issues/#list-all-project-issues) |
| `jira` | Jira Cloud site and project key; Browse Projects with an approved [CLI identity](ticket-delivery.md#bring-an-approved-issue-identity) | Explicit `--check destination` verifies the site and edition via `serverInfo`, then reads the project. You can open the printed project URL in an approved browser session, but that local plan remains Configured. [Jira project API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-projects/) |
| `--target gitlab-host:…`, `--target jira-server:…` | Approved self-managed HTTPS host and project | See the [self-managed setup and checks](ticket-delivery.md#bring-an-approved-issue-identity). |
| `none` | No account | A run generates the brief and evidence queue. |

For mixed setups, check results are per scope; any failed read exits nonzero. Issue lists can be public; GET only confirms readability. Responses and errors stay out of wizard output.

Use the [delivery guide](ticket-delivery.md) for separate opt-in writes, payload review and recovery.


## Existing scripts

The installed `patch-raccoon` command includes the operator tools. Start with `patch-raccoon --help`. Use `rank` for local reports, `route` for a private routing preview, `plan` to prepare grouped tickets, and `deliver` only for the separately approved grouped workflow. `route` selects the routing format for you. Keep evidence and working directories private.

Existing checkout commands `python3 start.py`, `python3 -m patchqueue`, and `python3 -m contrib.TOOL` remain supported for this release. The wheel does not install a top-level `contrib` package; use `patch-raccoon` subcommands after installing. Older flag-only `patch-raccoon` rank invocations still work.
