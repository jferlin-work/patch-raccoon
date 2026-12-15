# Connect a findings source and prepare work

Run from the unzipped source or the root of a checkout. Paths in a saved setup are relative to the directory where you run it, unless absolute. Use the same working directory for a scheduled job.

1. Run `python3 start.py connect`. Choose a source, zero, one or multiple issue destinations and an optional SLA. Setup validates the shape of the scope. It calls no provider and writes nothing until you explicitly save.
2. Save as a short name such as `team`. The wizard creates `private/team.json`. Reopen the plan with `python3 start.py connect --config team`. The file contains scope and policy. Credentials stay in the operator's existing CLI or browser session.
3. Run `python3 start.py run team` for a file source. The output includes a brief and detailed queue. If you selected a tracker, the run also prepares a private Markdown ticket draft. A run publishes the files together after validation. A failed run preserves previous results. To generate only a named local draft, use `python3 start.py connect --config team --preview review`.

Configurations and individually named previews use new filenames. To change settings, edit the private JSON locally or save another setup. Every use validates the configuration again. Use private, operator-owned storage. POSIX outputs are owner-only. On Windows use a private directory with suitable ACLs. Generated shell recipes use POSIX syntax.

## Set a policy once

There is no default SLA. To apply an existing policy, add `--policy path/to/policy.json` when saving. The settings are copied into the setup. Here is a **fictional example** with a team that tracks high and medium findings:

```json
{
  "sla_days": {"HIGH": 10, "MEDIUM": 45},
  "top": 5
}
```

The equivalent SLA flag is `--sla high=10,medium=45`. Select any subset of CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL and UNTRIAGED. Limits are whole elapsed days from the scanner's first observation. Exactly at the limit is within target. A missing or future first observation leaves the age unknown. Unspecified severities have no deadline. The brief counts overdue and unknown-age findings separately. The private queue retains per-finding and per-action details.

Policy JSON can also set the engine's existing `max_context_age_hours`, `max_runtime_age_hours`, `max_epss_age_days` and `high_epss` settings. Missing settings inherit the native defaults. Thresholds apply only where the input supplies relevant evidence. [Python policy and input contract](api.md)

For ECR images, attach a private rebuild map with `--base-lineage FILE`, an installed dependency graph with `--package-graph FILE`, or an index/tag manifest map with `--digest-map FILE` (requires `--workloads FILE`). Attach local threat and scan evidence with `--kev FILE`, `--epss FILE` (`.csv` or `.csv.gz`), and repeatable `--coverage FILE`. [Generate the map from build evidence](build-provenance.md)

## Choose the source

| Source | Scope and next step |
|---|---|
| `file` | Supply `--file FILE` with complete Inspector, Trivy v2 or portable JSON. Add `--workloads FILE` if available. `connect --config team --check source` validates local evidence. [Formats and inventory](inputs.md) |
| `aws` | Supply `--profile NAME --region REGION --account ACCOUNT`. Use an existing AWS CLI v2 SSO profile with read-only Inspector access. Obtain a fresh independent count for ACTIVE package findings in the same account and region across all severities and resources. Run `python3 start.py run team --collect --expect-total "$EXPECTED_TOTAL"`. Collection uses the existing paginated, count-verified collector. To reuse a capture, use `python3 start.py run team --capture "$CAPTURE"`. Replay verifies scope, checksums and the independent count. [Count and retry guidance](collection.md) |
| `gcp` | Supply `--image LOCATION-docker.pkg.dev/PROJECT/REPOSITORY/IMAGE@sha256:DIGEST` with the full immutable digest. Setup generates the scoped `gcloud artifacts vulnerabilities list` command. Run it separately in your approved read-only session against an already enabled service. An empty listing does not establish coverage. |

[Create reader roles, see the exact APIs, and choose a file format](read-only-setup.md).

GCP is export-only. Listing existing occurrences requires permission to read them in the selected project, such as the Occurrences Viewer role. Review the permissions of the existing identity with your administrator. The wizard never invokes gcloud, activates scanning or changes IAM. [Google CLI reference](https://docs.cloud.google.com/sdk/gcloud/reference/artifacts/vulnerabilities/list) · [Artifact Analysis investigation guide](https://cloud.google.com/artifact-analysis/docs/investigate-vulnerabilities)

Raw v1 occurrences are not ranked directly. Use the [offline GCP converter](read-only-setup.md#gcp-project-scoped-artifact-analysis-export) to retain the source occurrence and exact asset digest, then use a file setup with the converted JSON. Conversion does not verify completeness.

## Choose where to track the work

**Configured** means the scope passed local validation. **Verified** names a particular successful read in the current invocation. A local source check validates the supplied evidence only. A destination check does not authorize ticket writes, code changes, branches or merges. Verification is never cached. **Not connected** means no destination was chosen.

| Destination | Credential and scope | What the operator can verify |
|---|---|---|
| `github` | Existing approved `gh` session on github.com, selected owner/repository, Issues read access for a private repo | Explicit `--check destination` reads one page of the repository issue list using GET. [Issues API](https://docs.github.com/en/rest/issues/issues#list-repository-issues) |
| `gitlab` | Existing approved `glab` session on gitlab.com, project path including subgroups, project issue visibility and read API scope | The same flag reads one page of that project's issue list. [Project issues API](https://docs.gitlab.com/api/issues/#list-all-project-issues) |
| `jira` | Existing Jira Cloud browser session, site hostname and project key, Browse Projects permission | Open the generated read-only project URL. Compare the returned key and site. The wizard leaves Jira Configured. [Jira project API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-projects/) |
| `--target gitlab-host:…`, `--target jira-server:…` | Approved self-managed HTTPS host and project | See the [self-managed setup and checks](ticket-delivery.md#bring-an-approved-issue-identity). |
| `none` | No account | A run generates the brief and evidence queue. |

For a mixed setup, the check visits each configured scope. Its exit status is nonzero if any scope still needs a manual check or any read failed. Each successful read is identified separately. An issue list may be publicly readable. A successful GET proves only that endpoint was readable. Provider response bodies and errors stay out of wizard output. GCP remains export-only; the setup does not call GCP.

See [ticket delivery](ticket-delivery.md) for opt-in writes, approved payloads and recovery. A connectivity check does not authorize a write.
