# Choose where work lands

A setup pairs one findings source and an optional team policy with **zero or more destinations**. Use a different saved setup for another source or policy. A team can keep its detailed queue local, select a single issue tracker, send to several projects on one platform, or send to all three platforms. Destinations come exclusively from the team's setup.

| If you need… | Use… |
|---|---|
| A weekly shortlist to review, with no tracker access | [Guided pilot](weekly-run.md#guided-pilot) |
| One ticket for a group of related changes, with an explicit cap and review | [Grouped planner](ticket-planning.md) and [separate approved apply](#approved-grouped-delivery) |
| Individual action tickets from a saved setup | [Individual preview and delivery](#individual-tickets) |

## Individual tickets

Use the wizard, copy the [fictional setup template](../examples/setups/team.json) to a new `private/NAME.json`, or generate the same structure with flags. Remove destinations you do not use. An empty `destinations` list runs locally. Existing single-`destination` setups continue to work.

```sh
patch-raccoon connect --source file --file examples/portable.json \
  --target github:sample-org/review --target gitlab:sample-group/tools/review \
  --target 'jira:sample-team.atlassian.net/DEMO/10001;security_level_id=10021' --save team
patch-raccoon run team
```

The run directory holds the detailed `draft.md` and the smaller `tickets.json` used for delivery. Set `RUN` to that directory. **Preview only**:

```sh
patch-raccoon tickets team --run-dir "$RUN"
```

**Writes to a tracker.** Stop here unless the audience, payload and destination are approved. First verify the [writer identity](#bring-an-approved-issue-identity) and [persistent ledger](#retries-and-ambiguous-outcomes). For individual tickets, send only that reviewed run to the chosen destination:

```sh
patch-raccoon tickets team --run-dir "$RUN" --only github:sample-org/review --apply
```

Alternatively, for separately approved future runs, `patch-raccoon run team --sync-to github:sample-org/review --sync-to gitlab:sample-group/tools/review` generates and sends a **new** plan. This is not a preview or a retry. These options do not enforce grouped limits.

To deliver to **all configured destinations** in your scheduled workflow, use `patch-raccoon run team --sync-tickets`. The same flags work with the existing AWS collection or offline capture options. Configure the job to run from the same directory with the same persistent state. Run directories and plans stay available when a destination fails. Delivery returns nonzero for a partial failure, continues to the other destinations and can replay just the failed target.

## What is sent

Choose visibility and detail **per target** in its saved configuration or as semicolon-delimited options on a quoted `--target`. The default is `visibility=confidential;detail=reference-only`.

| Detail | Outbound fields |
|---|---|
| `reference-only` | GitHub receives a destination-specific reference, priority, action, SLA state and generic next step. GitLab and Jira receive only an opaque reference and a random delivery receipt, not action details or an observation fingerprint. Recipients need the corresponding private handoff. |
| `package-and-fix` | Adds the package name and candidate fixed version, when their formats are recognized. |
| `full-evidence` | Adds the same fields plus distinct input finding count, scoped asset count and up to five validated CVE IDs with the total number known. Coverage does not prove remediation. |

Both elevated levels require explicit selection and are supported for delivery only to a verified private GitHub repository. On GitLab and Jira, they can be previewed offline but cannot be applied: the current APIs and writer checks do not establish the exact issue audience. Use `visibility=public` only for an audience you intentionally accept; it allows `reference-only` and no elevated evidence. No mode sends raw scanner records, configurations, credentials, asset or workload names, file paths, owners, tags or account IDs. Unrecognized or token-like strings are withheld from elevated fields. Observation fingerprints stay in the private ledger for GitLab and Jira; each attempted write adds an independent random delivery receipt persisted before submission. For a ticket reference, use the corresponding source run's private preview to identify its queue action. Delivering to more destinations creates separate issue histories.

The first observation creates an issue. A changed observation adds a comment or note to the same open issue. An unchanged observation produces zero writes. The writer preserves human titles and descriptions, leaves closed issues alone and ignores older observations for an already mapped action. Removal from a scan does not close a ticket. The individual ticket writer has no branch, merge, transition, assign or remediation operation (grouped delivery supports opt-in create-time assignees; see [approved grouped delivery](#approved-grouped-delivery)).

## Bring an approved issue identity

| Destination | Scope and access needed by the writer |
|---|---|
| **GitHub** | Existing `gh` session or approved app installation for the chosen private repository on github.com, with metadata read and Issues write. Issue creation and comments use the repository Issues API. |
| **GitLab** | Existing `glab` session for the chosen private project on gitlab.com. The identity needs API write capability and a project role allowed to create issues and add notes. The setup's read-only check can use a separate `read_api` identity. No repository push permission is required by the workflow. |
| **Jira Cloud** | Tenant REST v3 over HTTPS. Supply a project key and an issue type ID your project allows for creation. The identity needs Browse Projects, Create Issues and Add Comments. The REST writer delegates tenant-compatible basic authentication to an existing approved curl netrc file. Set `PATCH_RACCOON_JIRA_NETRC_DIR` to the absolute directory holding `<site>.netrc`. Use an owner-private file with a machine entry for that exact site. Patch Raccoon checks the file's metadata and passes its path to curl. It never opens the credential file or saves credentials. A browser login alone cannot authorize the writer. Scoped-token or OAuth installations requiring Atlassian's API gateway need a different transport. |
| **GitLab Self-Managed** | Target `gitlab-host:gitlab.tools.example/team/subgroup/project`. API v4 over HTTPS, host-specific project or personal token. Use `read_api` for a read-only check, and an approved narrowly scoped identity with `api` and permission to create and add notes for ticket delivery. |
| **Jira Server/Data Center** | Target `jira-server:jira.tools.example/DEMO/10001;security_level_id=10021`. REST v2 over HTTPS, using plain-text Jira descriptions and comments. The launcher supports PAT-capable instances through a host-specific token. Confirm permissions to browse, create, comment and set the approved security level. Older Jira Server installations without supported PAT/API behavior are unverified. |

Use lowercase DNS hosts without scheme, port, user info or path in self-managed targets. The instance must serve its issue API at the HTTPS origin root, use a certificate trusted by the local runtime, and not require a redirect or proxy for this path. Put the single PAT in an owner-only POSIX file named `HOST.token` under the absolute directory set by `PATCH_RACCOON_GITLAB_TOKEN_DIR` or `PATCH_RACCOON_JIRA_TOKEN_DIR`. Do not paste tokens into a target or CLI argument. Both Jira Cloud and self-managed transports reject `3xx` redirects (`2xx`-only), bypass ambient HTTP proxies (`--noproxy "*"`), and reject symlinked credential or state files.

Run `patch-raccoon connect --config team --check destination` to explicitly check selected credentials and project read access. Jira also starts **each apply or reconciliation invocation** with an unauthenticated `GET /rest/api/2/serverInfo`: reported edition and base URL must agree with your configured HTTPS host before any authenticated request. An ambiguous result stops the operation; the client does not try another host. Connectivity checks do not certify issue creation permissions or the actual audience. Offline setup, report and preview do not contact destinations.

Confidential delivery requires exact private project metadata and enabled issues for GitHub and GitLab. GitHub uses repository privacy; GitLab also submits `confidential=true` and verifies it before accepting a created issue or adding a note. For Jira, approve the issue security level in your project, record that ID as `security_level_id`, and grant the delivery identity permission to set it. Jira delivery requires an authenticated project read, denial of anonymous project access, and the exact configured level in `GET project/KEY/securitylevel`. Create requests explicitly set that level; receipts and existing issue reads must confirm it before further writes. An opaque reference is defense in depth, not permission to write to an unknown or public audience. Missing or unverified capability stops the default write; it does not fall back to public. A receipt with changed or missing confidentiality remains pending and must not be resent automatically. Jira setups without a level remain usable for offline previews. The checks cannot audit all tenant roles, future sharing changes or site administrator access. Some Jira projects need additional required fields or screen configuration; a failed creation is not assumed successful.

[GitHub issues](https://docs.github.com/en/rest/issues/issues#create-an-issue) · [GitHub issue comments](https://docs.github.com/en/rest/issues/comments#create-an-issue-comment) · [GitLab issues](https://docs.gitlab.com/api/issues/#new-issue) · [GitLab notes](https://docs.gitlab.com/api/notes/#create-new-issue-note) · [Jira issues](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/) · [Jira comments](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-comments/) · [Atlassian basic auth](https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/)

[GitLab API authentication](https://docs.gitlab.com/api/rest/authentication/) · [GitLab confidential issue access](https://docs.gitlab.com/user/project/issues/confidential_issues/) · [Jira deployment information](https://support.atlassian.com/jira-align/kb/how-to-check-if-jira-is-up-and-can-reply-to-jira-align-connectors-api-calls/) · [Jira Cloud project security levels](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-project-permission-schemes/) · [Jira Data Center project API](https://developer.atlassian.com/server/jira/platform/rest/v10005/api-group-project/) · [Jira Data Center PATs](https://developer.atlassian.com/server/jira/platform/personal-access-token/)

## Retries and ambiguous outcomes

Keep and back up `private/ticket-state/` on a persistent local filesystem. Each destination has its own owner-only (`0600`) SQLite ledger and writer lock. The writer checks the remote project's identity and records the intended write **before** sending it. A timeout, malformed receipt or interrupted process can mean the provider accepted the write. Automatic retries stop at the unresolved action in that destination. Other destinations continue. A second independent ledger, a lost ledger or a restored out-of-date backup cannot guarantee duplicate prevention. Use one authoritative state directory per destination.

After checking the destination privately for the reference in the failure message, supply the issue number, GitLab project-local IID or Jira issue key. For an uncertain comment, also supply its provider comment ID. The writer checks the issue scope, reference and the unique receipt before acknowledging it locally.

```sh
patch-raccoon tickets team --run-dir "$RUN" --only "$TARGET" \
  --reconcile "$REFERENCE" --issue "$ISSUE"
# For a comment, add: --comment "$COMMENT_ID"
```

Only after independently confirming that **no remote write occurred** may an operator use `--reconcile "$REFERENCE" --confirm-absent` with the same run and target. This clears the pending intent locally. It does not send a ticket. A mistaken absence confirmation can cause a duplicate on the next delivery.

For a private grouping and capacity review, use the [offline grouped ticket planner](ticket-planning.md). Its limits do not govern this delivery command. Approved groups use a [separate apply and reconciliation command](#approved-grouped-delivery). Grouped GitLab.com apply uses the same host-specific token pattern as self-managed GitLab, not the legacy wrapper session.

## Approved grouped delivery

```mermaid
flowchart LR
    P["1. Offline Grouped Plan\n(patch-raccoon plan\n0 urgent holds)"] --> H["2. Pin Plan Digest\n(canonical_sha256 +\nexact project ID)"]
    H --> A["3. Render Approval\n(deliver prepare ->\nexact outbound body)"]
    A --> R["4. Human Sign-Off\n(Inspect payload &\ncopy approval SHA-256)"]
    R --> W["5. Gated Apply\n(deliver apply -> 0600 ledger\n& confidentiality check)"]
```

This separate, explicitly selected command never runs from queued or scheduled synchronization.
GitHub requires a private repository. GitLab.com and self-managed GitLab require a
private project and a confidential issue. Jira Cloud and supported self-managed editions
require a project that denies anonymous access, an explicitly configured issue type and
security level, and credentials that can set that level on issue creation. An administrator
must independently approve the actual readers of the selected project and issue level;
an ID or permission response cannot prove the enrolled audience. Unsupported capabilities,
public destinations, unverified scope, and ambiguous writes fail closed.

Prepare a private [grouped review](ticket-planning.md), inspect proposed group IDs and held
counts, and compute the canonical hash of the parsed plan with `patchqueue.inputs.canonical_sha256` (aliased as `patchqueue.ops.tickets.lifecycle.fingerprint`).
Use owner-only files and an independently verified numeric project or repository ID. Plans created before urgent coverage was checked must be regenerated before approval or apply. Keep original plans and approvals for read-only receipt export or reconciliation.

```sh
patch-raccoon deliver prepare team --only github:example/review \
  --plan private/ticket-review-first.json --sha256 REVIEWED_PLAN_SHA \
  --issue 0123456789abcdef0123 --project-id 123 --approval first
```

Repeat `--issue` for multiple explicit groups, at most 50 and within the review's issue cap.
For a streamlined setup-to-delivery flow across GitHub, GitLab, or Jira, generate a starter policy,
discover read-only provider IDs (`project_id`, plus Jira `issue_type_ids` and `security_level_ids`),
plan directly from the saved setup, and batch-approve every planned issue (`--all-issues` requires a non-empty plan with more than 0 issues and is capped at 50 issues per batch), route label, and route assignee:

```sh
patch-raccoon connect --source file --file examples/portable.json \
  --target github:sample-org/review --init-routing rules --save team
patch-raccoon connect --config team --discover
patch-raccoon plan team --only github:sample-org/review --out first
patch-raccoon deliver prepare team --only github:sample-org/review \
  --plan private/ticket-review-first.json --sha256 REVIEWED_PLAN_SHA \
  --all-issues --allow-route-labels --allow-route-assignees --discover-project-id --approval first
```

The chosen group must already have a resolved non-default owner and a routing rule for the
exact repository. Selecting an unrouted, default-triage or ownerless draft never authorizes
delivery. Approve route labels individually with `--allow-label` (or together with `--allow-route-labels`)
and assignees with `--allow-assignee` (or `--allow-route-assignees`). Labels and assignees are sent only on create
(labels on private GitHub only). Assignees require confidential visibility and provider-specific identifiers:
GitHub usernames (`assignees`), numeric GitLab user IDs (`assignee_ids`), Jira Cloud `accountId`
(at most one per issue), or Jira Server/Data Center username (at most one per issue). Note that
`connect --discover` uses the configured read client (`gh`, `glab`, or Jira credentials; Jira also verifies
anonymous-access denial before reading IDs when confidential visibility is enabled, the default), while grouped GitLab.com `deliver` commands use
`${PATCH_RACCOON_GITLAB_TOKEN_DIR}/gitlab.com.token`.
Review the exact outbound payload in `private/group-approval-first.json` and use the separately
printed approval digest to opt in:

```sh
patch-raccoon deliver apply team --only github:sample-org/review \
  --plan private/ticket-review-first.json --sha256 REVIEWED_APPROVAL_SHA --approval first
```

The runner rechecks repository ID and confidentiality before each selected operation.
It creates an issue or adds a changed observation. It does not change issue state, send
verified-gone notes, suppress findings, grant exceptions, or delete artifacts. The default
payload carries only minimal reviewed content; higher detail uses the existing evidence
allowlist. The flow refuses duplicate claims by legacy and grouped writers for the same
action and destination. Both writers must use the same persistent, owner-private ticket state.
A local registry pins the immutable GitHub repository ID to its approved locator. A renamed or
transferred repository is held for manual state reconciliation, not treated as an empty ledger.
On upgrade, an old ledger with the same numeric ID at another locator is also held for
manual review; older ledgers did not record the provider, so even a cross-provider numeric
collision is ambiguous. New ledgers record the exact provider, keeping known GitLab and Jira
IDs separate from GitHub. Do not run old and new versions concurrently against that state.
For private GitHub delivery explicitly approved at `package-and-fix` or
`full-evidence`, groups of more than three actions show their action count and
at most three distinct summaries, ranked by priority and then per-action finding
count. Summaries are selected from the existing disclosure allowlist. At
`full-evidence`, the group also shows its distinct input finding count: it is not
the sum of overlapping per-action counts. The full membership and evidence
remain in the private plan, with no issue splitting.
During `prepare`, `--large-group-actions N` sets the inclusive action
threshold (default: 4), and `--large-group-findings N` adds an optional inclusive
threshold for distinct input findings (default: off). Either threshold triggers
the counted summary layout. Both accept whole numbers from 1 to 10,000,000.
The three-summary cap applies even if both thresholds are above the measured
counts. These flags only affect elevated GitHub presentation, never group
membership or destination privacy. Review the settings and rendered payload in
the resulting approval; `apply` and recovery use that exact approval and do not
accept threshold flags. Reference-only bodies do not
gain any details. Older elevated approvals that would render a different body
must be re-prepared and explicitly approved before applying. Exact old approvals
remain valid for read-only reconciliation and receipts; this does not retry a
pending write. To update an already sent group with changed text, use a newer
observation rather than replaying its old timestamp.

Copying just the plan or deleting state provides no deduplication across machines. Closed issues
don't get comments, and older observations can't write
after a later closed check.

An ambiguous write blocks that group. Reconcile the original exact receipt, plan and approval
with `reconcile ... --item GROUP_ID --remote ISSUE_NUMBER`; use `--comment COMMENT_ID` for a
confirmed comment. Reconciliation verifies the scope, marker and exact receipt and sends no
provider writes. No force resend option exists. `receipts ... --out receipts` exports the
current confirmed private group mappings for the matching plan, excluding retirement and base verification reviews.

### Enterprise providers

Use the configured destination selector in place of `github:example/review` in both
commands. Verify the immutable numeric project ID and, for Jira, the configured
issue type and security level with the destination administrator. Jira route
`issue_type` text is advisory; the configured `issue_type_id` controls the issue
actually created, independently of the route text. Jira requires
`CREATE_ISSUES` and `SET_ISSUE_SECURITY` on the bound project; a listed level
alone is insufficient. Creation sends the configured level explicitly and checks
it on the returned issue before recording acceptance. If a server deployment
does not expose the required scope or permission checks, it stays preview-only.

GitLab.com grouped apply uses the same redirect-denying HTTPS transport as
self-managed GitLab, with owner-private
`${PATCH_RACCOON_GITLAB_TOKEN_DIR}/gitlab.com.token` rather than the ambient
`glab` profile. Self-managed GitLab uses its configured host's token file.
Jira keeps the site-specific credentials described in [writer setup](#bring-an-approved-issue-identity).

GitLab and Jira grouped apply send only an opaque reference and a per-write
receipt, not severity, package/advisory details, labels or owner names. This
limits exposure if a provider's access rules are later changed. Route labels
must be empty; elevated disclosure and label delivery remain preview-only.
Every GitLab create sends the confidential flag and readback must confirm it.
Existing issues are checked for expected scope and confidentiality before adding
an observation. If a write outcome is ambiguous, keep the pending receipt and
reconcile it; do not retry by creating a second issue. Jira reconciliation uses
the key from the exact configured project in place of ISSUE_NUMBER.

Provider references: [GitLab issues API](https://docs.gitlab.com/api/issues/),
[GitLab confidential issues](https://docs.gitlab.com/user/project/issues/confidential_issues/),
[Jira Cloud project security levels](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-project-permission-schemes/),
[Jira Data Center REST API examples](https://developer.atlassian.com/server/jira/platform/jira-rest-api-examples/).

#### Urgent base-image verification

A plan prepared with `--verify-base-image` can include a review-only request
for an urgent action whose base-image lineage is not verified. It needs one
existing P0/P1 patch action, a reviewed owner and exact routing, and the same
explicit group selection and approval as other issues. On GitHub the outbound
title asks the owner to verify the base image. It does not claim that a patch
or rebuild is due, send a candidate fix, or transmit configured route labels.
GitLab and Jira continue to send only the opaque reference and delivery receipt.

These groups cannot later be reused as remediation issues and do not appear
in the remediation receipt export or verified-gone workflows. A separately
reviewed and approved remediation group can later track the original action.
If remediation is already tracked, redundant verification is held. Local
delivery state and uncertain-write recovery are retained normally; reconcile
a pending write rather than retrying it.
