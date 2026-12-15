# Choose where work lands

A setup pairs one findings source and an optional team policy with **zero or more destinations**. Use a different saved setup for another source or policy. A team can keep its detailed queue local, select a single issue tracker, send to several projects on one platform, or send to all three platforms. Destinations come exclusively from the team's setup.

| If you need… | Use… |
|---|---|
| A weekly shortlist to review, with no tracker access | [Guided pilot](guided-pilot.md) |
| One ticket for a group of related changes, with an explicit cap and review | [Grouped planner](ticket-planning.md) and [separate approved apply](group-ticket-apply.md) |
| Individual action tickets from a saved setup | The preview and delivery commands below |

## Configure, preview, automate

Use the wizard, copy the [fictional setup template](../examples/setups/team.json) to a new `private/NAME.json`, or generate the same structure with flags. Remove destinations you do not use. An empty `destinations` list runs locally. Existing single-`destination` setups continue to work.

```sh
python3 start.py connect --source file --file examples/portable.json \
  --target github:sample-org/review --target gitlab:sample-group/tools/review \
  --target 'jira:sample-team.atlassian.net/DEMO/10001;security_level_id=10021' --save team
python3 start.py run team
```

The run directory holds the detailed `draft.md` and the smaller `tickets.json` used for delivery. Set `RUN` to that directory. These commands expose the outbound summary, opt in on one reviewed run, or automate selected destinations on subsequent runs:

```sh
python3 start.py tickets team --run-dir "$RUN"
python3 start.py tickets team --run-dir "$RUN" --only github:sample-org/review --apply
python3 start.py run team --sync-to github:sample-org/review --sync-to gitlab:sample-group/tools/review
```

To deliver to **all configured destinations** in your scheduled workflow, use `python3 start.py run team --sync-tickets`. The same flags work with the existing AWS collection or offline capture options. Configure the job to run from the same directory with the same persistent state. Run directories and plans stay available when a destination fails. Delivery returns nonzero for a partial failure, continues to the other destinations and can replay just the failed target.

## What is sent

Choose visibility and detail **per target** in its saved configuration or as semicolon-delimited options on a quoted `--target`. The default is `visibility=confidential;detail=reference-only`.

| Detail | Outbound fields |
|---|---|
| `reference-only` | GitHub receives a destination-specific reference, priority, action, SLA state and generic next step. GitLab and Jira receive only an opaque reference and a random delivery receipt, not action details or an observation fingerprint. Recipients need the corresponding private handoff. |
| `package-and-fix` | Adds the package name and candidate fixed version, when their formats are recognized. |
| `full-evidence` | Adds the same fields plus distinct input finding count, scoped asset count and up to five validated CVE IDs with the total number known. Coverage does not prove remediation. |

Both elevated levels require explicit selection and are supported for delivery only to a verified private GitHub repository. On GitLab and Jira, they can be previewed offline but cannot be applied: the current APIs and writer checks do not establish the exact issue audience. Use `visibility=public` only for an audience you intentionally accept; it allows `reference-only` and no elevated evidence. No mode sends raw scanner records, configurations, credentials, asset or workload names, file paths, owners, tags or account IDs. Unrecognized or token-like strings are withheld from elevated fields. Observation fingerprints stay in the private ledger for GitLab and Jira; each attempted write adds an independent random delivery receipt persisted before submission. For a ticket reference, use the corresponding source run's private preview to identify its queue action. Delivering to more destinations creates separate issue histories.

The first observation creates an issue. A changed observation adds a comment or note to the same open issue. An unchanged observation produces zero writes. The writer preserves human titles and descriptions, leaves closed issues alone and ignores older observations for an already mapped action. Removal from a scan does not close a ticket. The writer has no branch, merge, transition, assign or remediation operation.

## Bring an approved issue identity

| Destination | Scope and access needed by the writer |
|---|---|
| **GitHub** | Existing `gh` session or approved app installation for the chosen private repository on github.com, with metadata read and Issues write. Issue creation and comments use the repository Issues API. |
| **GitLab** | Existing `glab` session for the chosen private project on gitlab.com. The identity needs API write capability and a project role allowed to create issues and add notes. The setup's read-only check can use a separate `read_api` identity. No repository push permission is required by the workflow. |
| **Jira Cloud** | Tenant REST v3 over HTTPS. Supply a project key and an issue type ID your project allows for creation. The identity needs Browse Projects, Create Issues and Add Comments. The REST writer delegates tenant-compatible basic authentication to an existing approved curl netrc file. Set `PATCH_RACCOON_JIRA_NETRC_DIR` to the absolute directory holding `<site>.netrc`. Use an owner-private file with a machine entry for that exact site. Patch Raccoon checks the file's metadata and passes its path to curl. It never opens the credential file or saves credentials. A browser login alone cannot authorize the writer. Scoped-token or OAuth installations requiring Atlassian's API gateway need a different transport. |
| **GitLab Self-Managed** | Target `gitlab-host:gitlab.tools.example/team/subgroup/project`. API v4 over HTTPS, host-specific project or personal token. Use `read_api` for a read-only check, and an approved narrowly scoped identity with `api` and permission to create and add notes for ticket delivery. |
| **Jira Server/Data Center** | Target `jira-server:jira.tools.example/DEMO/10001;security_level_id=10021`. REST v2 over HTTPS, using plain-text Jira descriptions and comments. The launcher supports PAT-capable instances through a host-specific token. Confirm permissions to browse, create, comment and set the approved security level. Older Jira Server installations without supported PAT/API behavior are unverified. |

Use lowercase DNS hosts without scheme, port, user info or path in self-managed targets. The instance must serve its issue API at the HTTPS origin root, use a certificate trusted by the local runtime, and not require a redirect or proxy for this path. Put the single PAT in an owner-only POSIX file named `HOST.token` under the absolute directory set by `PATCH_RACCOON_GITLAB_TOKEN_DIR` or `PATCH_RACCOON_JIRA_TOKEN_DIR`. Do not paste tokens into a target or CLI argument. The self-managed transports reject redirects and symlinked token files. Public Cloud transport configuration is unchanged.

Run `python3 start.py connect --config team --check destination` to explicitly check selected credentials and project read access. Jira also starts **each apply or reconciliation invocation** with an unauthenticated `GET /rest/api/2/serverInfo`: reported edition and base URL must agree with your configured HTTPS host before any authenticated request. An ambiguous result stops the operation; the client does not try another host. Connectivity checks do not certify issue creation permissions or the actual audience. Offline setup, report and preview do not contact destinations.

Confidential delivery requires exact private project metadata and enabled issues for GitHub and GitLab. GitHub uses repository privacy; GitLab also submits `confidential=true` and verifies it before accepting a created issue or adding a note. For Jira, approve the issue security level in your project, record that ID as `security_level_id`, and grant the delivery identity permission to set it. Jira delivery requires an authenticated project read, denial of anonymous project access, and the exact configured level in `GET project/KEY/securitylevel`. Create requests explicitly set that level; receipts and existing issue reads must confirm it before further writes. An opaque reference is defense in depth, not permission to write to an unknown or public audience. Missing or unverified capability stops the default write; it does not fall back to public. A receipt with changed or missing confidentiality remains pending and must not be resent automatically. Jira setups without a level remain usable for offline previews. The checks cannot audit all tenant roles, future sharing changes or site administrator access. Some Jira projects need additional required fields or screen configuration; a failed creation is not assumed successful.

[GitHub issues](https://docs.github.com/en/rest/issues/issues#create-an-issue) · [GitHub issue comments](https://docs.github.com/en/rest/issues/comments#create-an-issue-comment) · [GitLab issues](https://docs.gitlab.com/api/issues/#new-issue) · [GitLab notes](https://docs.gitlab.com/api/notes/#create-new-issue-note) · [Jira issues](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/) · [Jira comments](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-comments/) · [Atlassian basic auth](https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/)

[GitLab API authentication](https://docs.gitlab.com/api/rest/authentication/) · [GitLab confidential issue access](https://docs.gitlab.com/user/project/issues/confidential_issues/) · [Jira deployment information](https://support.atlassian.com/jira-align/kb/how-to-check-if-jira-is-up-and-can-reply-to-jira-align-connectors-api-calls/) · [Jira Cloud project security levels](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-project-permission-schemes/) · [Jira Data Center project API](https://developer.atlassian.com/server/jira/platform/rest/v10005/api-group-project/) · [Jira Data Center PATs](https://developer.atlassian.com/server/jira/platform/personal-access-token/)

## Retries and ambiguous outcomes

Keep and back up `private/ticket-state/` on a persistent local filesystem. Each destination has its own SQLite ledger and writer lock. The writer checks the remote project's identity and records the intended write **before** sending it. A timeout, malformed receipt or interrupted process can mean the provider accepted the write. Automatic retries stop at the unresolved action in that destination. Other destinations continue. A second independent ledger, a lost ledger or a restored out-of-date backup cannot guarantee duplicate prevention. Use one authoritative state directory per destination.

After checking the destination privately for the reference in the failure message, supply the issue number, GitLab project-local IID or Jira issue key. For an uncertain comment, also supply its provider comment ID. The writer checks the issue scope, reference and the unique receipt before acknowledging it locally.

```sh
python3 start.py tickets team --run-dir "$RUN" --only "$TARGET" \
  --reconcile "$REFERENCE" --issue "$ISSUE"
# For a comment, add: --comment "$COMMENT_ID"
```

Only after independently confirming that **no remote write occurred** may an operator use `--reconcile "$REFERENCE" --confirm-absent` with the same run and target. This clears the pending intent locally. It does not send a ticket. A mistaken absence confirmation can cause a duplicate on the next delivery.

For a private grouping and capacity review, use the [offline grouped ticket planner](ticket-planning.md). Its limits do not govern this delivery command. Approved groups use a [separate apply and reconciliation command](group-ticket-apply.md). Grouped GitLab.com apply uses the same host-specific token pattern as self-managed GitLab, not the legacy wrapper session.
