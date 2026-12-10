# Choose where work lands

A setup pairs one findings source and an optional team policy with **zero or more destinations**. Use a different saved setup for another source or policy. A team can keep its detailed queue local, select a single issue tracker, send to several projects on one platform, or send to all three platforms. Destinations come exclusively from the team's setup.

## Configure, preview, automate

Use the wizard, copy the [fictional setup template](../examples/setups/team.json) to a new `private/NAME.json`, or generate the same structure with flags. Remove destinations you do not use. An empty `destinations` list runs locally. Existing single-`destination` setups continue to work.

```sh
python3 start.py connect --source file --file examples/portable.json \
  --target github:sample-org/review --target gitlab:sample-group/tools/review \
  --target jira:sample-team.atlassian.net/DEMO/10001 --save team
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

The title identifies the action and a destination-specific reference. The body contains that reference, priority, action, SLA state, a short next step and a content fingerprint. Each attempted write adds a unique delivery receipt. For a reference on a ticket, rerun the local preview for its source run. The line above its title identifies the private queue action. A recipient needs access to that run or a handoff from someone who has it to identify the affected package. Package names, versions, advisories, assets, task counts, tags, owner names, paths and raw scanner records stay in the private queue. Review the outbound preview before choosing the audience. Sending to more systems discloses the summary to more people and creates a separate issue history in each.

The first observation creates an issue. A changed observation adds a comment or note to the same open issue. An unchanged observation produces zero writes. The writer preserves human titles and descriptions, leaves closed issues alone and ignores older observations for an already mapped action. Removal from a scan does not close a ticket. The writer has no branch, merge, transition, assign or remediation operation.

## Bring an approved issue identity

| Destination | Scope and access needed by the writer |
|---|---|
| **GitHub** | Existing `gh` session or approved app installation for the chosen private repository on github.com, with metadata read and Issues write. Issue creation and comments use the repository Issues API. |
| **GitLab** | Existing `glab` session for the chosen private project on gitlab.com. The identity needs API write capability and a project role allowed to create issues and add notes. The setup's read-only check can use a separate `read_api` identity. No repository push permission is required by the workflow. |
| **Jira Cloud** | Tenant REST v3 over HTTPS. Supply a project key and an issue type ID your project allows for creation. The identity needs Browse Projects, Create Issues and Add Comments. The REST writer delegates tenant-compatible basic authentication to an existing approved curl netrc file. Set `PATCH_RACCOON_JIRA_NETRC_DIR` to the absolute directory holding `<site>.netrc`. Use an owner-private file with a machine entry for that exact site. Patch Raccoon checks the file's metadata and passes its path to curl. It never opens the credential file or saves credentials. A browser login alone cannot authorize the writer. Scoped-token or OAuth installations requiring Atlassian's API gateway need a different transport. |

The selected project must already exist. GitHub and GitLab publication requires private project metadata and enabled issues. Jira requires a successful authenticated project read and denial of an anonymous project read. The latter check cannot audit all tenant roles or future sharing changes. Project-specific required fields beyond Jira project, type, summary and description can cause the provider to reject creation.

[GitHub issues](https://docs.github.com/en/rest/issues/issues#create-an-issue) · [GitHub issue comments](https://docs.github.com/en/rest/issues/comments#create-an-issue-comment) · [GitLab issues](https://docs.gitlab.com/api/issues/#new-issue) · [GitLab notes](https://docs.gitlab.com/api/notes/#create-new-issue-note) · [Jira issues](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/) · [Jira comments](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-comments/) · [Atlassian basic auth](https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/)

## Retries and ambiguous outcomes

Keep and back up `private/ticket-state/` on a persistent local filesystem. Each destination has its own SQLite ledger and writer lock. The writer checks the remote project's identity and records the intended write **before** sending it. A timeout, malformed receipt or interrupted process can mean the provider accepted the write. Automatic retries stop at the unresolved action in that destination. Other destinations continue. A second independent ledger, a lost ledger or a restored out-of-date backup cannot guarantee duplicate prevention. Use one authoritative state directory per destination.

After checking the destination privately for the reference in the failure message, supply the issue number, GitLab project-local IID or Jira issue key. For an uncertain comment, also supply its provider comment ID. The writer checks the issue scope, reference and the unique receipt before acknowledging it locally.

```sh
python3 start.py tickets team --run-dir "$RUN" --only "$TARGET" \
  --reconcile "$REFERENCE" --issue "$ISSUE"
# For a comment, add: --comment "$COMMENT_ID"
```

Only after independently confirming that **no remote write occurred** may an operator use `--reconcile "$REFERENCE" --confirm-absent` with the same run and target. This clears the pending intent locally. It does not send a ticket. A mistaken absence confirmation can cause a duplicate on the next delivery.
