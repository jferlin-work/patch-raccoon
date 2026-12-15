# Approve confidential grouped tickets

This separate, explicitly selected command never runs from queued or scheduled synchronization.
GitHub requires a private repository. GitLab.com and self-managed GitLab require a
private project and a confidential issue. Jira Cloud and supported self-managed editions
require a project that denies anonymous access, an explicitly configured issue type and
security level, and credentials that can set that level on issue creation. An administrator
must independently approve the actual readers of the selected project and issue level;
an ID or permission response cannot prove the enrolled audience. Unsupported capabilities,
public destinations, unverified scope, and ambiguous writes fail closed.

Prepare a private [grouped review](ticket-planning.md), inspect proposed group IDs and held
counts, and compute the canonical hash of the parsed plan with `contrib.ticket_lifecycle.fingerprint`.
Use owner-only files and an independently verified numeric project or repository ID. Plans created before urgent coverage was checked must be regenerated before approval or apply. Keep original plans and approvals for read-only receipt export or reconciliation.

```sh
python3 -m contrib.group_ticket_apply prepare team --only github:example/review \
  --plan private/ticket-review-first.json --sha256 REVIEWED_PLAN_SHA \
  --issue 0123456789abcdef0123 --project-id 123 --approval first
```

Repeat `--issue` for multiple explicit groups, at most 50 and within the review's issue cap.
The chosen group must already have a resolved non-default owner and a routing rule for the
exact repository. Selecting an unrouted, default-triage or ownerless draft never authorizes
delivery. Approve route labels individually with `--allow-label`. Labels are sent only on create.
Review the exact outbound payload in `private/group-approval-first.json` and use the separately
printed approval digest to opt in:

```sh
python3 -m contrib.group_ticket_apply apply team --only github:example/review \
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
current confirmed private group mappings for the matching plan, excluding retirement reviews.

## Enterprise providers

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
Jira keeps the site-specific credentials described in [Ticket delivery](ticket-delivery.md).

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

### Urgent base-image verification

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
