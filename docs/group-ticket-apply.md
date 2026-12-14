# Approve private GitHub grouped tickets

This separate, explicitly selected command never runs from queued or scheduled synchronization.
The only enabled destination is an independently verified private GitHub repository. Hosted
and self-managed GitLab and Jira, and public GitHub, remain preview-only for groups. Confirm
that current repository readers and installed apps should see the selected disclosure level.

Prepare a private [grouped review](ticket-planning.md), inspect proposed group IDs and held
counts, and compute the canonical hash of the parsed plan with `contrib.ticket_lifecycle.fingerprint`.
Use owner-only files and an independently verified numeric GitHub repository ID.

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
Copying just the plan or deleting state provides no deduplication across machines. Closed issues
don't get comments, and older observations can't write
after a later closed check.

An ambiguous write blocks that group. Reconcile the original exact receipt, plan and approval
with `reconcile ... --item GROUP_ID --remote ISSUE_NUMBER`; use `--comment COMMENT_ID` for a
confirmed comment. Reconciliation verifies the scope, marker and exact receipt and sends no
provider writes. No force resend option exists. `receipts ... --out receipts` exports the
current confirmed private group mappings for the matching plan, excluding retirement reviews.
