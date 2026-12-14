# Grouped issue reviews

Produce a private draft without calling a provider:

```sh
umask 077
python3 start.py connect --source file --file examples/portable.json \
  --target github:sample-org/review --save review-demo
python3 start.py run review-demo
# Set RUN to the private/run-* path printed by that command.
python3 -m contrib.ticket_plan review-demo --only github:sample-org/review \
  --queue "$RUN/queue.json" --minimum-priority P2 --cap 10 --out first
```

Read `private/ticket-review-first.json` in private storage. The draft identifies the exact
saved destination, original action IDs, finding memberships, exception state and held counts.
Do not publish the output. `--minimum-priority P2` permits P0 through P2, and `--cap` limits
**draft issues**, not underlying actions. It reports all action IDs held by cap, priority or
routing. A fresh verified change target with consistent owner, resource kind, remediation surface and action can share an issue. Otherwise,
exact patch package, fix version, scanner/package namespace, remediation surface and evidence
type must match. Provider scope, owner, route metadata and account/region boundaries remain
separate. Destination casing and presentation options do not produce new group IDs.

Use `--routing private/routes.json` for a matching routing preview. Unmatched, ambiguous,
conflicting or different-destination routes are held. Tags are never treated as URLs.
No routing file means drafts are prepared locally for the one explicitly chosen destination.
The existing scheduled delivery workflow uses its own plan and ignores these limits;
do not use that workflow expecting these grouped limits to apply.

## What happens when an urgent action can't be routed

The planner exits with an error and does not write a delivery plan when any
P0 or P1 action is held. The error reports each opaque action ID once with a
fixed reason, such as missing routing, another destination, the priority filter
or the issue cap. It never includes account names, digests or destination details
in that diagnostic. A route for a different destination is not proof that
someone else received the action, even when that destination is configured.
For separate destination reviews, first produce and verify separately scoped
queues; do not filter an unsent urgent action out of a delivery plan.

Use `--preview-only` to inspect a private diagnostic draft despite urgent holds.
Check `urgent_blockers` against the queue and resolve each gap. This draft uses a
different schema and cannot be approved or applied. Without urgent holds,
non-urgent actions can still be held and reported in `held_actions`.

## Worked routing-to-plan example

Run from a fresh checkout. The example uses synthetic findings and sends nothing.

```sh
umask 077
mkdir -p private
cat > private/rules-demo.json <<'JSON'
{"schema":"patch-raccoon/routing-policy/v1","default_owner":"triage","tags":{},"rules":[
  {"id":"host","fix_kind":"host_patch","owner":"platform","labels":["patch"],
   "issue_type":"Task","destination":"github:sample-org/review"}
]}
JSON
python3 start.py connect --source file --file examples/inspector.json \
  --target github:sample-org/review --save routed-demo
AS_OF=$(cat examples/as-of.txt)
python3 -m patchqueue --findings examples/inspector.json --as-of "$AS_OF" \
  --format json --output private/routed-queue.json
python3 -m patchqueue --findings examples/inspector.json --as-of "$AS_OF" \
  --routing-policy private/rules-demo.json --format routing-json --output private/routed-preview.json
python3 -m contrib.ticket_plan routed-demo --only github:sample-org/review \
  --queue private/routed-queue.json --routing private/routed-preview.json \
  --require-owner --out routed-demo
```

Pass the **generated preview** to `--routing`, not `rules-demo.json`. Generate both views
with the same evaluation time, evidence inputs and ranking options so the queue
fingerprint matches. A different destination holds affected actions; it never redirects
them. Check `held_actions` in the private review for such omissions.

Use `--require-owner` for a destination where ownerless issues are not acceptable.
It rejects the local draft before writing output if any eligible proposed issue
has no owner, even if the cap would have hidden it. Use a resolved routing owner
or owned workload evidence. An owner label in a draft is not a provider account
or a remote assignment.

## Exceptions and unused artifacts

For an explicitly unavailable, undisputed fix, use this operator-owned file with
`--exceptions private/exceptions.json`:

```json
{"schema":"patch-raccoon/ticket-exceptions/v1","exceptions":[
  {"action_id":"0123456789abcdef0123","owner":"platform","review_by":"2027-01-12T18:00:00Z"}
]}
```

The draft reports overdue reviews separately even if held by the cap. Unknown availability
and patchable actions do not qualify. Unmatched historical records are listed for review,
not assumed remediated. The planner does not grant exceptions or suppress findings.

`--retirement` requires an exact reviewed retirement candidate, resolved destination, workload
inventory, and fresh same-image ECR evidence without a protection-tag match. Give
**both** `patchqueue` commands the same `--workloads`, `--retirement-scope`, and
`--ecr-image-evidence` inputs; add `--retirement` to the planner invocation. The
routing policy must resolve the `retirement` kind at the selected destination. A missing
workload alone is insufficient. The draft supplies push and recorded pull ages, lifecycle
state and ownership evidence. It is a review request, not a deletion recommendation.

## Compare verified captures

Use both full private queues and original count-verified native Inspector capture directories
with `--previous-queue`, `--capture`, `--previous-capture`, `--previous-plan`, `--receipts`
and `--project-id`. The receipts document uses schema
`patch-raccoon/ticket-receipts/v1` and includes `project_id`,
`plan_sha256` (canonical fingerprint of parsed prior plan), and `tickets`. Each
confirmed ticket has `id`, `remote`, `delivery` (the exact 32-hex receipt),
`state: "accepted"`, `accepted_at` and `note` (null or a previously bound
`{id, state}` receipt). Group membership cannot be reconstructed from a legacy action
receipt. Capture filters and scope must be identical, and both must permit ACTIVE and CLOSED.
A missing or suppressed finding never implies remediation. Explicit CLOSED alone is held
because Inspector can close findings after scan eligibility expires. This command never
writes issues, comments, or closures.

A scoped, resolved group can enter [explicit confidential approval and delivery](group-ticket-apply.md). Unrouted, default-owner and unverified base-image proposals remain preview-only. GitLab and Jira use an opaque reference only and require additional destination checks before sending.

A narrowly scoped, [independently reviewed remediation bundle](ticket-remediation-proof.md) can permit a local note proposal. The proposal is not sent and never closes an issue.
