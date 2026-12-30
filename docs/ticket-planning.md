# Grouped issue reviews

[Urgent holds](#urgent-routing-holds) · [Route to a plan](#worked-routing-to-plan-example) · [Exceptions](#exceptions-and-unused-artifacts) · [Capture comparison](#compare-verified-captures) · [Note preview](#verified-gone-note-preview)

Produce a private draft without calling a provider:

```sh
umask 077
patch-raccoon connect --source file --file examples/portable.json \
  --target github:sample-org/review --save review-demo
patch-raccoon run review-demo
# Set RUN to the private/run-* path printed by that command.
patch-raccoon plan review-demo --only github:sample-org/review \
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

Use `--routing private/routes.json` for a matching routing preview, or pass `--routing-policy private/rules.json`
(or store `"routing_policy"` in the saved setup) to evaluate routing in one command without a separate `route` step.
Direct `plan --routing-policy` (and saved `"routing_policy"` in `patch-raccoon run`) runs offline routing without AWS
resource-tag receipts; rules that depend on resource tags still require
`patch-raccoon route --resource-tags-dir DIR --resource-tag-scope-sha256 SHA256` first (leaving them as
`owner_tags_unavailable` otherwise; see [resource tags](resource-tags.md)) and passing the generated preview with `--routing`.
When `--queue` is omitted on a saved local-file setup (or on an AWS setup with `--capture DIR`), `plan` ranks the configured source directly and prints
`Plan SHA-256: <digest>.` so it can go straight into `deliver prepare`. Add optional `owner_assignees` (mapping
owner names to provider-specific assignee identifiers) or per-rule `assignees` (which override `owner_assignees`
when non-empty) to your routing policy; start from a template with `patch-raccoon connect --init-routing my-rules`.
Unmatched, ambiguous, conflicting or different-destination routes are held. Tags are never treated as URLs.
No routing file means drafts are prepared locally for the one explicitly chosen destination.
The existing scheduled delivery workflow uses its own plan and ignores these limits;
do not use that workflow expecting these grouped limits to apply.

<a id="what-happens-when-an-urgent-action-cant-be-routed"></a>

## Urgent routing holds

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

### Reproduce an urgent hold and an unverified base-image suggestion

Install `patch-raccoon`, then run this from the root of the checkout for the fictional fixtures. It works in a fresh temporary
directory using a fictional Trivy OS package on an exact image digest. No
tracker or cloud connection is opened. The synthetic known-exploited catalog
raises this fix to P1. The input has no shared layer hash or build-lineage file.

<!-- urgent-routing-demo-start -->
```sh
(
  set -eu
  umask 077
  REPO="$PWD"
  DEMO="$(mktemp -d)"
  trap 'rm -rf "$DEMO"' EXIT
  cd "$DEMO"
  mkdir -m 700 private

  SCAN="$REPO/examples/review-demos/urgent-trivy-os.json"
  KEV="$REPO/examples/kev.json"
  AS_OF="$(cat "$REPO/examples/as-of.txt")"
  patch-raccoon connect --source file --file "$SCAN" \
    --target github:example-org/fictional-review --save urgent-demo
  cat > private/demo-rules.json <<'JSON'
{"schema":"patch-raccoon/routing-policy/v1","default_owner":"triage","rules":[
  {"id":"image-owner","fix_kind":"likely_base_image","owner":"image-team","labels":[],
   "issue_type":"Task","destination":"github:example-org/fictional-review"}
]}
JSON

  patch-raccoon rank --findings "$SCAN" --kev "$KEV" --as-of "$AS_OF" \
    --format json --output private/queue.json
  patch-raccoon route --findings "$SCAN" --kev "$KEV" --as-of "$AS_OF" \
    --routing-policy private/demo-rules.json --output private/routing.json

  plan() {
    patch-raccoon plan urgent-demo --only github:example-org/fictional-review \
      --queue private/queue.json --routing private/routing.json "$@"
  }
  status=0
  plan --out blocked || status=$?
  test "$status" -eq 2
  test ! -e private/ticket-review-blocked.json

  plan --preview-only --out diagnostic
  plan --verify-base-image --out verification
  python3 - <<'PYDEMO'
import json
from pathlib import Path

def read(name):
    return json.loads(Path("private", name).read_text())

action, = read("queue.json")["queue"]
route, = read("routing.json")["items"]
preview = read("ticket-review-diagnostic.json")
assert action["priority"].startswith("P1_")
assert route["id"] == action["id"]
assert route["fix_kind"] == "likely_base_image"
assert route["status"] == "review_required"
assert route["lineage_verified"] is False and route["owner"] == "image-team"
assert preview["schema"] == "patch-raccoon/non-deliverable-ticket-review/v1"
assert preview["urgent_blockers"] == {action["id"]: "route_not_resolved"}
verification = read("ticket-review-verification.json")
review, = verification["issues"]
assert verification["verify_base_image_opt_in"] is True and verification["urgent_blockers"] == {}
assert review["kind"] == "verify_base_image" and review["action"] == "VERIFY_BASE_IMAGE"
assert review["review_only"] is True and review["lineage_verified"] is False
assert review["priority"] == action["priority"] and review["action_ids"] == [action["id"]]
print("Confirmed:", action["priority"], route["fix_kind"], route["status"], route["owner"])
print("Opt-in: one verification-only plan, no claim of confirmed lineage or remediation.")
PYDEMO
)
```
<!-- urgent-routing-demo-end -->

`--verify-base-image` is optional and applies only to urgent P0/P1 patches
classified as likely base-image work with a matching confidential route, reviewed
owner and unverified lineage. It prepares a **verification-only** ticket, not a
patch or rebuild instruction. The original action remains ranked and visible.
The opt-in cannot resolve a missing/conflicting owner, mismatched route or
unbound evidence. Real delivery still requires [separate exact approval](ticket-delivery.md#approved-grouped-delivery).


The owner is a **manual follow-up suggestion**, not a verified base rebuild
or a dispatchable route. The normal invocation prints an opaque action ID and
`route_not_resolved` on stderr, returns 2, and writes no delivery plan. The
second invocation writes a non-deliverable diagnostic only. The directory is
removed when the example exits. It does not demonstrate live provider behavior
or prove lineage for a real workload.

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
patch-raccoon connect --source file --file examples/inspector.json \
  --target github:sample-org/review --save routed-demo
AS_OF=$(cat examples/as-of.txt)
patch-raccoon rank --findings examples/inspector.json --as-of "$AS_OF" \
  --format json --output private/routed-queue.json
patch-raccoon rank --findings examples/inspector.json --as-of "$AS_OF" \
  --routing-policy private/rules-demo.json --format routing-json --output private/routed-preview.json
patch-raccoon plan routed-demo --only github:sample-org/review \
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
**both** `patch-raccoon rank` and `patch-raccoon route` the same `--workloads`, `--retirement-scope`, and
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

A scoped, resolved group can enter [explicit confidential approval and delivery](ticket-delivery.md#approved-grouped-delivery). Unrouted or default-owner proposals cannot be sent. Unverified lineage cannot authorize a rebuild; a routed P0/P1 can instead enter a [verification-only review](ticket-delivery.md#urgent-base-image-verification) by explicit opt-in. GitLab and Jira use an opaque reference only and require additional destination checks before sending.

A narrowly scoped, [independently reviewed remediation bundle](#verified-gone-note-preview) can permit a local note proposal. The proposal is not sent and never closes an issue.

## Verified-gone note preview

The optional note is an offline draft, not a write or an issue closure. Inspector may close findings when coverage
expires or the old resource is removed. CLOSED alone and absence remain held. The supported case is one accepted
ECS change on one service/container for one exact installed Python package and one observed old ECR digest.
The successor digest must differ within the same account, region and repository; all listed replicas must already
run it. Hosts, inferred digests, multiple surfaces, manifest-only paths and version guesses are not supported.

Review native ECS DescribeServices, ListTasks and DescribeTasks exports from the same observation window. Confirm
a completed deployment and the actual digest on every named container. Obtain the Inspector PACKAGE coverage row
for the exact successor and confirm ACTIVE/SUCCESSFUL after rollout and before the new count-verified Inspector
findings capture. Both native findings captures must use the same unrestricted regional account scope and explicitly
include ACTIVE, CLOSED and SUPPRESSED via EQUALS. An omitted status filter is not valid proof scope. Each closure must
still reference the exact original image. Any active or suppressed matching advisory with an ambiguous or missing
resource locator blocks the note; legitimate findings on another identified resource do not.

Independently verify installed Python distribution metadata on the exact replacement image and account for
side-by-side or mounted copies. Record this reviewed evidence in an owner-only JSON file. It is an operator
assertion, not a signature or vendor attestation; do not create it from a desired package manifest.

```json
{"schema":"patch-raccoon/installed-distribution-review/v1","method":"python-install-metadata",
 "image":{"account":"111111111111","region":"us-east-1","repository":"example/app","digest":"sha256:<complete digest>"},
 "inspected_at":"2027-01-15T15:20:00Z","distributions":[{"name":"fixture-lib","version":"1.2.4"}]}
```

Place native sources and installation evidence beside the private proof manifest. The proof file has schema
`patch-raccoon/ticket-remediation-proof/v1`, `reviewed_by` (an operator code), `reviewed_at`,
`change_completed_at`, `observed_at`, and exact `image` as above.
Its `package` is `{name, prior_version, fixed_version}`. Its `approval` binds the confirmed group
`issue_id`, `project_id`, `remote`, `delivery`, normalized UTC `accepted_at`,
`prior_plan_sha256`, `previous_queue_sha256`, `current_queue_sha256`,
`previous_manifest_sha256` and `current_manifest_sha256`. Hash JSON plans and queues with
`patchqueue.inputs.canonical_sha256` (aliased as `patchqueue.ops.tickets.lifecycle.fingerprint`) on the parsed value; hash raw native manifests and source files
over their exact bytes. The `artifacts` object contains `service`, `list_tasks`, `coverage`,
`installed` and `describe_tasks`. Each source is `{filename, sha256}`, except `describe_tasks`
is an array of such objects. Source paths are adjacent private basenames. An AWS response that
reports a failed HTTP status is not usable evidence even if its rows look plausible.

Run the [history workflow](ticket-planning.md#compare-verified-captures), adding
`--remediation-proof private/proof/review.json --reviewed-proof-sha256 APPROVED_RAW_PROOF_SHA`.
The approved proof hash must come from the reviewer, not an unchecked calculation just before emission.
The queue evaluation time must be after review and no later than the actual emission clock. The entire
post-change evidence window must be no more than 24 hours old at actual CLI emission, even when replaying
a historical queue. A pending or accepted prior receipt suppresses the same proposal. Grouped apply
refuses plans with closure notes. No command sends or closes the issue.
