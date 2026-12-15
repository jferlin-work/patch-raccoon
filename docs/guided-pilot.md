# Guided dev/prod pilot

Run the existing weekly preview from one saved setup per environment and exact
account/region scope. One command converts fresh workload exports, verifies or
collects reviewed resource tags, ranks findings, and builds private routing and
pilot review files at one evaluation time. It does not install a schedule,
contact a tracker, or send anything to owners. Raw observation times stay
unchanged; the command does not make an old snapshot fresh.

## Save each setup once

**Scope prerequisite:** dev and prod must have different, approved account/region
pairs for this pilot. The weekly collector and `brief.txt` cover the whole saved
pair, not just the inventory's cluster or the tag roster. If both environments
share a pair, or the intended readers cannot see the entire pair, stop. Separate
setup names do not provide isolation, and an unscoped brief is not safe to send.

Start with [weekly setup](weekly-run.md#establish-a-baseline-once), using a new
name such as `pilot-dev` or `pilot-prod`, and `--destination none`. In that
private setup JSON add:

```json
"guided": {
  "provider": "ecs",
  "tag_scope": "private/dev-tag-scope.json",
  "routing_policy": "private/dev-routing.json",
  "workload_context": "private/dev-context.json"
}
```

Use `"provider": "kubernetes"` and add `"cluster": "reviewed-cluster-label"`
for Kubernetes. Use the [reviewed tag roster](resource-tags.md) and
[private routing policy](ownership-routing.md). These files and the optional
context are part of the setup identity; if the approved scope or routing rules
change, use a new baseline rather than silently comparing unlike runs.
A saved local `kev` path is optional; record its version and date each week.
Missing KEV data cannot prove a finding is not known exploited. Do not set a
separate `workloads` path with guided mode.

`workload_context` is optional. Its shape is
`{"workloads":[{"workload":"exact generated label","owner":"build-team","change_target":"reviewed/build"}]}`.
Copy labels from the first private `workloads.json` or the converter's output
and verify the owner and exact shared change target before signing off on the
setup. Environment, criticality, exposure, and privileged may also be supplied as
reviewed context. The overlay cannot set a digest, timestamp or deployment
state and never invents a row. No shared change target is guessed from tags.
If bootstrapping without the context to learn labels, use a separate scratch
setup name so its result is not the pilot baseline.

## Run the command

For each scope, organize the fresh exports in a private per-run folder:

- `capture.json` contains only `{"observed_at":"<real ISO timestamp with offset>"}`.
- ECS: complete `describe-*.json` batches and optional `listed.json` from
  [ListTasks/DescribeTasks](ecs.md). Include the list to reconcile scope.
  Kubernetes: the complete `pods.json` from the [reviewed context and namespace scope](kubernetes.md).
- Offline: `resource-tags/` contains the complete private collector receipt for
  the reviewed roster. `--collect` runs the existing read-only Inspector and tag
  collectors with the saved profile, but still consumes the supplied workload
  exports. It requires a fresh independent count with `--expect-total`.

From the private checkout:

```sh
python3 -S -m contrib.weekly run pilot-dev --bootstrap \
  --capture private/dev-week1-inspector --guided-inputs private/dev-week1-inputs
```

Use the same saved setup with new captures next week and omit `--bootstrap`.
Run dev and prod separately. Do not point either setup at the other's inputs.
The receipt locates the hashed `brief.txt`, `workloads.json`, tag receipt,
`routing.json` and `pilot-review.json`. The existing `contrib.weekly check`
verifies their hashes and the saved setup. No apply-ready ticket file is made.

## Two weekly runs, then decide

1. Week 1: record the baseline for both scopes and time active triage. Review
   dev first and inspect prod as a preview until its owner approves the exact
   scope and delivery. Review coverage gaps, withheld routes and the exact
   authorized audience before sharing a scope-specific brief privately.
2. Review all P1s and at most one largest non-P0 group on digest-confirmed
   running images per environment, ordered by distinct findings then images.
   Every scope of that optional group must be digest-confirmed and its owner
   and route resolved. If the largest is already P1 it appears once. Do not
   substitute a platform inference. A conflict, missing route, or verification-only item needs
   manual resolution or a review-only decision, never a silent downgrade.
   P0 is surfaced separately for immediate human escalation outside this
   limited batch, not dropped. The selected candidates are **not** approved
   deliveries. A person authorizes and sends only the agreed shortlist.
3. Week 2: repeat with fresh captures and the same scope. Record **distinct
   findings on digest-confirmed running images**, **pilot tickets actually
   closed**, and **active triage hours** per environment and week. Store actual
   tracker closure receipts and verify replacement evidence separately.
   ACTIVE-only rows disappearing, expired coverage, or a missing workload
   match are not remediation or ticket closure. Blank means not measured.
4. Stop after the second run; use owner feedback and measured outcomes to
   decide whether to extend. Keep feature development frozen after this
   guided workflow and the bundled Go component fix. Do not add features
   on the strength of a synthetic run or more output alone.
