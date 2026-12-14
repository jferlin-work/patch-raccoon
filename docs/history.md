# Compare private Inspector captures

A finding can disappear when a filter changes, an image is deleted or scan eligibility expires. Inspector can also explicitly report a finding closed after resource deletion. The comparison uses the native finding ARN and preserves each observed lifecycle status before excluding inactive or unsupported findings from the patch queue. [Inspector finding lifecycle](https://docs.aws.amazon.com/inspector/latest/user/findings-understanding.html)

## Record a comparable baseline

Use the [collector](collection.md) to capture the same explicit account, region and filters on each run. Include an `awsAccountId` filter with one or more exact `EQUALS` account IDs. An implicit caller scope cannot distinguish two different accounts returning zero results. Supply an independent expected count for each capture in its manifest or with `--expect-total`. Include all lifecycle statuses you intend to compare. An active-only filter lets you detect disappearance but hides reported closures and suppressions.

```sh
umask 077
python3 -m patchqueue --findings-dir private/run-1 \
  --format snapshot-json --output private/baseline.json
python3 -m patchqueue --findings-dir private/run-2 \
  --previous private/baseline.json --output private/current-queue.json
```

Use the same ranking options and each run's applicable workload and threat evidence. The first command writes just the private snapshot. A detailed queue from a verified capture also contains `finding_snapshot` and can serve as the next baseline. For detailed queues above the 64 MiB local JSON input bound, use the compact snapshot form when capturing a baseline. Raw exports still rank normally. They lack the collection provenance needed for a comparison.

## Read the delta

`delta.counts` and `delta.changes` cover the **full capture**, including types the package queue cannot rank. `new`, `persisted` and `no_longer_observed` partition the union of observed ARNs. “New” means first observed across these two captures. Status changes are counted within the persisted set: `scanner_closed`, `suppressed`, `reopened` (closed to active), and `unsuppressed` (suppressed to active). These counts overlap the persisted count. An immutable image replacement can remove one ARN and introduce another.

Each supported active finding records its highest priority across packages and workloads, with a representative reason for that tier. `escalated` gives the previous and current tiers plus the current reason. A change in engine version or ranking thresholds skips escalation comparison while preserving lifecycle transitions. Workload, feed or freshness evidence can change a tier under the same policy. Use private queue rows to investigate. Zero escalations with `priority_comparison: policy_changed` means the comparison was skipped.

The current capture must start strictly after the prior capture finished. Both collection windows must end by their ranking times, and the ranking clock cannot go backwards. Filter objects must match, including filter-array order. Checksums and counts verify capture consistency. Fleet coverage and successful remediation require separate evidence. There is no automatic closure or ticket write. Only detailed JSON and local text summarize changes. Metrics JSONL keeps its existing aggregate allowlist.

## Compare proposed changes

`delta.actions` compares exact action IDs when both verified snapshots carry the additive action-membership map and the ranking policies match. Older v1 snapshots still produce the finding delta; they do not establish prior action membership. Brief and text summarize current actions and observed change; use private JSON for per-action membership. Metrics does not include those details. The action comparison can reflect changed workload evidence, grouping, routing or fix versions as well as scanner changes. It does not try to join different action IDs.

An action is new, unchanged, reduced, expanded, changed at the same size, or no longer proposed. A missing action is `scanner_closed` only if Inspector explicitly reports **every** previous member closed in the current equivalent-scope capture. Otherwise it is `absent_unverified`. The per-action lists distinguish explicitly closed findings, findings not observed in the new capture, and findings still observed but no longer in the action. Scanner closure does not prove a patch or rollout.

`observed_net_active_finding_drop` subtracts the current distinct active finding count from the previous count across the comparable captures, independent of what the package queue supports. Positive means fewer observed active findings, negative means more; it is not a closure count or measured remediation impact. An active-only export cannot distinguish closed, suppressed, or missing findings. `expected_finding_drop` defaults to null: the snapshots do not include an approved rollout plan.

If you have an explicit rollout expectation, pass `--expected-finding-drop N` with a verified capture and `--previous`. Both must include ACTIVE findings; a CLOSED-only capture cannot measure the drop.
For example, `--expected-finding-drop 4` with an observed net drop of 3 reports a difference of -1. The observation is the net number of active records across the comparable capture scope, so it also reflects newly observed and suppressed findings. It does not prove that a particular change shipped. The expectation is not inferred from the action count.

## Review suppressions offline

To review reasons and review deadlines, provide a locally maintained sidecar and an Inspector input that actually includes `SUPPRESSED` findings:

```sh
python3 -m patchqueue --findings private/findings.json \
  --suppression-review private/review.json --format brief --output private/review-brief.txt
```

The same option accepts a verified `--findings-dir`. It needs a private output file. Brief and text show counts only; private JSON adds `suppression_review` with the matched notes, per-finding flags and counts.

```json
{
  "format": "patch-raccoon/suppression-review/v1",
  "reviews": [
    {
      "finding_arn": "arn:aws:inspector2:us-east-1:111111111111:finding/example001",
      "reason": "Team reviewed the exception for the staging image.",
      "review_by": "2026-12-20T18:00:00Z"
    }
  ]
}
```

Use one entry per exact ARN. Omit the reason if unknown; an empty or whitespace-only reason explicitly records no reason. Omit `review_by` or set it to null if unknown. Dates must include seconds and end in `Z` or `+00:00`; only dates strictly before the report's evaluation time are past due. An unmatched row may be outside the supplied scope or no longer suppressed; the report does not assign its notes to another finding. Active-only inputs cannot show suppression coverage. AWS does not supply these notes in finding rows; Patch Raccoon does not discover rules, verify the local review, change suppressions, or alter the queue or metrics.

### Track workload coverage and how much grouping helps

`run_metrics` is a private queue and snapshot aggregate. Findings per distinct
change is the number of distinct ranked scanner finding references divided by
distinct queue action IDs (not package observations, display cards or tickets).
An empty denominator returns JSON `null`.

Unmatched image share is distinct unmatched findings divided by distinct assessed
findings on bound image identities. A fresh associated workload (including an
inferred mapping) counts as a match, not proof of execution. An unmatched finding
has only bound image evidence with no workload row, no plausible unresolved
child, and no positive live-asset signal. Ambiguous or stale evidence does not
become unmatched; it remains outside the assessed denominator. The bound,
assessed and unmatched counts remain visible. With no inventory, or with zero
assessed findings, the share is unknown (`null`), not zero. This is neither a
retirement rate nor a measure of completed remediation.

After the existing verified capture-scope checks, `delta.run_metrics` compares
only matching ranking policies and matching inventory/digest-map input modes.
It includes both aggregate observations and arithmetic changes; changes in the
share are fractions (0.1 is ten percentage points). Legacy snapshots continue
to compare findings and actions where supported but do not invent a prior metric.
Inventory changes can affect these ratios independently of scanner changes.
