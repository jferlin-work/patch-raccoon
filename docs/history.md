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

`delta.actions` compares exact action IDs when both verified snapshots carry the additive action-membership map and the ranking policies match. Older v1 snapshots still produce the finding delta; they do not establish prior action membership. Compare the private JSON, not the brief or metrics. The action comparison can reflect changed workload evidence, grouping, routing or fix versions as well as scanner changes. It does not try to join different action IDs.

An action is new, unchanged, reduced, expanded, changed at the same size, or no longer proposed. A missing action is `scanner_closed` only if Inspector explicitly reports **every** previous member closed in the current equivalent-scope capture. Otherwise it is `absent_unverified`. The per-action lists distinguish explicitly closed findings, findings not observed in the new capture, and findings still observed but no longer in the action. Scanner closure does not prove a patch or rollout.

`observed_net_active_finding_drop` subtracts the current distinct active finding count from the previous count across the comparable captures, independent of what the package queue supports. Positive means fewer observed active findings, negative means more; it is not a closure count or measured remediation impact. An active-only export cannot distinguish closed, suppressed, or missing findings. `expected_finding_drop` is null: the snapshots do not include an approved rollout plan.


If you have an explicit rollout expectation, pass `--expected-finding-drop N` with a verified capture and `--previous`. Both must include ACTIVE findings; a CLOSED-only capture cannot measure the drop.
For example, `--expected-finding-drop 4` with an observed net drop of 3 reports a difference of -1. The observation is the net number of active records across the comparable capture scope, so it also reflects newly observed and suppressed findings. It does not prove that a particular change shipped. The expectation is not inferred from the action count.
