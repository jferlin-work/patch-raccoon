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
