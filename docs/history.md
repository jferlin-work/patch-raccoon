# Compare private Inspector captures

[Baseline](#record-a-comparable-baseline) · [Delta](#read-the-delta) · [Actions](#compare-proposed-changes) · [Suppressions](#review-suppressions-offline) · [Trends](#track-workload-coverage-and-how-much-grouping-helps) · [Scan coverage](#scan-coverage) · [CI gate](#offline-ci-gate)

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

## Track workload coverage and how much grouping helps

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

## Scan coverage

Pass one or more complete, locally saved Inspector `list-coverage` results to
`--coverage FILE`. The [AWS response contract](https://docs.aws.amazon.com/inspector/v2/APIReference/API_ListCoverage.html)
describes `coveredResources`. Each row is an observation of a resource and
scan type, not a CVE. A response that still contains a pagination token is
not accepted. Even a response with no token can cover a filtered subset,
so Patch Raccoon does not infer the size or coverage percentage of your fleet.

The brief and developer text show scopes that need review, separate from rows whose resource scope could not be identified. The reported INACTIVE count includes any exact scope with that raw status, even if its reason is also an explicit exclusion. The reason breakdown counts each exact scope once per reason and can overlap; it is not a partition of the review total. An unclassified reason was absent or is not in the human-readable breakdown; private JSON retains the original reason along with scan-time and conflicting-state evidence. Neither scopes nor rows are added to the vulnerability queue. Detailed private JSON stores the evidence under `sources.coverage`:

- `scan_scope_counts` counts each identifiable AWS resource and scan type once.
  Scope includes account, partition, Region, resource type and resource ID.
  Currently supported exact resource locators are EC2 instance IDs with an
  identified Region, immutable ECR image ARNs, ECR repository ARNs and Lambda
  function ARNs. Network, package and code coverage remain separate.
- `not_scanned_reported` means Inspector states a reason such as an exclusion,
  unsupported resource or expired scan eligibility. It is not a claim that the
  resource was **never** scanned. A paused or inactive row and an active row
  with a missing scan timestamp are not equivalent. A recent check is not a successful scan: only a supplied `SUCCESSFUL` reason qualifies an active row as fresh; other active reasons, including stale inventory or pending/unknown status reasons, need review under `active_unverified`. The underlying code,
  reason, mode, timestamp and its freshness remain separately visible.
- Repeated identical observations of the same exact scope are counted once.
  Disagreeing coverage claims for one scope, or an active status paired with a reason that says it is not scanned, go into `conflicting_observations`;
  `lastScannedAt` is the date of a scan, not evidence of which status snapshot
  was collected last. Separate timestamps with the same reported state and freshness are not treated as a conflict. Keep the original observations until you check a fresh export.
- Missing or conflicting scope, a tag without an immutable image locator, and
  unsupported provider/resource types remain separate `unidentified_scan_rows`.
  Some AWS CLI examples omit Region for bare EC2 IDs. These rows are intentionally
  not deduplicated; `unidentified_scan_row_counts` separates their observations
  by reported state, not by unique resource. The existing
  `reported_scan_rows`, `by_status` and `fresh_active_scan_rows` are still
  counts over supplied rows, not over unique scan scopes.

Example: if an export contains two identical PACKAGE rows for one identified
EC2 instance, a NETWORK row for that same instance, and an ECR image whose
eligibility expired, it reports four raw rows, three distinct scan scopes, one
duplicate row, and one scope explicitly reported not scanned. It does not
claim four resources or that any missing inventory asset is safe.

[Inspector coverage record](https://docs.aws.amazon.com/inspector/v2/APIReference/API_CoveredResource.html)
· [Inspector scan status reasons](https://docs.aws.amazon.com/inspector/v2/APIReference/API_ScanStatus.html)

## Offline CI gate

Run the normal report first when setting up the gate. Then use a separate
command with private local inputs:

```sh
python3 -m patchqueue --findings sensor.json --workloads workloads.json --kev kev.json \
  --gate kev-or-critical-live-fix
```

The command runs no collectors, executes no remediation and changes no files.
It checks all supported active package findings in the supplied inputs, not
just the displayed top N. It tests each piece of evidence, then counts each
distinct finding once. A match needs either:

- A listed CVE in a supplied, valid KEV catalog with an offset-bearing release
  timestamp no later than the evaluation time and no older than 168 hours by
  default. Set a different limit with `--gate-max-kev-age-hours`. Catalog
  recency comes from the local receipt; the tool does not fetch, authenticate,
  or guarantee the completeness of your copy.
- A Critical finding with a single non-disputed replacement version reported
  for the installed package or OS-database copy, and a fresh positive
  inventory observation for that exact asset (including an observed child
  digest, but not an inferred platform match). No patch is installed or
  independently verified.

Both paths are evaluated independently. A confirmed match blocks even if the
other path or another finding is unresolved. A missing, out-of-window, or
undated KEV catalog cannot establish a negative or positive gate match.
Untriaged severity, no usable fix version where a fix has not been explicitly
ruled out, a disputed fix, a declaration-only copy, and missing, stale,
future-dated or inferred inventory can leave the second path unresolved.
A negative inventory observation does not prove there are no other workloads.

| Exit | Meaning |
| --- | --- |
| 0 | No match among evaluated findings, and no unresolved gate predicates. |
| 1 | At least one finding matched. |
| 2 | Argument or input error; run a private local report for diagnostics. |
| 3 | No matches proven, but some input evidence is inconclusive, no supported active findings were evaluated, or an opt-in `--max-finding-age-hours` check warned. |

Treat exit 3 as a separate CI failure or manual review, not a pass. Even exit
0 does not establish a clean account: unsupported or suppressed findings and
unscanned resources are outside this check. Match and unresolved counts are
mutually exclusive at the finding level: at least one confirmed match takes
precedence over unresolved observations for that finding.

Standard output contains only a preset, a result, aggregate counts, and
static freshness states. The gate refuses report-format and output options.
To debug privately, rerun without `--gate` and make a separate local report.
Existing commands, priorities and metrics are unchanged.

### Resolve an inferred live match

`observed_live_findings` counts distinct evaluated finding references with a
fresh positive workload match on an exact image or directly observed child.
`inferred_only_live_findings` counts different finding references with a
fresh positive workload match based only on platform inference. A finding
with both types counts only in the observed column, and finding rows repeated
across workloads or packages count once. These are context counts, not gate
matches or workload totals; a live finding may have no fix or may not be
Critical.

If the gate is inconclusive and the inferred-only count is nonzero, open the
private report to see which findings need runtime evidence. The repository's
tag, multi-architecture index digest and image config ID are not proof of the
platform manifest actually running. Record the child manifest digest from the
running workload and the actual observation time. Supply the scoped
`repository@sha256:…` child as `resource_id`, or add `running_digest` to the
existing index/tag inventory row and pass `--digest-map` to validate the join.
See the [digest map guide](ecr-image-evidence.md#multi-platform-digest-map) for the two inventory shapes and
the [ECS or Kubernetes capture guides](workload-inventory.md) for recording running digests. Rerun the gate
with the observed evidence. An inferred match alone still cannot block or
clear an otherwise unresolved finding.
