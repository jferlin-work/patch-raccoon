# Review ECR images for retirement

With a workload inventory, the report counts ranked assets that had no matching workload. To request an individual retirement review, supply an independently checked list of exact ECR platform digests. Keep both files and the resulting detailed report private. No AWS credentials or deletion permissions are required.

## Prepare the review

1. Select specific platform manifests in their registry account, region and repository. Verify each digest's role, including any parent indexes and tags that still depend on it. Use the registry account even when the consumer is in a different account.
2. Inventory current and intermittent consumers for each selected image. Include cross-account pulls, all orchestrators, scheduled jobs, services scaled to zero, and consumers outside AWS where applicable. A running-ECS-tasks export covers only one part of this check. If you cannot account for all consumers, set `all_consumers_checked` to `false`.
3. Check rollback releases, deployment history, tag and index dependencies, disaster recovery and retention holds. Set `retention_checked` to `true` only when each listed digest has cleared those checks. Use separate files when the scope, evidence time or review outcome differs.
4. Save the workload inventory as specified in [the input contract](inputs.md). If using a [digest map](digest-map.md), use the same map that the reviewer inspected. Compute the SHA-256 of each finished file, including its original formatting. On Linux, run `sha256sum private/workloads.json`. On macOS, run `shasum -a 256 private/workloads.json`. Repeat for the map when present.

A portable `CONTAINER_IMAGE` workload can supply its private ECR registry hostname and immutable digest directly. During retirement review, an explicit `repository:tag@sha256:…` reference binds to its pinned digest. A workload pinned to an index or an unverified digest holds review for its registry account, region and repository. For custom registry aliases or mirrors, supply the verified ECR identity using an `AWS_ECR_CONTAINER_IMAGE` workload row.

The following synthetic scope illustrates the format. Replace the example hash with the hash of the actual inventory. Add `digest_map_sha256` whenever you supply `--digest-map`. The hashes bind this review to specific file contents. The operator supplies the evidence for the two attestations.

```json
{
  "format": "patch-raccoon/retirement-scope/v1",
  "observed_at": "2026-12-09T19:00:00Z",
  "workloads_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "all_consumers_checked": true,
  "retention_checked": true,
  "images": [{
    "account": "111111111111",
    "region": "us-east-1",
    "repository": "sample/app",
    "platform_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }]
}
```

```sh
umask 077
python3 -m patchqueue --findings-dir private/capture \
  --workloads private/workloads.json \
  --retirement-scope private/review-scope.json \
  --output private/review.json
```

## Interpret the result

Read `retirement_review.candidates` in the private JSON. Each `RETIRE_CANDIDATE` proposes human review of one digest and reports its distinct active Inspector package findings. Refresh consumer and retention evidence before acting. The tool never calls ECR, alters findings or schedules deletions. The patch queue and aggregate metrics keep their original scope.

`retirement_review.withheld` gives reasons for each reviewed digest that failed a check. A direct workload reference blocks the digest, including a reference marked inactive. An unresolved tag, ambiguous index or unverified bare workload digest blocks the affected repository. A known index or attestation manifest is ineligible. An unverified Inspector image identity blocks review in each reported region because the registry scope may be uncertain.

A positive image-use count or recent or future last-use timestamp also blocks the digest. The review checks ECR resource details on the latest supplied record for every Inspector finding, including closed and suppressed findings. An active-only capture cannot see usage attached exclusively to other statuses. An absent or zero count adds no corroboration to a consumer inventory.

Set `observed_at` to the time the review actually established the two facts for the listed digests. The review and all relevant workload rows must fall within `--max-context-age-hours` of the evaluation time. A workload observation newer than the review needs a new review. `--max-runtime-age-hours` sets the recent Inspector last-use window. When replaying a private run, set `--as-of` to its original evaluation time and use contemporaneous evidence files. File hash mismatches fail the run before it writes a report.
