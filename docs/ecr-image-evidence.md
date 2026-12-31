# ECR images: identity, protection and retirement

[Age and retention tags](#prepare-the-evidence) · [Protected-image warning](#share-a-scoped-count-privately) · [Index vs. running digest](#multi-platform-digest-map) · [Retirement review](#retirement-review)

Supply a locally prepared ECR metadata file to make image ages, lifecycle-policy evidence and matching retention tags visible alongside an Inspector report. Patch Raccoon makes no AWS calls for this feature. These observations neither recommend cleanup nor change a finding’s rank or fix. The separate [reviewed retirement scope](#retirement-review) remains required for retirement candidates.

Try the bundled [synthetic ECR sidecar](../examples/review-demos/ecr-image-evidence.json) from the checkout:

```sh
umask 077
mkdir -p private
patch-raccoon rank --findings examples/inspector.json --kev examples/kev.json \
  --as-of "$(cat examples/as-of.txt)" \
  --ecr-image-evidence examples/review-demos/ecr-image-evidence.json \
  --format brief --output private/ecr-protected-brief.txt
```

Use `--format brief` or `--format text` with a private `--output` to show a count of distinct matching findings and up to three associated action IDs, plus a count of other IDs if needed. The count covers the full supplied report, not just the displayed actions. The warning adds no raw identifiers, tags, or finding references; the underlying brief and text reports are still private. Use private JSON (`--format json --output private/ecr-report.json`) for complete image observations and diagnostic details. Stale or incomplete evidence does not establish the absence of protected-image findings. API callers can pass `ecr_image_evidence=Path(...)` to `diagnose`.

## Share a scoped count privately

With explicit findings and a local `--output`, use `--format markdown` or `--format csv` with the same evidence and KEV catalog. Owner or change-target filters apply **before** counting. Only exact Inspector asset, finding reference and CVE matches in selected actions contribute. Neither format adds raw tags, finding references or lifecycle receipts. The ordinary CSV still identifies assets and accounts, so keep it private.

Markdown shows the distinct matching finding count and up to three selected action IDs. Flat CSV appends `protected_kev_findings_in_export` (one export-wide count repeated as metadata, never sum it) and `protected_kev_findings_in_action` (only on the primary row of a matching action). The same finding can support several actions. A missing warning or blank count means no positive match was established, **not** a verified zero. With no selected actions, CSV has headers only.

Omit the sidecar to retain the ordinary CSV header. The separate impact CSV (`summary-csv`), legacy `csv-detail`, metrics, snapshots and the gate do not accept this sidecar. Use JSON for a full review.

## Prepare the evidence

Use the immutable digest from [ECR DescribeImages / ImageDetail](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageDetail.html), never a tag or inferred child digest. Normalize each image's `registryId`, actual API request region, `repositoryName`, and `imageDigest` into the fields below. Copy `imagePushedAt` and `lastRecordedPullTime` if present; either an ISO timestamp with offset or epoch seconds is accepted. Omit `tags` if unknown; use `[]` only when you know the image is untagged. Record the actual observation timestamp, not the date you assembled the JSON. Prepare separate evidence files rather than combining unrelated captures under a single timestamp.

Copy only the result of a scoped [GetLifecyclePolicy](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetLifecyclePolicy.html) receipt, not the policy document. Use `Success` for a successful policy response and `LifecyclePolicyNotFoundException` only for that exact returned error. A denied request, unknown result, repository-not-found, or no receipt is reported as **unknown**. The receipt applies only to its exact account, region and repository.

Set `reviewed_protected_tag_patterns` only after reviewing which tags should count as protected across the supplied image rows. Matching is case-sensitive; `*` is the only wildcard. No default pattern is supplied, and an unmatched tag is not proof an image is safe to change. Duplicate exact images or duplicate policy receipts are rejected rather than silently overwritten.

Each image accepts up to 1,000 tag entries and a capture accepts up to 1,000 pattern entries. Across the capture, the sum of distinct tags per image multiplied by distinct patterns must stay within 1,000,000 comparisons. Exceeding a limit rejects the capture.

Synthetic example (`keep*` is illustrative, not a default):

```json
{
  "schema": "patch-raccoon/ecr-image-evidence/v1",
  "observed_at": "2026-12-09T19:00:00Z",
  "reviewed_protected_tag_patterns": ["keep*"],
  "images": [{
    "account": "111111111111",
    "region": "us-east-1",
    "repository": "web",
    "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "pushed_at": "2026-12-05T20:00:00Z",
    "last_recorded_pull_at": "2026-12-07T19:59:00Z",
    "tags": ["keep-prod", "ordinary"]
  }],
  "lifecycle_receipts": [{
    "account": "111111111111",
    "region": "us-east-1",
    "repository": "web",
    "operation": "GetLifecyclePolicy",
    "result": "LifecyclePolicyNotFoundException"
  }]
}
```

## Read the report

* The report gives elapsed whole days relative to `--as-of` (otherwise the current UTC time). Missing or future event timestamps have no age. An event timestamp later than its capture is inconsistent, even if it is before the report clock.
* The capture is marked `fresh`, `stale`, or `future` using `--max-runtime-age-hours` (default: 48 hours). Old observations are retained as evidence, not current facts.
* ECR's last recorded pull is not a precise access log; AWS refreshes this field on a cadence of up to 24 hours. Omission does not mean “never pulled,” and a long interval does not show a workload is unused.
* With a fresh capture and a supplied CISA KEV catalog, `known_exploited_on_protected_ecr_image` reports active Inspector findings on an exact tagged image, not inferred image matches. It means that a CVE appears in the supplied catalog, not that this deployment was exploited. Catalog currency and input collection completeness are the operator's responsibility.

## Multi-platform digest map

Use a digest map when a workload names an image index or a mutable tag and the scan identifies a runnable child manifest. Collect registry and runtime observations in your own environment. The ranking process only reads local files.

Try the bundled [OCI index workload](../examples/review-demos/workloads-index.json) and [digest map](../examples/review-demos/digest-map.json) offline, or substitute your own `private/` files:

```sh
umask 077
mkdir -p private
patch-raccoon rank --findings examples/inspector.json \
  --workloads examples/review-demos/workloads-index.json \
  --digest-map examples/review-demos/digest-map.json \
  --kev examples/kev.json --as-of "$(cat examples/as-of.txt)" \
  --output private/index-queue.json
```

### Build the map

An image entry identifies the **registry account, region and repository** that own the scanned manifest. This also applies to a cross-account pull. Record the immutable index digest and retain the direct OCI or Docker image descriptors. Capture an optional tag together with the instant the deployment resolved the tag. Obtain these fields from a trusted collector. The reader validates the structure and consistency of supplied observations. The operator remains responsible for the registry provenance and the completeness of the index.

The following example uses invented references.

```json
{
  "format": "patch-raccoon/digest-map/v1",
  "images": [{
    "account": "111111111111",
    "region": "us-east-1",
    "repository": "example-image",
    "tag": "example",
    "observed_at": "2026-01-01T12:00:00Z",
    "index_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "manifests": [{
      "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "platform": {"os": "linux", "architecture": "amd64"}
    }, {
      "digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}
    }]
  }]
}
```

Retain platform variants and annotation fields. The reader ignores declared artifacts, Docker attestation descriptors and unknown/unknown descriptors. The platform inference supports Linux OS/architecture and optional variant. Nested indexes and unsupported manifest media types raise an error. Use a directly observed runnable manifest for Windows builds, platform feature requirements or other selectors that need a richer runtime resolver.

### Describe the workload reference

An exact ECR `resource_id` works without a digest map. If a row also supplies `repository`, `tag`, `platform`, `running_digest` or `image_resolved_at`, pass `--digest-map` so the CLI checks the selector before assigning a workload. Conflicting roles for one digest within the same registry scope invalidate the map. On failure the CLI preserves an existing output file.

Keep the normal workload metadata. On an ECR row, choose one of these shapes.

| What the workload can establish | Fields to supply |
|---|---|
| A known child digest | Existing `resource_id` of the form `repository@sha256:…` works directly. |
| An immutable index and its actual child | Supply the index as `resource_id` and the runtime platform manifest digest as `running_digest`. The reader checks membership in the supplied index. |
| An immutable index and observed platform | Supply the index as `resource_id` and a `platform` object from the workload. A unique compatible runnable child receives the workload context. |
| A tag and directly observed child | Supply `repository`, `tag` and `running_digest`. Obtain the digest from a trusted runtime that reports the platform manifest. An image config ID or the tag's current registry value is unsuitable. The observed child takes precedence over a moved tag. |
| A tag and recorded pull-time resolution | Supply `repository`, `tag`, `image_resolved_at` and an observed `platform`. The account, region, repository, tag and resolution timestamp must exactly match the registry entry. Timestamps with different UTC offsets can represent the same instant. The inventory row's own `observed_at` can be later. |

If the workload can only establish the index, the reader lists possible children in private JSON. A child receives owner, exposure or deployment evidence only after the join resolves. Multiple compatible platforms, future tag observations and missing pull evidence cannot promote a child. A stale workload observation continues to be subject to the normal workload freshness policy. Two workloads sharing a child retain their individual owners and contexts.

### Interpret unmatched inputs

Private JSON with `--workloads`, with or without a digest map, includes `inventory_matching.unmatched_workloads` and `inventory_matching.unmatched_finding_assets`. Each entry states why it failed to join. Unmatched workload rows include the UTC observation time and its context state. When a resolved row was observed strictly after `--as-of`, it reports `inventory_observed_after_evaluation_time`. Compare snapshots from the same period rather than moving the evaluation time to make the warning disappear. An unresolved selector retains its more specific failure reason. A resolved row with no ranked finding only means the supplied scan has no eligible finding for its asset; it does not prove an image is unused. A finding asset without a matching workload stays in the queue, and ambiguous children carry `possible_index_child`. A successfully joined future observation remains `future` and cannot confirm a running workload. An evidence row resolved through the map records `image_identity_basis` and `requested_image_reference`.

`diagnostics.workload_inventory_assets_matched` and `workload_inventory_assets_unmatched` count distinct **requested** references within registry scope. A reference counts as matched when any of its workload rows joins a ranked finding. Two references that resolve to the same child count separately. Multiple workload rows for one reference count once, even if an individual row remains in `unmatched_workloads`.

With inventory present, `diagnostics.finding_assets_without_workload_match` counts distinct ranked assets with no confirmed identity join. An empty inventory can produce a nonzero count. These diagnostics do not establish retirement eligibility. Operational identifiers, mappings and workload details belong in local detailed output. The aggregate metrics schema remains unchanged.

[OCI image index](https://github.com/opencontainers/image-spec/blob/main/image-index.md) · [Docker attestation descriptors](https://docs.docker.com/build/metadata/attestations/attestation-storage/)

## Retirement review

With a workload inventory, the report counts ranked assets that had no matching workload. To request an individual retirement review, supply an independently checked list of exact ECR platform digests. Keep both files and the resulting detailed report private. No AWS credentials or deletion permissions are required.

### Prepare the review

1. Select specific platform manifests in their registry account, region and repository. Verify each digest's role, including any parent indexes and tags that still depend on it. Use the registry account even when the consumer is in a different account.
2. Inventory current and intermittent consumers for each selected image. Include cross-account pulls, all orchestrators, scheduled jobs, services scaled to zero, and consumers outside AWS where applicable. A running-ECS-tasks export covers only one part of this check. If you cannot account for all consumers, set `all_consumers_checked` to `false`.
3. Check rollback releases, deployment history, tag and index dependencies, disaster recovery and retention holds. Set `retention_checked` to `true` only when each listed digest has cleared those checks. Use separate files when the scope, evidence time or review outcome differs.
4. Save the workload inventory as specified in [the input contract](inputs.md). If using a [digest map](#multi-platform-digest-map), use the same map that the reviewer inspected. Compute the SHA-256 of each finished file, including its original formatting. On Linux, run `sha256sum private/workloads.json`. On macOS, run `shasum -a 256 private/workloads.json`. Repeat for the map when present.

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
patch-raccoon rank --findings-dir private/capture \
  --workloads private/workloads.json \
  --retirement-scope private/review-scope.json \
  --output private/review.json
```

### Interpret the result

Read `retirement_review.candidates` in the private JSON. Each `RETIRE_CANDIDATE` proposes human review of one digest and reports its distinct active Inspector package findings. Refresh consumer and retention evidence before acting. The tool never calls ECR, alters findings or schedules deletions. The patch queue and aggregate metrics keep their original scope.

`retirement_review.withheld` gives reasons for each reviewed digest that failed a check. A direct workload reference blocks the digest, including a reference marked inactive. An unresolved tag, ambiguous index or unverified bare workload digest blocks the affected repository. A known index or attestation manifest is ineligible. An unverified Inspector image identity blocks review in each reported region because the registry scope may be uncertain.

A positive image-use count or recent or future last-use timestamp also blocks the digest. The review checks ECR resource details on the latest supplied record for every Inspector finding, including closed and suppressed findings. An active-only capture cannot see usage attached exclusively to other statuses. An absent or zero count adds no corroboration to a consumer inventory.

Set `observed_at` to the time the review actually established the two facts for the listed digests. The review and all relevant workload rows must fall within `--max-context-age-hours` of the evaluation time. A workload observation newer than the review needs a new review. `--max-runtime-age-hours` sets the recent Inspector last-use window. When replaying a private run, set `--as-of` to its original evaluation time and use contemporaneous evidence files. File hash mismatches fail the run before it writes a report.
