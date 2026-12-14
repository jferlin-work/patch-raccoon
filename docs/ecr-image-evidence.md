# ECR image observations (private, optional)

Supply a locally prepared ECR metadata file to make image ages, lifecycle-policy evidence and matching retention tags visible alongside an Inspector report. Patch Raccoon makes no AWS calls for this feature. These observations neither recommend cleanup nor change a finding’s rank or fix. The separate [reviewed retirement scope](retirement.md) remains required for retirement candidates.

```sh
python3 -m patchqueue --findings inspector.json --kev kev.json \
  --ecr-image-evidence ecr-images.json --format json --output private-report.json
```

Use `--format brief` or `--format text` with a private `--output` to show a count of distinct matching findings and up to three associated action IDs, plus a count of other IDs if needed. The count covers the full supplied report, not just the displayed actions. The warning adds no raw identifiers, tags, or finding references; the underlying brief and text reports are still private. Use private JSON for complete image observations and diagnostic details. Stale or incomplete evidence does not establish the absence of protected-image findings. API callers can pass `ecr_image_evidence=Path(...)` to `diagnose`.

## Share a scoped count privately

With explicit findings and a local `--output`, use `--format markdown` or `--format csv` with the same evidence and KEV catalog. Owner or change-target filters apply **before** counting. Only exact Inspector asset, finding reference and CVE matches in selected actions contribute. Neither format adds raw tags, finding references or lifecycle receipts. The ordinary CSV still identifies assets and accounts, so keep it private.

Markdown shows the distinct matching finding count and up to three selected action IDs. Flat CSV appends `protected_kev_findings_in_export` (one export-wide count repeated as metadata, never sum it) and `protected_kev_findings_in_action` (only on the primary row of a matching action). The same finding can support several actions. A missing warning or blank count means no positive match was established, **not** a verified zero. With no selected actions, CSV has headers only.

Omit the sidecar to retain the ordinary CSV header. The separate impact CSV (`summary-csv`), legacy `csv-detail`, metrics, snapshots and the gate do not accept this sidecar. Use JSON for a full review.

## Prepare the evidence

Use the immutable digest from [ECR DescribeImages / ImageDetail](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageDetail.html), never a tag or inferred child digest. Normalize each image's `registryId`, actual API request region, `repositoryName`, and `imageDigest` into the fields below. Copy `imagePushedAt` and `lastRecordedPullTime` if present; either an ISO timestamp with offset or epoch seconds is accepted. Omit `tags` if unknown; use `[]` only when you know the image is untagged. Record the actual observation timestamp, not the date you assembled the JSON. Prepare separate evidence files rather than combining unrelated captures under a single timestamp.

Copy only the result of a scoped [GetLifecyclePolicy](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetLifecyclePolicy.html) receipt, not the policy document. Use `Success` for a successful policy response and `LifecyclePolicyNotFoundException` only for that exact returned error. A denied request, unknown result, repository-not-found, or no receipt is reported as **unknown**. The receipt applies only to its exact account, region and repository.

Set `reviewed_protected_tag_patterns` only after reviewing which tags should count as protected across the supplied image rows. Matching is case-sensitive; `*` is the only wildcard. No default pattern is supplied, and an unmatched tag is not proof an image is safe to change. Duplicate exact images or duplicate policy receipts are rejected rather than silently overwritten.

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
