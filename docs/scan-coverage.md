# Read Inspector coverage gaps without counting them as findings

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
