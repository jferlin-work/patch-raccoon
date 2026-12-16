# Collect Inspector findings on a private runner

[Quick capture](#start-from-a-checkout) · [Counts](#1-choose-the-scope-and-an-independent-count) · [Collector](#2-collect-and-rank) · [Local threat feeds](#3-supply-local-threat-intelligence) · [Multiple accounts](#multiple-accounts-and-regions) · [Fleet rollup](#fleet-rollup)

The optional collector calls AWS CLI v2 using its normal credential chain while scrubbing `AWS_ENDPOINT_URL*` environment variables and setting `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`. The ranking CLI only reads local files. Run collection on an authorized workstation or private runner, from a private working directory, with a short-lived IAM Identity Center session or workload role. The collector needs `inspector2:ListFindings`. A separate identity obtaining an Inspector aggregation also needs `inspector2:ListFindingAggregations`. Give the ranking process only filesystem access to the captured inputs. Keep CLI history and shell tracing disabled during collection. [AWS CLI authentication](https://docs.aws.amazon.com/cli/latest/userguide/cli-chap-authentication.html) · [Inspector permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_inspector2.html)

For more than one account or region, use [verified capture indexes](#multiple-accounts-and-regions). Collect each approved scope separately and make missing scopes visible in the offline report.

## Start from a checkout

Already have a file? Use the [local walkthrough](README.md#use-your-first-export). For a new Inspector capture, first print an offline plan:

```sh
patch-raccoon aws
```

1. Choose an existing AWS CLI v2 IAM Identity Center **role profile** with read-only Inspector access. Use a private workstation that you control. The collecting role needs `inspector2:ListFindings`. Your administrator controls what else that role permits. Refresh an expired session yourself with `aws sso login --profile "$PROFILE"`. [AWS CLI SSO profiles](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html)
2. In the chosen region, independently count distinct **ACTIVE, PACKAGE_VULNERABILITY** findings for exactly one target account, across all severities and resource types visible to the collecting identity. A delegated reader can select a single member account. Use a separately verified count for that exact scope. For a finding-type aggregation, select the target account and package vulnerability type, check active-status semantics, and use the all-severity total across the matching results. If you cannot establish the same scope, stay in plan mode. Zero is valid when independently verified. [Counting and reconciliation](#1-choose-the-scope-and-an-independent-count)
3. Set the four shell variables below to your own verified selections on that workstation. Only `--run` starts collection. Add `--workloads path/to/workloads.json` if you already have a local inventory.

```sh
patch-raccoon aws --run --profile "$PROFILE" --region "$REGION" \
  --account "$ACCOUNT" --expect-total "$EXPECTED_TOTAL"
```

The live path checks the named profile's local SSO role setting through the AWS CLI and supplies the profile and region on every page request. The CLI manages its existing session. The starter never logs in, enables Inspector, saves keys, or changes a role. The collector verifies each page and its finding ARNs. A count mismatch, interrupted listing or ranking error leaves no completed run. Keep previous runs and reconcile the scope before retrying.

Open the printed `private/run-…/brief.txt` on your workstation. A successful AWS run also retains its verified `capture/` next to the brief for offline replay. Keep the working directory and its storage private. On POSIX the new run directory is mode 0700 and its files are 0600. On Windows use a user-private directory with restrictive ACLs. Interrupted processes can leave temporary `.start-*` staging directories. Remove them only after collection has stopped.

For an unsupported local file, check the [input formats](inputs.md) and supply a complete export. For detailed validation errors, keep native CLI stderr private as well. For example, in a private shell with `umask 077` and an existing `private/` directory, run `patch-raccoon rank --findings "$FILE" --format brief --output private/debug-brief.txt 2>private/rank-error.txt`. Add the same inventory if supplied. A missing inventory leaves deployment unconfirmed unless the source has its own deployment evidence. Inventory or image use alone cannot prove that a particular package executed.

The commands below use the advanced collector for operators supplying their own filter file and credential chain.

## 1. Choose the scope and an independent count

Save the exact Inspector `filterCriteria` object in `private/filters.json`. The collector requires this file and a region. An empty object explicitly requests the provider's default scope for the caller. With a delegated administrator, that scope may include multiple accounts. Use an explicit `awsAccountId` filter when the pilot is limited to one account. This example selects active package findings.

```sh
umask 077
mkdir -p private/runs
cat > private/filters.json <<'JSON'
{
  "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
  "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}]
}
JSON
```

Set `EXPECTED_TOTAL` to the independently observed number of distinct Inspector findings for the same identity, region, accounts, statuses, types and filters. Zero is valid for a verified empty scope. For an equivalent Inspector finding-type aggregation, use all response pages and the matching `severityCounts.all` or severity-specific count across the intended accounts. Some filters available on ListFindings cannot be expressed by ListFindingAggregations. Obtain a separately verified scoped count or narrow the pilot to a scope the aggregation supports. Deriving the expected count by counting the pages just pulled defeats this check. [ListFindings](https://docs.aws.amazon.com/inspector/v2/APIReference/API_ListFindings.html) · [ListFindingAggregations](https://docs.aws.amazon.com/inspector/v2/APIReference/API_ListFindingAggregations.html) · [SeverityCounts](https://docs.aws.amazon.com/inspector/v2/APIReference/API_SeverityCounts.html)

## 2. Collect and rank

Set `AWS_REGION` to the region for the count. Use an already authenticated session. The destination must be new, under an existing private parent. Keep all outputs on private storage and use aggregate output locally when only counts are needed.

```sh
set -eu
umask 077
: "${AWS_REGION:?set the collection region}"
: "${EXPECTED_TOTAL:?set the independently verified count}"
RUN="private/runs/$(date -u +%Y%m%dT%H%M%SZ)"
patch-raccoon collect \
  --region "$AWS_REGION" --filters private/filters.json \
  --expect-total "$EXPECTED_TOTAL" --destination "$RUN"
patch-raccoon rank --findings-dir "$RUN" --expect-total "$EXPECTED_TOTAL" \
  --output "$RUN.queue.json"
```

The collector asks for one native service page at a time with a fixed region and filters. The reader checks the region and account in each finding ARN and enforces an explicit EQUALS-only account allowlist. Other filters are recorded as requested and evaluated by Inspector. The default collection limits are 10,000 pages and a 3,600-second AWS request budget. Set `--max-pages` and `--timeout-seconds` to suit the private runner. It passes opaque continuation tokens in a private temporary request file. The manifest records the collection interval, independent expected total, ordered filenames, raw page SHA-256 digests, and digests linking requests to the preceding responses. Its format is `patch-raccoon/inspector-pages/v1`. Token linkage and checksums detect omissions and accidental page substitutions. The capture remains dependent on the trusted collector and the operator's scope.

The collector runs the offline verifier before renaming the finished capture into place. Interrupted paging, duplicate finding ARNs, checksum or region mismatches, and a different unique count fail the run. Retry with a fresh same-scope count if data changed during pagination. Keep the older successful capture and its timestamp. Successful collection does not establish current fleet coverage or remediation. An abrupt process termination can leave a private `.inspector-*` staging directory for the operator to remove after confirming no collector is using it.

### When the count and listing disagree

Suppose a fictional repository was deleted between the independent count and collection. A terminal page can arrive with fewer distinct findings than expected. The discrepancy alone cannot identify which findings are missing or explain why. Keep the last verified capture. Leave the failed capture unpublished.

1. Check the counting identity, region, accounts, finding statuses, resource types, severity, filters and observation times against the requested listing. Use an independent repository inventory to confirm which repositories still exist and are visible to the collecting identity. Keep repository details and diagnostic counts private.
2. If the original scope can be reconciled, obtain a fresh independent count for it. If only the remaining repositories can be verified, record a narrower scope, apply equivalent filters to both operations and obtain a fresh independent count for that scope. A count of repositories cannot establish a count of findings. If no independent finding count is available for equivalent filters, leave that scope unverified.
3. Retry the collection from the first page into a new destination with the same filters and the new independent expected total. Never subtract an estimated deleted-repository contribution or substitute the number of rows the failed run consumed. A successful narrower capture covers only the recorded scope.

#### Worked example: count critical findings for one current ECR repository

An old account-level count says 67. A current repository inventory shows that
`example-web` and `example-worker` still exist and `example-retired` does not.
Fresh, equivalent-scope repository counts say 42 and 18 for the two current
repositories. The retry is two independent captures: 42 for `example-web`, and
18 for `example-worker`. Do not use 67, infer that the deleted repository had
seven findings, or derive either count from a failed listing.

For each repository, first check it exists in the target account and region.
An authorized inventory role can use [ECR DescribeRepositories](https://docs.aws.amazon.com/cli/latest/reference/ecr/describe-repositories.html)
with that account and region; the collector does not require ECR permission.
Then request a fresh [Inspector repository aggregation](https://docs.aws.amazon.com/inspector/v2/APIReference/API_RepositoryAggregation.html).
This example assumes the counting and collecting identities have equivalent visibility.
Set `ACCOUNT`, `AWS_REGION`, and `PROFILE` using authorized local values, and
substitute each real repository for the fictional example:

```sh
set -eu
umask 077
mkdir -p private/runs
: "${ACCOUNT:?set the target AWS account}"
: "${AWS_REGION:?set the collection region}"
: "${PROFILE:?set the authorized Inspector profile}"
REPO=example-web
aws --profile "$PROFILE" --region "$AWS_REGION" inspector2 list-finding-aggregations \
  --aggregation-type REPOSITORY --account-ids "comparison=EQUALS,value=$ACCOUNT" \
  --aggregation-request "{\"repositoryAggregation\":{\"repositories\":[{\"comparison\":\"EQUALS\",\"value\":\"$REPO\"}]}}" \
  --no-cli-pager --output json > "private/$REPO-aggregation.json"
```

Leave AWS CLI pagination on. In `responses[].repositoryAggregation`, inspect
the exact repository and account, AWS provider and region where returned, and
the `severityCounts.critical` field, **not** `affectedImages`. Do not treat a
missing or ambiguous count as zero. The repository aggregation does not take
explicit lifecycle or finding-type filters, so use its count **only** if you
can independently establish it represents the same active, critical ECR
package findings. Otherwise get a separately verified count for those exact
filters, or stop. Save the count's scope and observation time privately.
[Repository response fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_RepositoryAggregationResponse.html)

For the fictional verified count of 42, use the following filter and collector.
Set `EXPECTED_TOTAL` to the just-verified count (42 for `example-web` in this example).
Repeat with separate filters, count, and destination for the next repository.

```sh
cat > "private/$REPO-filters.json" <<JSON
{
  "awsAccountId": [{"comparison": "EQUALS", "value": "$ACCOUNT"}],
  "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
  "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
  "resourceType": [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}],
  "severity": [{"comparison": "EQUALS", "value": "CRITICAL"}],
  "ecrImageRepositoryName": [{"comparison": "EQUALS", "value": "$REPO"}]
}
JSON
: "${EXPECTED_TOTAL:?set the independently verified repository count}"
AWS_PROFILE="$PROFILE" patch-raccoon collect --region "$AWS_REGION" \
  --filters "private/$REPO-filters.json" --expect-total "$EXPECTED_TOTAL" \
  --destination "private/runs/$REPO-$(date -u +%Y%m%dT%H%M%SZ)"
```

If either capture disagrees with its own total, it still fails. The result is
one verified capture per successful repository, not a replacement for the
account-wide baseline. Compare only captures with matching filters.

### Findings freshness

Add `--max-finding-age-hours 48` to the offline ranking command to check each input against `--as-of` (current UTC by default). Raw Inspector files are checked independently in argument order. A verified capture is a single input across all pages. The newest `updatedAt` across all statuses and types describes when a finding last changed. A capture's `completedAt` separately records when the collector finished. A quiet workload can return old updates from a freshly collected snapshot.

The private JSON field `sources.finding_freshness.inputs` records both ages in hours, the newest update time, missing timestamp count, collection time and their states. The exact age limit is fresh. A future timestamp has a negative age. An empty result has update state `empty`. A nonempty Inspector input without any update times has state `missing`. Raw exports have unknown capture time, and Trivy/portable timestamps are outside this check. Old, future or wholly missing update times and old/future capture times emit fixed warning codes on stderr and in private JSON diagnostics. Warnings preserve ranking, the success exit status and the existing aggregate JSONL schema.

## 3. Supply local threat intelligence

FIRST publishes a complete daily gzipped EPSS CSV at a URL that redirects. CISA publishes a KEV JSON catalog and an official mirror. Download these public files on the collection host. This shell example uses a private temporary directory, restricts redirects to HTTPS, validates the content with the same readers used in ranking and installs each file only after both checks pass. It rejects an undated, future-dated or older-than-seven-days EPSS feed. [EPSS bulk CSV](https://epss.empiricalsecurity.com/epss_scores-current.csv.gz) · [FIRST data guide](https://www.first.org/epss/data) · [CISA KEV JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) · [Official KEV mirror](https://github.com/cisagov/kev-data)

```sh
set -eu
umask 077
mkdir -p private
tmp=$(mktemp -d private/.feeds.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --output "$tmp/kev.json" https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --output "$tmp/epss.csv.gz" https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
python3 - "$tmp" <<'PY'
from datetime import UTC, datetime
from pathlib import Path
import sys
from patchqueue.inputs import epss_snapshot, kev_snapshot

directory = Path(sys.argv[1])
kev_snapshot(directory / "kev.json")
_, info = epss_snapshot(directory / "epss.csv.gz", datetime.now(UTC), 7)
if info["state"] != "fresh":
    raise SystemExit("EPSS score date failed freshness validation")
PY
mv "$tmp/kev.json" private/kev.json
mv "$tmp/epss.csv.gz" private/epss.csv.gz
```

Pass the files to the ranking command with `--kev private/kev.json --epss private/epss.csv.gz`. Record acquisition time locally. A KEV publication date describes the catalog edition. It cannot establish when the runner last obtained it. Keep pages, manifests, detailed queues and operating counts out of public CI, issues and examples.

## Multiple accounts and regions

The capture index is a roster supplied by the operator, not an inventory of an AWS organization. Use one row for every requested account and region, even when the scope could not be collected. The verifier makes no cloud calls, reads no credentials, and never discovers accounts or regions. It produces a private coverage receipt, not a combined patch queue or a promise that Inspector scanned every resource.

### Collect each approved scope

Use an already authenticated, authorized read-only profile. A delegated Inspector reader can use one approved profile across member scopes. If separate account roles are required, use the appropriate approved profile on each collection. In either case pass the region and a separate filter file with **one** target account; do not use the credential scope in place of the target filter. Obtain a fresh [independent count](collection.md#1-choose-the-scope-and-an-independent-count) for that exact scope before collecting. Use an equivalent-visibility counting identity and all severities and resource types for active package findings. A count of zero needs the same evidence. The index cannot prove where the independent count came from.

For each approved scope, save this filter shape in a private file using the target account in place of the fictional value:

```json
{
  "awsAccountId": [{"comparison": "EQUALS", "value": "111111111111"}],
  "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
  "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}]
}
```

After setting the approved values and creating a private batch directory:

```sh
umask 077
patch-raccoon collect \
  --profile "$PROFILE" --region "$REGION" --filters "$PRIVATE_FILTERS" \
  --expect-total "$INDEPENDENT_TOTAL" --destination "$PRIVATE_BATCH/member-east"
```

Repeat only for the other explicit approved scopes, each with its own region, filters, count and new capture directory. Use the actual UTC time you obtained each count. No profile, account enumeration, AWS credentials or authentication material belongs in the index. If approval or a same-scope count is unavailable, mark that scope `unavailable`. Mark an unsuccessful collection `failed`. Do not omit either row or substitute an earlier capture without rechecking its provenance and time window.

### Create the private index

Store the index next to its capture directories. Each capture directory must be a real direct child with a simple unique basename (letters, digits, hyphens and underscores only, starting with a letter or digit). Do not flatten or merge pages across captures. Pin each captured `manifest.json` by its raw SHA-256, computed from the trusted local capture:

```sh
python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' \
  "$PRIVATE_BATCH/member-east/manifest.json"
```

Write `index.json` under the batch directory. Replace the fictional account IDs, times, count and the placeholder hash with values from your own approved local scopes:

```json
{
  "format": "patch-raccoon/inspector-capture-index/v1",
  "scopes": [
    {
      "account": "111111111111",
      "region": "us-east-1",
      "state": "capture",
      "directory": "member-east",
      "manifestSha256": "REPLACE_WITH_THE_64_CHARACTER_LOWERCASE_SHA256",
      "expectedTotal": 4,
      "countedAt": "2026-12-09T17:00:00Z"
    },
    {"account": "222222222222", "region": "us-east-1", "state": "unavailable"},
    {"account": "111111111111", "region": "us-west-2", "state": "failed"}
  ]
}
```

An account can appear once per region. A capture directory cannot be reused for another scope. Subset filters such as Critical only or one repository are useful for a separate pilot, but cannot satisfy this account/region contract. Capture references must not be symlinks. Keep the index and artifacts on an operator-controlled private filesystem; hashes help detect changes relative to the trusted inputs, not prove authenticity.

### Verify the batch and read the receipt

```sh
patch-raccoon fleet index --index "$PRIVATE_BATCH/index.json" \
  --output "$PRIVATE_BATCH/verified-scopes.json"
```

This command writes a new private output file without replacing an existing report. Use `--as-of` for a fixed ISO evaluation time and `--max-age-hours` to set the freshness window (default 48). The verifier requires `cutoff <= countedAt <= startedAt <= completedAt <= as-of`. It checks capture-region and exact filter equality even for zero findings, the independently declared total, checksum of the exact manifest bytes, ordered page digests and token linkage, terminal page, unique finding ARNs and supplied finding scope. Any invalid, stale or incomplete capture fails its scope and contributes no findings, even if some valid pages were read first.

Read `scopes` for `complete`, `unavailable` and `failed` statuses and reason codes. `scope_counts` keeps the requested denominator visible. `verified_findings` sums only verified scopes; it may describe a partial subset. `complete_total` is null unless **all requested scopes** verified. Even then it is the total for this finite roster, not the organization. A complete receipt records the manifest SHA-256, count and timestamps, distinct finding count, and per-severity totals. It contains no raw findings or credential information, but account identities and counts are private. These receipts do not establish scanning coverage, a time trend, a rollout, or a remediation.

- Exit `0`: every explicitly requested scope verified.
- Exit `3`: a private receipt was saved with at least one failed or unavailable scope.
- Exit `2`: the index, evaluation options or output path were invalid; no receipt was saved and an existing file was not replaced.

The reader limits one index to 256 KiB and 64 scopes. All replays in one batch share limits of 10,000 pages, 150,000 input finding rows and 1 GiB of capture JSON, including native manifests. The existing 64 MiB per-file cap still applies. Each page may contain up to 100 findings, matching the collector's request size. A scope over a budget is failed, not truncated; split a large roster into separately labeled complete requests rather than dropping pages. Each scope verifies one page at a time and retains scoped finding IDs for duplicate detection.

`patch-raccoon fleet index` does not aggregate raw finding records into a queue. For a local Python consumer, `patchqueue.capture_index.verify_index` can take a trusted `project_scope(account, region, rows)` function. It must consume the iterator completely, keep a bounded private projection, and do no I/O or writes; the result is attached only after verifiable completion of that same scope. It is not a plugin loader or a second collection path.

For grouped impact and cross-environment evidence, use the [private fleet rollup](#fleet-rollup).

## Fleet rollup

The fleet rollup reads a native [Inspector capture index](#multiple-accounts-and-regions). It does not accept an already-generated JSON report as proof of completeness. It verifies each requested scope and builds its diagnostic projection from that same local read. No cloud or ticket endpoint is contacted.

```sh
patch-raccoon fleet rollup --index /private/captures/index.json \
  --group-by account --as-of 2099-04-01T12:00:00Z --output /private/reports/fleet.json
```

Choose `--group-by owner` or `--group-by team` with a reviewed context file to add workload ownership and environment. Context is optional and does not make invalid capture evidence complete. Each file is named relative to the context file and pinned by the exact SHA-256 of its original bytes. Use only captured context for the specified account and region. The sample uses a placeholder digest; substitute the real digest to use it.

```json
{
  "format": "patch-raccoon/fleet-context/v1",
  "scopes": [{
    "account": "111111111111",
    "region": "us-east-1",
    "workloads": {"file": "sample-workloads.json", "sha256": "<64 lowercase hex characters>"},
    "team_by_owner": {"sample-owner": "sample-team"}
  }]
}
```

Pass the file with `--context /private/context/fleet.json`. An optional `digest_map` reference has the same shape and requires a workload reference in the same entry. References must be direct filenames, not paths or links. A team is assigned only through the reviewed owner-to-team mapping. An unknown owner or team stays in the null bucket; this view does not read tags or modify a routing policy.

The output is a new private file. Return 0 means the requested scopes verified and projected; 3 means only some did, with per-scope states and counts of verified ranked evidence; 2 means input or output setup failed. In particular, a context hash mismatch produces no data for that scope. This intentionally errs toward omission instead of silently reading an edited inventory. A scope that verified and had no ranked findings is distinguishable from a scope that did not verify. Every status carries a reason code. The rollup limits expanded ranked evidence to 150,000 rows across scopes; a scope that exceeds the remaining budget is not partially counted.

Without an offline KEV catalog the known-exploited total is unknown, not zero. Use `--kev FILE --kev-sha256 DIGEST` with an independently reviewed catalog for all scopes.

The counts are distinct by account and region. An owner or team group can overlap another because the same finding can affect workloads owned by several teams. Use the overall counts rather than summing groups. Environment comparisons use fresh, observed deployments and supported installed/OS evidence for the same candidate in two or more environments. Inactive, platform-inferred, stale and declared-only rows do not count as confirmed presence. They require compatible scanner, package manager, package, installed evidence category, reported version, candidate version, architecture, path and remediation surface. This is neither one universal patch nor proof that an unlisted environment is unaffected. The current view is Inspector-only and does not change the gate, queue, ticket sync, or capture manifests.
