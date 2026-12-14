# Collect Inspector findings on a private runner

The optional collector calls AWS CLI v2 using its normal credential chain. The ranking CLI only reads local files. Run collection on an authorized workstation or private runner, from the repository root, with a short-lived IAM Identity Center session or workload role. The collector needs `inspector2:ListFindings`. A separate identity obtaining an Inspector aggregation also needs `inspector2:ListFindingAggregations`. Give the ranking process only filesystem access to the captured inputs. Keep CLI history and shell tracing disabled during collection. [AWS CLI authentication](https://docs.aws.amazon.com/cli/latest/userguide/cli-chap-authentication.html) · [Inspector permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_inspector2.html)

For more than one account or region, use [verified capture indexes](multi-account-captures.md). Collect each approved scope separately and make missing scopes visible in the offline report.

## Start from a checkout

`python3 start.py` runs the fictional demo. For a complete local export, run `python3 start.py local FILE`. Both paths work without an AWS CLI or credentials. For a new Inspector capture, begin with this offline plan.

```sh
python3 start.py aws
```

1. Choose an existing AWS CLI v2 IAM Identity Center **role profile** with read-only Inspector access. Use a private workstation that you control. The collecting role needs `inspector2:ListFindings`. Your administrator controls what else that role permits. Refresh an expired session yourself with `aws sso login --profile "$PROFILE"`. [AWS CLI SSO profiles](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html)
2. In the chosen region, independently count distinct **ACTIVE, PACKAGE_VULNERABILITY** findings for exactly one target account, across all severities and resource types visible to the collecting identity. A delegated reader can select a single member account. Use a separately verified count for that exact scope. For a finding-type aggregation, select the target account and package vulnerability type, check active-status semantics, and use the all-severity total across the matching results. If you cannot establish the same scope, stay in plan mode. Zero is valid when independently verified. [Counting and reconciliation](#1-choose-the-scope-and-an-independent-count)
3. Set the four shell variables below to your own verified selections on that workstation. Only `--run` starts collection. Add `--workloads path/to/workloads.json` if you already have a local inventory.

```sh
python3 start.py aws --run --profile "$PROFILE" --region "$REGION" \
  --account "$ACCOUNT" --expect-total "$EXPECTED_TOTAL"
```

The live path checks the named profile's local SSO role setting through the AWS CLI and supplies the profile and region on every page request. The CLI manages its existing session. The starter never logs in, enables Inspector, saves keys, or changes a role. The collector verifies each page and its finding ARNs. A count mismatch, interrupted listing or ranking error leaves no completed run. Keep previous runs and reconcile the scope before retrying.

Open the printed `private/run-…/brief.txt` on your workstation. A successful AWS run also retains its verified `capture/` next to the brief for offline replay. Keep the working directory and its storage private. On POSIX the new run directory is mode 0700 and its files are 0600. On Windows use a user-private directory with restrictive ACLs. Interrupted processes can leave temporary `.start-*` staging directories. Remove them only after collection has stopped.

For an unsupported local file, check the [input formats](inputs.md) and supply a complete export. For detailed validation errors, keep native CLI stderr private as well. For example, in a private shell with `umask 077` and an existing `private/` directory, run `python3 -m patchqueue --findings "$FILE" --format brief --output private/debug-brief.txt 2>private/rank-error.txt`. Add the same inventory if supplied. A missing inventory leaves deployment unconfirmed unless the source has its own deployment evidence. Inventory or image use alone cannot prove that a particular package executed.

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
python3 -m contrib.collect_inspector \
  --region "$AWS_REGION" --filters private/filters.json \
  --expect-total "$EXPECTED_TOTAL" --destination "$RUN"
python3 -m patchqueue --findings-dir "$RUN" --expect-total "$EXPECTED_TOTAL" \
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
AWS_PROFILE="$PROFILE" python3 -m contrib.collect_inspector --region "$AWS_REGION" \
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
