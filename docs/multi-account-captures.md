# Verify several Inspector scopes offline

The capture index is a roster supplied by the operator, not an inventory of an AWS organization. Use one row for every requested account and region, even when the scope could not be collected. The verifier makes no cloud calls, reads no credentials, and never discovers accounts or regions. It produces a private coverage receipt, not a combined patch queue or a promise that Inspector scanned every resource.

## Collect each approved scope

Use an already authenticated, authorized read-only profile. A delegated Inspector reader can use one approved profile across member scopes. If separate account roles are required, use the appropriate approved profile on each collection. In either case pass the region and a separate filter file with **one** target account; do not use the credential scope in place of the target filter. Obtain a fresh [independent count](collection.md#1-choose-the-scope-and-an-independent-count) for that exact scope before collecting. Use an equivalent-visibility counting identity and all severities and resource types for active package findings. A count of zero needs the same evidence. The index cannot prove where the independent count came from.

For each approved scope, save this filter shape in a private file using the target account in place of the fictional value:

```json
{
  "awsAccountId": [{"comparison": "EQUALS", "value": "111111111111"}],
  "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
  "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}]
}
```

From the source checkout, after setting the approved values and creating a private batch directory:

```sh
umask 077
python3 -m contrib.collect_inspector \
  --profile "$PROFILE" --region "$REGION" --filters "$PRIVATE_FILTERS" \
  --expect-total "$INDEPENDENT_TOTAL" --destination "$PRIVATE_BATCH/member-east"
```

Repeat only for the other explicit approved scopes, each with its own region, filters, count and new capture directory. Use the actual UTC time you obtained each count. No profile, account enumeration, AWS credentials or authentication material belongs in the index. If approval or a same-scope count is unavailable, mark that scope `unavailable`. Mark an unsuccessful collection `failed`. Do not omit either row or substitute an earlier capture without rechecking its provenance and time window.

## Create the private index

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

## Verify the batch and read the receipt

```sh
python3 -m contrib.capture_index --index "$PRIVATE_BATCH/index.json" \
  --output "$PRIVATE_BATCH/verified-scopes.json"
```

This command requires a checkout and a new private output file. Use `--as-of` for a fixed ISO evaluation time and `--max-age-hours` to set the freshness window (default 48). The verifier requires `cutoff <= countedAt <= startedAt <= completedAt <= as-of`. It checks capture-region and exact filter equality even for zero findings, the independently declared total, checksum of the exact manifest bytes, ordered page digests and token linkage, terminal page, unique finding ARNs and supplied finding scope. Any invalid, stale or incomplete capture fails its scope and contributes no findings, even if some valid pages were read first.

Read `scopes` for `complete`, `unavailable` and `failed` statuses and reason codes. `scope_counts` keeps the requested denominator visible. `verified_findings` sums only verified scopes; it may describe a partial subset. `complete_total` is null unless **all requested scopes** verified. Even then it is the total for this finite roster, not the organization. A complete receipt records the manifest SHA-256, count and timestamps, distinct finding count, and per-severity totals. It contains no raw findings or credential information, but account identities and counts are private. These receipts do not establish scanning coverage, a time trend, a rollout, or a remediation.

- Exit `0`: every explicitly requested scope verified.
- Exit `3`: a private receipt was saved with at least one failed or unavailable scope.
- Exit `2`: the index, evaluation options or output path were invalid; no receipt was saved and an existing file was not replaced.

The reader limits one index to 256 KiB and 64 scopes. All replays in one batch share limits of 10,000 pages, 150,000 input finding rows and 1 GiB of capture JSON, including native manifests. The existing 64 MiB per-file cap still applies. Each page may contain up to 100 findings, matching the collector's request size. A scope over a budget is failed, not truncated; split a large roster into separately labeled complete requests rather than dropping pages. Each scope verifies one page at a time and retains scoped finding IDs for duplicate detection.

The checkout CLI does not aggregate raw finding records into a queue. For a local Python consumer, `patchqueue.capture_index.verify_index` can take a trusted `project_scope(account, region, rows)` function. It must consume the iterator completely, keep a bounded private projection, and do no I/O or writes; the result is attached only after verifiable completion of that same scope. It is not a plugin loader or a second collection path.

For grouped impact and cross-environment evidence, use the [private fleet rollup](fleet-rollup.md).
