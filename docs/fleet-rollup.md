# Compare verified scopes offline

The fleet rollup reads a native [Inspector capture index](multi-account-captures.md). It does not accept an already-generated JSON report as proof of completeness. It verifies each requested scope and builds its diagnostic projection from that same local read. No cloud or ticket endpoint is contacted.

```sh
python3 -m contrib.fleet_rollup --index /private/captures/index.json \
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
