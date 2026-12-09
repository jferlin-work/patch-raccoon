# Output contracts

The CLI writes to stdout by default. `--output PATH` atomically replaces a local file after a successful write. On POSIX the new file is owner-readable and owner-writable, not world-readable. It does not append or transmit anything.

## Detailed JSON (schema version 2)

The default `--format json` is for a **private** consumer. It includes policy, scanner and threat-feed availability, diagnostics, a severity baseline, and the ordered `queue`.

| Field | Consumer use |
|---|---|
| `queue[].id` | Correlate the same proposed change across runs. Within a single policy version and rollout scope, adding a matching CVE isn't a new issue. Changing the scope, package/version, or action can produce a new ID. Do not treat it as a permanent asset, CVE, or global issue ID. |
| `queue[].priority` and `action` | Route a human review. Actions are `PATCH`, `MITIGATE`, and `VERIFY_FIX`. They are not instructions to execute changes. |
| `queue[].owner`, `change_target`, `fixed_version` | Suggest the owner, approved rollout scope, and candidate package change. Unknown values remain null. |
| `queue[].evidence[]` | Private source references, source type, advisory, package, asset, workload, context, threat signals, and reason codes. Avoid copying these rows verbatim into other systems. |
| `baseline.top_refs` | Ordered source finding references in the severity comparison. The older `top_arns` remains for AWS entries only. |

The portable `finding_ref` is a namespaced stable hash. Inspector still uses its original ARN. Report schema 2 adds portable refs without claiming cross-scanner findings are the same detection. It does not prove a fix was applied or that a scan had fleet-wide coverage.

The private `p2_review_reasons` object counts distinct P2 actions for each reason across the full queue. Counts can overlap. A fully documented high-severity action can have only `severity_needs_review`. Missing context can count both a context gap and an unknown owner. Within P2, a reported available exploit breaks a tie after EPSS and before the severity baseline. The text summary also gives separate counts for excluded findings and unsupported resource occurrences, including on empty queues.

## Aggregate-only JSON Lines

```sh
python3 -m patchqueue --demo --format metrics-jsonl
```

The CLI emits one newline-terminated JSON object per run with `schema: "patch-raccoon.metrics.v1"`. The record contains an ISO UTC `as_of` timestamp and nonnegative aggregate counts.

- `findings_ranked`, `actions_total`, `actions_by_priority`, `actions_by_type`
- `urgent_findings_outside_severity_top`, `comparison_size`
- `evidence_without_fresh_context`, `evidence_without_owner`, `evidence_without_epss`

The only dynamic values are timestamps and numeric counts under a fixed allowlist. The projection omits CVEs, resource IDs, accounts, repo names, file paths, package names, finding refs, and action IDs. The counts can still reveal operational posture. Review whether aggregate sharing is appropriate, especially for a very small team. The CLI does not automatically ship or append the record. A consumer with normal JSON parsing can read it independently of the scanner and ticketing system.

For time-series ingestion, treat each record as a snapshot, not a delta. Dedupe retransmitted snapshots at the consumer. Alert on collection failure or stale observations separately. A failed metrics run produces no JSONL record and a generic error on stderr. Keep diagnostics separate from the metrics stream. A zero count is not evidence of zero risk.
