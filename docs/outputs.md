# Output contracts

The CLI writes to stdout by default. `--output PATH` atomically replaces a local file after a successful write. On POSIX the new file is owner-readable and owner-writable, not world-readable. It does not append or transmit anything.

## Detailed JSON (schema version 3)

The default `--format json` is for a **private** consumer. It includes policy, scanner and threat-feed availability, diagnostics, a severity baseline, and the ordered `queue`.

| Field | Consumer use |
|---|---|
| `queue[].id` | Correlate the same proposed change across runs. Within a single policy version and rollout scope, adding a matching CVE isn't a new issue. Changing the scope, package/version, or action can produce a new ID. Do not treat it as a permanent asset, CVE, or global issue ID. |
| `queue[].priority` and `action` | Route a human review. Actions are `PATCH`, `MITIGATE`, and `VERIFY_FIX`. They are not instructions to execute changes. |
| `queue[].owner`, `change_target`, `fixed_version` | Suggest the owner, approved rollout scope, and candidate package change. Unknown values remain null. |
| `queue[].evidence[]` | Private source references, source type, advisory, package, asset, workload, context, threat signals, and reason codes. Avoid copying these rows verbatim into other systems. |
| `baseline.top_refs` | Ordered source finding references in the severity comparison. The older `top_arns` remains for AWS entries only. |

The portable `finding_ref` is a namespaced stable hash. Inspector still uses its original ARN. Different scanners can report the same underlying problem under different references.

The private `p2_review_reasons` object counts distinct P2 actions for each reason across the full queue. Counts can overlap. A fully documented high-severity action can have only `severity_needs_review`. Missing context can count both a context gap and an unknown owner. Within P2, a reported available exploit breaks a tie after EPSS and before the severity baseline. The text summary also gives separate counts for excluded findings and unsupported resource occurrences, including on empty queues.

## Package evidence

Each action and each of its evidence rows has an `evidence_kind`. The private report’s `package_evidence_counts` counts normalized package observations before matching them to workloads. One observation on an image used by three workloads adds one to its kind, even when the queue shows three evidence rows. Two scanners can contribute distinct observations for the same package.

| Kind | What supports it | Version fields in an evidence row |
|---|---|---|
| `declared_manifest` | A recognized dependency manifest or lockfile for the scanner’s reported ecosystem | `reported_version` and `declared_version` |
| `installed` | Recognized installed-package metadata for the reported package | `reported_version` and `installed_version` |
| `os_database` | A recognized operating-system package database path | `reported_version` and `installed_version` |
| `binary` | A compiled artifact identified by its analyzer, such as a Go binary | `reported_version` |
| `unknown` | The discovery method is absent, ambiguous, or unsupported | `reported_version` |

Portable exporters can explicitly supply a kind. Native scanner adapters use a conservative set of manager and path patterns. A filename such as `helm`, an OS manager without a database locator, or an imported SBOM with unspecified provenance stays unknown. A recognized path describes the scanner’s evidence and cannot establish that the package executed. Unavailable version fields are JSON null.

A manifest can warrant a source patch. Its version may differ from the installed build. When a declaration is the only package evidence, check the deployed artifact before routing a runtime patch to an owner. A KEV match still reaches P1. Workload deployment alone cannot promote a declaration to P0 or a Critical declaration to P1. `package_runtime_observed` requires a fresh Inspector EC2 package process observation and excludes declarations. A false value means execution is unconfirmed. ECR image usage and image path heuristics cannot set this flag.

**Migrating private consumers from v2.** Read `reported_version` wherever you need the original scanner value. Read `installed_version` only when your consumer requires evidence of installation. Distinct kinds now form separate change groups, and recognized kinds can change action IDs and Trivy finding references. Replay the same snapshot in both versions and reconcile any open Git or Jira work before adopting a new ID. A missing old ID cannot establish that a change shipped. The aggregate JSONL contract retains its v1 fields.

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
