# Optional offline CI gate

Run the normal report first when setting up the gate. Then use a separate
command with private local inputs:

```sh
python3 -m patchqueue --findings sensor.json --workloads workloads.json --kev kev.json \
  --gate kev-or-critical-live-fix
```

The command runs no collectors, executes no remediation and changes no files.
It checks all supported active package findings in the supplied inputs, not
just the displayed top N. It tests each piece of evidence, then counts each
distinct finding once. A match needs either:

- A listed CVE in a supplied, valid KEV catalog with an offset-bearing release
  timestamp no later than the evaluation time and no older than 168 hours by
  default. Set a different limit with `--gate-max-kev-age-hours`. Catalog
  recency comes from the local receipt; the tool does not fetch, authenticate,
  or guarantee the completeness of your copy.
- A Critical finding with a single non-disputed replacement version reported
  for the installed package or OS-database copy, and a fresh positive
  inventory observation for that exact asset (including an observed child
  digest, but not an inferred platform match). No patch is installed or
  independently verified.

Both paths are evaluated independently. A confirmed match blocks even if the
other path or another finding is unresolved. A missing, out-of-window, or
undated KEV catalog cannot establish a negative or positive gate match.
Untriaged severity, no usable fix version where a fix has not been explicitly
ruled out, a disputed fix, a declaration-only copy, and missing, stale,
future-dated or inferred inventory can leave the second path unresolved.
A negative inventory observation does not prove there are no other workloads.

| Exit | Meaning |
| --- | --- |
| 0 | No match among evaluated findings, and no unresolved gate predicates. |
| 1 | At least one finding matched. |
| 2 | Argument or input error; run a private local report for diagnostics. |
| 3 | No matches proven, but some input evidence is inconclusive, no supported active findings were evaluated, or an opt-in `--max-finding-age-hours` check warned. |

Treat exit 3 as a separate CI failure or manual review, not a pass. Even exit
0 does not establish a clean account: unsupported or suppressed findings and
unscanned resources are outside this check. Match and unresolved counts are
mutually exclusive at the finding level: at least one confirmed match takes
precedence over unresolved observations for that finding.

Standard output contains only a preset, a result, aggregate counts, and
static freshness states. The gate refuses report-format and output options.
To debug privately, rerun without `--gate` and make a separate local report.
Existing commands, priorities and metrics are unchanged.

## Resolve an inferred live match

`observed_live_findings` counts distinct evaluated finding references with a
fresh positive workload match on an exact image or directly observed child.
`inferred_only_live_findings` counts different finding references with a
fresh positive workload match based only on platform inference. A finding
with both types counts only in the observed column, and finding rows repeated
across workloads or packages count once. These are context counts, not gate
matches or workload totals; a live finding may have no fix or may not be
Critical.

If the gate is inconclusive and the inferred-only count is nonzero, open the
private report to see which findings need runtime evidence. The repository's
tag, multi-architecture index digest and image config ID are not proof of the
platform manifest actually running. Record the child manifest digest from the
running workload and the actual observation time. Supply the scoped
`repository@sha256:…` child as `resource_id`, or add `running_digest` to the
existing index/tag inventory row and pass `--digest-map` to validate the join.
See the [digest map guide](digest-map.md) for the two inventory shapes and
the [ECS converter](ecs.md) for capturing running task digests. Rerun the gate
with the observed evidence. An inferred match alone still cannot block or
clear an otherwise unresolved finding.
