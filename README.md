# Patch Raccoon

Patch Raccoon turns Amazon Inspector v2 exports into a reason-coded, owner-oriented patch queue. The unit of work is a proposed change, not a CVE. It reads local files, uses the Python 3.11+ standard library, and needs no credentials, hosted service, or model.

This is a v0.1 offline pilot for EC2 and ECR package vulnerability findings. It does not scan, verify that a workload is exploitable, accept risk, create tickets, publish reports, or take remediation actions.

## Run the synthetic example

From the repository root:

```bash
python3 -m patchqueue \
  --findings examples/inspector.json \
  --workloads examples/workloads.json \
  --kev examples/kev.json \
  --epss examples/epss.csv \
  --coverage examples/coverage.json \
  --as-of 2026-12-09T20:00:00Z \
  --output /tmp/patchqueue-demo.json
python3 -m unittest discover -s tests -v
```

The example ranks a lower-severity, known-exploited issue on a public production service above aging Critical image findings. It doesn't borrow public exposure from a dormant disaster-recovery workload that happens to use the same image as another running service. It keeps a known-exploited issue without a fix in the mitigation queue. Two EC2 findings for different CVEs collapse into one scoped, owner-assigned patch when the actual package change matches.

## Use it on a slice of your estate

1. Export complete AWS Inspector v2 `list-findings` JSON using your approved read-only workflow, once per account/region scope as appropriate. Repeat `--findings` for files. A response containing a pagination token is rejected. For duplicate ARNs the latest `updatedAt` wins before excluding closed and suppressed findings.
2. Supply a workload JSON snapshot using [the input contract](docs/inputs.md). Use immutable image digests and an independently maintained record of which workloads are deployed. Set `change_target` only when the owner verifies that a shared change is actually applicable to those assets. Start with one owner and one rollout domain.
3. Use local, current copies of [CISA KEV](https://github.com/cisagov/kev-data) and [FIRST daily EPSS](https://www.first.org/epss/data). Complete `list-coverage` JSON is optional and surfaces observation gaps, not an estate-wide coverage percentage.
4. Review the queue with the workload owner. Compare with the same population sorted by severity and Inspector score. Count fixes the owner can actually ship, urgent work displaced from the baseline, incorrect exposure correlations, and missing context. Do not treat a smaller queue as success on its own.

Inputs and outputs can identify internal workloads. Keep real exports and reports outside the public checkout or in the ignored `private/` directory. The only data included here are synthetic fixtures.

## Rules you can audit

| Band | Default rule |
|---|---|
| P0 now | CISA KEV match on a **confirmed live workload** that is public, privileged, or marked as a crown jewel. |
| P1 next | Other KEV matches, or a Critical / high-EPSS finding on a confirmed live production or high-impact workload. |
| P2 verify | Material evidence gaps, Critical or High findings not otherwise escalated, and untriaged findings. |
| P3 plan | No urgent signal in the supplied evidence. Not a suppression or an assertion of safety. |

Patch availability does not change urgency. A P0/P1 without a known package fix is a mitigation decision, while a non-urgent one becomes `VERIFY_FIX`. The default high EPSS threshold is 0.10, a policy choice to tune, not a causal threshold. EPSS predicts exploitation in the wild, not exploitation in your deployment. A freshly dated FIRST export takes precedence. Inspector EPSS can serve as a fallback, and the output marks its unknown source age.

An ECR path-based reachability verdict is not a runtime observation. EC2 process observations and ECR image usage are kept at asset level and do not confirm that a specific mapped workload is live. Stale or missing inventory never proves non-exposure. Exposure means the supplied workload-level designation, not evidence that the vulnerable package is network-reachable.

The output keeps original finding ARNs, package versions, scope, evidence, reason codes, and baseline ranks. Cross-asset groups require a verified owner and change target plus matching package manager, architecture, installed identity, and fix version. It does not infer that an arbitrary base-image rebuild resolves several distinct package changes.

## What this prototype has not proved

No real AWS fleet has been benchmarked. The severity baseline is reproducible by design and is not a claim about the exact sort in the Inspector console. The CLI loads snapshots into memory. Collector paging, OCI index-to-child resolution, Kubernetes task collection, VEX, historical closure checks, and organization-scale durability are not implemented. If fleet size or history warrants a query engine, move the same rules and fixtures to DuckDB after the pilot.

See [prior art and what to reuse](docs/prior-art.md). Source is offered under the [MIT license](LICENSE). No upstream project code is bundled.
