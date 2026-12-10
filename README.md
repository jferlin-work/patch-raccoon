# Patch Raccoon

Patch Raccoon turns vulnerability exports into proposed changes. For each finding, it shows which package copy the scanner identified, what evidence connects it to a workload, and where to verify or apply the fix.

**Runs locally on Python 3.11+. No dependencies, keys, cloud account, model, or network calls.** Reads Amazon Inspector v2 exports, Trivy v2 JSON, and a documented scanner-neutral format.

## Try it in a minute

```sh
git clone https://github.com/jferlin-work/patch-raccoon.git
cd patch-raccoon
python3 -m patchqueue --demo --top 2
```

The demo shows two fictional changes that need attention now. Each entry names the package and workload, explains its urgency, and gives checks for that action. Read both entries to see how the next step changes when a fix is unavailable. Use `--format text` for priority and reason codes or `--format json` for the underlying observations. [How to read each action](docs/outputs.md#action-and-verification)

If two reports disagree about whether a fix exists for the same package copy, the queue keeps its urgency and asks you to verify the fix. The private JSON shows what each source finding reported. [Reading conflicting fix reports](docs/outputs.md#conflicting-fix-reports)

## Choose a remediation path

| Start with | What you can decide |
|---|---|
| Inspector finding on an ECR digest | Identify the package copy in the scanned image. Check the build or base layer that supplied it. A [verified base lineage](docs/layers.md) can tie many findings to one rebuild. |
| Running ECS task | Convert [local DescribeTasks responses](docs/ecs.md) to workload inventory. Join the observed container digest to the ECR finding. Recheck running digests after the rollout. |
| Inspector finding on an EC2 instance | Inspect the host package or the AMI build that supplies it. A recent positive process observation is specific to the package and scan. |
| EKS workload, Lambda finding or EC2 network finding | Use the [service-by-service evidence guide](docs/service-flows.md) for workload identity, supported inputs and the separate remediation paths for excluded finding types. |

The [Python API](docs/api.md) returns the same detailed report as the CLI. Both run offline.

## Use your own export

Start with an existing Inspector `list-findings` JSON export or a Trivy JSON report from the scanner you already run.

```sh
python3 -m patchqueue --findings path/to/report.json --format text
```

That works without an inventory. It shows what can be ranked and where the evidence is thin. To decide what to patch first, add fresh workload data and local copies of [CISA KEV](https://github.com/cisagov/kev-data) and [FIRST EPSS](https://www.first.org/epss/data).

```sh
umask 077
mkdir -p private
python3 -m patchqueue \
  --findings private/findings.json \
  --workloads private/workloads.json \
  --kev private/kev.json \
  --epss private/epss.csv.gz \
  --output private/queue.json
```

For a paginated Inspector capture, use `--findings-dir private/capture --expect-total N` with an independently obtained count for the same scope. The [collection guide](docs/collection.md) covers the optional AWS CLI collector and verified offline replay. For multi-platform ECR images, pair `--workloads` with the [offline digest map](docs/digest-map.md). Unresolved platforms stay visible for review. Repeat `--findings` to read multiple complete sources or regional exports. For Inspector, `--coverage` optionally reads complete `list-coverage` exports. [See the input formats and workload example](docs/inputs.md).

| Output | Use it for |
|---|---|
| `--format brief` | Plain-language first view of the top changes. Supply `--output` with your own data. |
| `--format text` | Developer summary with priority and reason codes, action IDs and evidence gaps. |
| `--format json` (default) | **Private** queue with finding references, workload evidence, reasons, and action IDs. |
| `--format markdown` or `csv` | Private handoff with each change, its scoped assets, and the confirmed workload or deployment evidence still needed. Supply `--output` with your own data. |
| `--format snapshot-json` | Compact private baseline for [comparing verified Inspector captures](docs/history.md) with `--previous`. |
| `--format metrics-jsonl` | One aggregate-only record for logs or dashboards. No raw CVEs, assets, names, owners, paths, or action IDs. |

Use `--sla critical=15,high=30` to count distinct findings past their first-observation deadlines. Findings with unknown ages are counted separately. With inventory, the text summary counts unmatched assets. The [retirement review](docs/retirement.md) requires explicit evidence of consumer and retention coverage before it suggests reviewing a specific image.

## How it decides

- **P0 now** — known exploitation (CISA KEV) on a confirmed live workload that is public, privileged, or marked critical to the business.
- **P1 next** — other KEV matches, or high EPSS / Critical severity on a confirmed live production or high-impact workload.
- **P2 verify** — important evidence is missing or the severity warrants a review.
- **P3 plan** — no urgent signal in the inputs. This is not a suppression or a finding of safety.

A requirements file can name a different version from the deployed package. The queue labels [how each version was found](docs/outputs.md#package-evidence) and keeps a declaration out of live-workload escalation. A known-exploited declaration still reaches P1 for verification. Inspector’s `PYTHON` and `GO` labels need a qualifying path. An executable-looking filename by itself leaves the package evidence unknown. [Inspector input rules](docs/inputs.md)

Patch availability changes the recommended action, not the priority. The program does not assume a tagged image is running, treat an Inspector path heuristic as runtime proof, or turn “we didn’t see it” into “not affected.” A patch group requires evidence for the same change. Distinct language manifests stay separate. The comparison baseline sorts by scanner severity and, where present, Inspector score. It does not reproduce a vendor console exactly.

## Run it safely with your team

Start with the [private pilot and feedback guide](docs/pilot.md). Read the [operator runbook](docs/operations.md) for a local scheduled run, a Git/Jira handoff, credential boundaries for future connectors, and how to evaluate a possible Datadog integration. Git, Jira and Datadog handoffs remain manual. AWS credentials belong only to the optional standalone collector. Keep detailed exports out of the public repo and shared logs. See the [output contracts](docs/outputs.md) and [security policy](SECURITY.md).

```sh
python3 -S -m unittest discover -s tests -v
```

There is no proof yet that this policy improves an actual team's remediation decisions. [Verification and a pilot plan](docs/verification.md) explain what would count. Source is under the [MIT license](LICENSE). [Prior art and reuse decisions](docs/prior-art.md) are documented separately.
