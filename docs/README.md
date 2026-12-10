# From a vulnerability finding to a change you can verify

Patch Raccoon helps a developer decide which package to investigate first, where to change it, and what evidence would show the fix reached the intended workload. Start with an existing Inspector, Trivy or portable JSON export. The analysis runs locally.

## See what changes your decision

With Python 3.11 or newer, clone the public source and run the demo. It uses fictional data, needs no account and installs nothing.

```sh
git clone https://github.com/jferlin-work/patch-raccoon.git
cd patch-raccoon
python3 start.py
```

The first view shows two actions for the same public-facing service, `web-prod`. Both advisories appear in the supplied catalog of vulnerabilities exploited in the wild. The inventory identifies which image is deployed. Package execution and an attack on this service remain unconfirmed.

| What the scan reports | What the developer does | What would verify the result |
|---|---|---|
| `demo-lib` 1.2.3 has a candidate fix in 1.2.4. | Find the build that supplies this copy and review the update. | Rescan the replacement image, then check that the service runs its digest. |
| `no-patch-lib` 1.2.3 has no reported fix. | Check the installed release and its vendor advisory. If an applicable temporary protection exists, have the team review it. | If the team applies the control, verify its effective setting or behavior on the service. Otherwise protection stays unverified. |

A severity-first list puts the second finding at position 24. With the service and exploitation evidence, Patch Raccoon puts its mitigation check second. Across the fictional fixture, four of the five findings classified as urgent fall outside the severity list’s top 20. The metrics command below reports four outside the cutoff of 20. For the full comparison, use `python3 -m patchqueue --demo --format json`. In that output, `baseline.urgent_findings_total` is 5 and the second action’s `best_severity_baseline_rank` is 24. Whether this saves your team time or changes what you ship needs a human comparison on your own data. [Verification results](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/verification.md) · [Private pilot](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/pilot.md)

```sh
python3 -m patchqueue --demo --format metrics-jsonl
```

## Use your first export

From the checkout, try the bundled scanner-neutral example. Replace the file path with your own export when ready.

```sh
python3 start.py local examples/portable.json
```

Open the printed `brief.txt` locally. The example proposes a package update and says **Workload unconfirmed**. If you have a recent inventory, add `--workloads PATH_TO_WORKLOADS.json` to identify a matching deployment. A stale or missing match leaves the workload unconfirmed. This one-shot command writes the brief. For a detailed queue as well, [save and run a setup](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/connections.md). To trace an action to the vendor advisory, match the brief’s action ID to `queue[].id` in its private `queue.json` and read each matching `evidence[].advisory`. [Inventory format](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/inputs.md) · [Output fields](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/outputs.md)

## Choose your next step

| You want to… | Start here |
|---|---|
| Find the dependency or base image your team can change | [Trace a package to its build or manifest](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/package-updates.md) |
| Tell an image in a registry from one running in ECS, or a package on EC2 | [Follow an Inspector finding from scan to workload](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/service-flows.md) |
| Set up a read-only role or identify a supported export | [Read-only roles, exact APIs and raw file imports](read-only-setup.md) |
| Repeat a run or collect complete Inspector data | [Save a local setup](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/connections.md) · [Collect and verify a capture](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/collection.md) |
| Preview tickets or opt in to sending them to selected GitHub, GitLab or Jira projects | [Configure ticket delivery](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/ticket-delivery.md) |
| Hand one team only the proposed changes it owns | [Export an owner- or change-target handoff](outputs.md#private-markdown-and-csv-handoffs) |
| Find resources whose supplied scan coverage needs review | [Read the coverage-gap evidence](scan-coverage.md) |
| Translate a Kubernetes Pod capture or review protected ECR image evidence | [Kubernetes converter](kubernetes.md) · [ECR image evidence](ecr-image-evidence.md) |
| Review local notes on excluded suppressions | [Suppression review](history.md#review-suppressions-offline) |
| Compare proposed changes over time or try an offline CI decision | [Action history](history.md) · [Opt-in gate](offline-gate.md) |
| Feed aggregate counts to an existing dashboard | [Read the metrics contract](https://github.com/jferlin-work/patch-raccoon/blob/main/docs/outputs.md) |

Keep the detailed queue and ticket previews private. A ticket records proposed work. Use the workload verification step to establish whether a fix reached it.
