# Patch Raccoon documentation

## See what changes your decision

Run the offline demo from a checkout with Python 3.11 or newer. It uses fictional data, needs no account and installs nothing.

```sh
python3 start.py
```

The first view shows two actions for the same public-facing service, `web-prod`. Both advisories appear in the supplied catalog of vulnerabilities exploited in the wild. The inventory identifies which image is deployed. Package execution and an attack on this service remain unconfirmed.

| What the scan reports | What the developer does | What would verify the result |
|---|---|---|
| `demo-lib` 1.2.3 has a candidate fix in 1.2.4. | Find the build that supplies this copy and review the update. | Rescan the replacement image, then check that the service runs its digest. |
| `no-patch-lib` 1.2.3 has no reported fix. | Check the installed release and its vendor advisory. If an applicable temporary protection exists, have the team review it. | If the team applies the control, verify its effective setting or behavior on the service. Otherwise protection stays unverified. |

A severity-first list puts the second finding at position 24. With the service and exploitation evidence, Patch Raccoon puts its mitigation check second. Across the fictional fixture, four of the five findings classified as urgent fall outside the severity list’s top 20. The metrics command below reports four outside the cutoff of 20. For the full comparison, use `python3 -m patchqueue --demo --format json`. In that output, `baseline.urgent_findings_total` is 5 and the second action’s `best_severity_baseline_rank` is 24. Whether this saves your team time or changes what you ship needs a human comparison on your own data. [Verification results](verification.md) · [Private pilot](pilot.md)

```sh
python3 -m patchqueue --demo --format metrics-jsonl
```

## Use your first export

From the checkout, try the bundled scanner-neutral example. Replace the file path with your own export when ready.

```sh
python3 start.py local examples/portable.json
```

Open the printed `brief.txt` locally. The example proposes a package update and says **Workload unconfirmed**. If you have a recent inventory, add `--workloads PATH_TO_WORKLOADS.json` to identify a matching deployment. A stale or missing match leaves the workload unconfirmed. This one-shot command writes the brief. For a detailed queue as well, [save and run a setup](connections.md). To trace an action to the vendor advisory, match the brief’s action ID to `queue[].id` in its private `queue.json` and read each matching `evidence[].advisory`. [Inventory format](inputs.md) · [Output fields](outputs.md)

## Find the right guide

| Task | Guide |
|---|---|
| Save a source, team policy or destination | [Saved setups](connections.md), [input formats](inputs.md), [reader roles and APIs](read-only-setup.md) |
| Collect and verify Inspector exports | [Collection and independent counts](collection.md), [multi-account captures](multi-account-captures.md), [fleet rollup](fleet-rollup.md) |
| Match findings to running workloads | [ECS](ecs.md), [Kubernetes](kubernetes.md), [digest maps](digest-map.md), [service flows](service-flows.md) |
| Explain a package or shared layer | [Package updates](package-updates.md), [installed dependencies](installed-dependencies.md), [build provenance](build-provenance.md), [layers](layers.md), [other container evidence](container-evidence.md) |
| Review evidence gaps and unused artifacts | [Scan coverage](scan-coverage.md), [ECR image evidence](ecr-image-evidence.md), [retirement review](retirement.md) |
| Read or export a queue | [Output fields and private handoffs](outputs.md), [run history and suppressions](history.md), [offline CI gate](offline-gate.md), [Python API](api.md) |
| Route work to owners | [Resource tags](resource-tags.md), [ownership routing](ownership-routing.md) |
| Deliver or verify ticket work | [Delivery setup and privacy](ticket-delivery.md), [grouped planning](ticket-planning.md), [grouped apply](group-ticket-apply.md), [remediation proof](ticket-remediation-proof.md) |
| Run repeatedly on private inputs | [Guided pilot](guided-pilot.md), [weekly preview and health](weekly-run.md), [operator runbook](operations.md) |
| Measure decision quality | [Private pilot](pilot.md), [first-reader trial](reader-trial.md), [demo verification](verification.md), [related tools](prior-art.md) |

## Design notes, not setup guides

- [Ownership and operations design](ownership-operations-spec.md): original scope and acceptance criteria.
- [Operator evidence roadmap](operator-evidence-roadmap.md) and [enrichment freshness design](enrichment-freshness.md): implemented boundaries and proposals. Proposed integrations are not shipped features.

Keep detailed queues, configurations and ticket previews private. A ticket is proposed work, not evidence that a fix shipped.
