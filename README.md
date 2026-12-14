# Patch Raccoon

Turn vulnerability findings into a private work queue. Each proposed change tells you what to fix or investigate, which workload the evidence supports, and what to verify afterward. Teams can set their own deadlines, preview the work locally and send updates to any combination of GitHub, GitLab and Jira.

## Try it

With Python 3.11 or newer, run the fictional demo from a fresh clone:

```sh
git clone https://github.com/jferlin-work/patch-raccoon.git
cd patch-raccoon
python3 start.py
```

Already have the source? Run just the last command. The demo needs no installation or account. It previews two of 28 proposed changes. On the same public-facing workload, one library has a candidate patch. The other has no reported fix, so the next step is to check the installed copy and the vendor’s temporary protection guidance.

**Why use it?** In this fictional scan, the no-fix finding ranks 24th by severity and scanner score. Deployment and known exploitation put it second in the work queue. With your own export, start with `python3 start.py local PATH_TO_FINDINGS.json` and open the private brief at the printed path. [Walk through the decisions and try your own scan](docs/README.md) · [Reproduce the comparison and read its limits](docs/verification.md)

**Using an installed wheel?** Run `patch-raccoon --demo --top 2` for the same offline demo. Keep a source checkout for `start.py` setup and ticket commands and the optional collectors and converters. [Build and install an offline wheel](docs/api.md#build-and-install-locally)

## Set up once, run again

```sh
python3 start.py connect
```

Choose where the findings come from, any combination of issue trackers, and any severity-based deadlines. Enter a name to save the setup locally. Press Return at the save prompt to see the plan without writing a file. The wizard shows the next command for your choices.

For a first run with the bundled example:

```sh
python3 start.py connect --source file --file examples/portable.json --destination none --save team
python3 start.py run team
```

Open the printed `brief.txt` to see the proposed work. The same private run directory contains `queue.json` with the evidence and stable action IDs. Choosing destinations also produces a detailed private draft and a minimal outbound plan. Keep work local, send it to selected projects, or deliver to all configured trackers. You can schedule the same run command against refreshed inputs. Each successful run gets its own directory.

| What you have | What you can do today |
|---|---|
| An Inspector, Trivy or scanner-neutral JSON file | Read it locally. Optionally add `--workloads FILE` to match findings to a deployment. |
| Amazon Inspector access | Select an SSO profile, one region and one account. Collect explicitly with a fresh independent count, or replay a verified capture offline. |
| GCP Artifact Analysis | Generate a read-only export command for one image digest, then convert the resulting v1 JSON locally before running the queue. |
| GitHub, GitLab and Jira Cloud | Choose any combination, including multiple projects on one tracker. Opt in to creating issues and appending changed observations. Each destination has its own mapping and retry state. |

[Create least-privilege roles, see the APIs, and choose an export format](docs/read-only-setup.md). For optional ownership evidence, [capture reviewed AWS resource tags](docs/resource-tags.md) without changing them.

**Configure once, select delivery per run.** Repeat `--target` to add destinations. Use a plain run to prepare work, `--sync-to PROVIDER:SCOPE` for selected destinations, or `--sync-tickets` for all of them. [Copy the fictional template](examples/setups/team.json) · [Setup, permissions and retry examples](docs/ticket-delivery.md)

**Set your team's SLA.** During setup, enter the severities you track and your own day limits, or leave them blank. The clock starts when the scanner first observed the finding. Unknown ages stay visible. Limits affect overdue reporting and leave priority and action IDs intact. Automations can use `--sla SEVERITY=DAYS,...` or a reusable `--policy FILE`. [Connection setup and policy examples](docs/connections.md)

For ECS, the private brief summarizes matching workloads. Use private JSON to see every task-definition revision observed on the affected image. [Read an ECS rollout](docs/ecs.md#which-task-definition-should-i-check) · [Which additional evidence helps](docs/container-evidence.md)

If your build system records the final-stage base and verifies build attestations, Patch Raccoon can identify which base recipe owns an inherited package layer. Supply the resulting private map with `connect --base-lineage FILE`. [Build evidence and setup](docs/build-provenance.md)

**Which dependency do I change?** For Inspector, add a graph from the exact image build to trace an installed copy back to the project. [Try the offline two-copy example](docs/installed-dependencies.md). The private brief can trace a vulnerable library to the direct dependency in your project when a Trivy report includes that relationship. If a scanner lists several possible fixed versions, the brief shows them beside the advisory so you can check which applies to your release. Try `python3 start.py local examples/trivy-dependencies.json`. [Work through the example or find the next step for an Inspector package](docs/package-updates.md)

## Understand a result

The brief puts urgent changes first. The [impact summary](docs/outputs.md#what-is-affected-and-which-patches-cover-the-most) shows affected repositories or hosts and the largest grouped patch candidates. It uses observed workloads first. If none support a grouped patch, it shows platform-inferred candidates separately and asks you to verify the running digest. The summary is also at the top of private Markdown handoffs and available as a separate CSV. These counts describe the supplied evidence, not fixes already shipped.

- **Act now or next** reflects evidence such as known exploitation and a confirmed high-impact workload. Catalog evidence describes exploitation in the wild. A local attack requires separate incident evidence. A scanner's severity alone can warrant review.
- **Review** explains what evidence is missing or why a severe finding needs investigation. A dependency named in a manifest and one observed installed can require different next steps.
- A running image establishes deployment evidence. It does not prove a particular package executed. A proposed patch, mitigation or base rebuild still needs verification.

To see why a specific workload is in the queue, try `python3 -m patchqueue --demo --top 2 --format text`. Each action names its confirmed workload or identifies the deployment evidence still needed. Use the [output guide](docs/outputs.md) to read the developer evidence and the [service guide](docs/service-flows.md) for ECR, ECS, EC2 and unsupported findings. For custom pipelines, the [Python API](docs/api.md) and `python3 -m patchqueue --help` expose the native inputs, formats and aggregate-only metrics. The [private pilot protocol](docs/pilot.md) measures whether the tool improves real decisions. Production benefit remains unverified.

Keep reports, previews and configurations on private storage. The [operator runbook](docs/operations.md) covers scheduling and human handoff. [Security policy](SECURITY.md) · [MIT license](LICENSE) · [Prior art](docs/prior-art.md)
