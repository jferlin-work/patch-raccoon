# Patch Raccoon

Which package should we change, where does it run, and how will we know the fix shipped? Patch Raccoon turns AWS Inspector, Trivy, GCP Artifact Analysis, or [portable JSON](docs/inputs.md) into an owner-verifiable review queue. The ranking engine runs 100% offline on Python 3.11+ with **zero third-party runtime dependencies** and **zero outbound network calls**.

![Patch Raccoon offline evidence planes filtering raw scanner alerts into two verified action cards](docs/assets/triage-hero-layers.webp)

**[Interactive Site, Dataflow Blueprint & Setup Configurator](https://jferlin-work.github.io/patch-raccoon/)** ([offline HTML](docs/index.html)) · **[End-to-End CLI Walkthrough](docs/README.md)** · **[Security & Trust Boundary](SECURITY.md)**

## Try it

```sh
git clone https://github.com/jferlin-work/patch-raccoon.git
cd patch-raccoon
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
patch-raccoon demo
```

Want to try it without installing? From a checkout run `python3 start.py`. On the bundled 27-finding synthetic fixture (where 19 dormant `CRITICAL` archive findings compete with 2 actively exploited `web-prod` exposures), `patch-raccoon demo` surfaces the real urgent decisions immediately—including a no-fix KEV library buried at **#24** in a raw severity sort:

```text
Work to review: changes | distinct scanner findings
  Observed image patches: 4 | 4
  Host patches: 2 | 3
  No-fix mitigations: 2 | 1
  Unknown-workload image patches: 20 | 20
...
Act now (P0) | demo-lib (reported 1.2.3)
  Next step: Review the update to 1.2.4.
  Where: web-prod (us-east-1 / web@sha256:aaaaaaaaaaaa) [deployment observed]
  Verify: Find the build that supplies this copy and rescan its replacement platform digest.
  Verify: After rollout, verify the replacement digest in the workload's runtime inventory.
  Action ID: d4e0c171dc05e71acf09

Act now (P0) | no-patch-lib (reported 1.2.3)
  Next step: Check whether temporary protection is available.
  Advisory: CVE-2099-9000023
  Where: web-prod (us-east-1 / web@sha256:aaaaaaaaaaaa) [deployment observed]
  Action ID: a9f7a75d6a7f73ef1836
```

The demo needs no account and makes no cloud or tracker calls. For air-gapped environments without build tools online, see the [offline wheel build](docs/inputs.md#build-and-install-locally).

<a id="set-up-once-run-again"></a>

## Understand a result

A scanner finding is not a deployment. A deployed image is not proof that a package ran. A missing match is not permission to retire an image.

```mermaid
flowchart LR
    subgraph Inputs["1. Local Snapshots (Regular Files Only)"]
        S["Inspector / Trivy / GCP / Portable JSON"]
        W["ECS & K8s Runtime Digests + OCI Map"]
        T["Local CISA KEV & Daily FIRST EPSS"]
        L["SLSA Base Lineage & Package Graphs"]
    end

    subgraph Engine["2. Offline Ranking Engine (patchqueue · 0 Network · 0 Deps)"]
        J["Exact Account, Region & Digest Join"]
        E["5 Package Evidence Tiers & Conflict Holds"]
        G["Grouped Actions: PATCH · MITIGATE · VERIFY_FIX"]
        J --> E --> G
    end

    subgraph Outputs["3. Owner-Only (0600) Outputs & Gated Handoffs"]
        B["First-View Brief & Queue JSON v3"]
        H["Scoped Team Markdown & Spreadsheet CSV"]
        M["Allowlisted Aggregate Metrics JSONL"]
        P["Fail-Closed Routing & Approved Ticket Delivery"]
    end

    S --> J
    W --> J
    T --> E
    L --> G
    G --> B
    G --> H
    G --> M
    G --> P
```

## What goes in and what comes out

| Layer | Supported formats & guarantees |
|---|---|
| **Primary findings** *(pick 1+)* | AWS Inspector `ListFindings` JSON or verified page capture directory · Trivy SchemaVersion 2 JSON · GCP Artifact Analysis v1 occurrences (via `patch-raccoon convert gcp`) · Scanner-neutral [`patch-raccoon/v1` JSON](docs/inputs.md#scanner-neutral-json) |
| **Optional local context** | ECS `DescribeTasks` & Kubernetes Pod digest inventories (`convert ecs\|kubernetes`) · Multi-arch OCI `--digest-map` · Local CISA KEV JSON & daily FIRST EPSS (`.csv` / `.csv.gz`) · `npm query` `--package-graph` · SLSA `--base-lineage` · Opt-in local observation history (`observe` / `--observation-history`) · Reviewed AWS resource tags & `--retirement-scope` |
| **Owner-only (`0600`) outputs** | First-view `brief` · Full `json` queue (v3) & `snapshot-json` trend baselines · Team-filtered `markdown`, `csv`, `csv-detail`, and `summary-csv` (`--handoff-owner` / `--handoff-target`) · Privacy-safe allowlisted `metrics-jsonl` · Opt-in offline CI `--gate` |
| **Optional gated workflows** | `connect --init-routing` & `--discover` · Private `route` classification · Fail-closed grouped ticket `plan` (`exit 2` on held urgent `P0`/`P1` routes) · SHA-256-approved `deliver` (`--all-issues`, `--allow-route-assignees`) / `tickets --apply` for **GitHub Issues**, **GitLab**, and **Jira Cloud / Server** backed by a `0600` SQLite ledger |

## CLI at a glance

```text
patch-raccoon demo                  # Run the 27-finding synthetic contrast in-memory
patch-raccoon local FILE            # Turn a local Inspector, Trivy, or portable JSON into a 0600 brief
patch-raccoon rank [options]        # Full offline ranker: 10 output formats, team handoffs, or CI gate
patch-raccoon convert SUBCOMMAND    # Offline converters: ecs | kubernetes | gcp | npm | lineage
patch-raccoon connect / run NAME    # Save a reusable local setup (no credentials stored) and run previews
patch-raccoon observe               # Record exact finding observations into a 0600 local age ledger
patch-raccoon weekly run|check      # Guided weekly preview under one timestamp + independent SHA-256 check
patch-raccoon route / plan / deliver # Classify owner routes offline, draft capped plans, apply with approval
patch-raccoon aws / collect / fleet  # Plan/run read-only AWS CLI v2 capture & multi-account fleet rollup
patch-raccoon tickets                # Preview per-action tickets from a saved run; --apply sends them
```

## Documentation map

| Goal | Guides |
|---|---|
| **Start & read outputs** | [End-to-end CLI walkthrough](docs/README.md) · [Setup & least-privilege readers](docs/setup.md) · [Local input contract & Python API](docs/inputs.md) · [Output formats & reading guide](docs/outputs.md) |
| **Bind runtime & build proof** | [ECS & Kubernetes workload inventory](docs/workload-inventory.md) · [ECR image evidence, OCI index maps & retirement](docs/ecr-image-evidence.md) · [Dependencies, bundled binaries & SLSA base layers](docs/installed-dependencies.md) |
| **Run weekly & across accounts** | [Guided weekly pilot & deadline check](docs/weekly-run.md) · [Verified AWS Inspector collection & fleet rollups](docs/collection.md) · [Coverage, snapshot history & CI gates](docs/history.md) |
| **Route, hand off & evaluate** | [Reviewed AWS tags & owner routing](docs/resource-tags.md) · [Grouped ticket planning](docs/ticket-planning.md) · [Approved ticket delivery](docs/ticket-delivery.md) · [Field pilot runbook](docs/pilot.md) · [First-reader trial protocol](docs/reader-trial.md) |

[Contributing](CONTRIBUTING.md) · [Decision matrix](CONTRIBUTING.md#decision-matrix) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
