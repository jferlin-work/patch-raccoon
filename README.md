# Patch Raccoon

Which package should we change, where does it run, and how will we know the fix shipped? Patch Raccoon turns Inspector, Trivy or [portable JSON](docs/inputs.md) into a private review queue. It runs locally with Python 3.11+ and no third-party runtime dependencies.

![Patch Raccoon offline evidence planes filtering raw scanner alerts into two verified action cards](docs/assets/triage-hero-layers.webp)

## Try it

```sh
git clone https://github.com/jferlin-work/patch-raccoon.git
cd patch-raccoon
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
patch-raccoon demo
```

The commands above use a POSIX shell. Want to try it without installing? From the checkout run `python3 start.py`. Look for **Act now (P0)**. The same fictional service needs two different responses: review a library update and investigate a second library with no reported fix. The demo needs no account and makes no cloud or ticket calls. If build tools are not installed, pip may fetch them; see the [offline wheel build](docs/inputs.md#build-and-install-locally).

**[Interactive visual site & live triage workbench](https://jferlin-work.github.io/patch-raccoon/)** ([offline HTML](docs/walkthrough.html)) · **[CLI walkthrough: from a scan to an owner handoff](docs/README.md)** · [Skip to your first export](docs/README.md#use-your-first-export)

<a id="set-up-once-run-again"></a>

## Understand a result

A scanner finding is not a deployment. A deployed image is not proof that a package ran. A missing match is not permission to retire an image.

```mermaid
flowchart LR
    subgraph Inputs["1. Local Snapshots (Regular Files Only)"]
        S["Inspector / Trivy / Portable JSON"]
        W["Runtime Inventory & OCI Digest Map"]
        T["Local CISA KEV & Daily EPSS"]
        L["SLSA Base Lineage & Package Graphs"]
    end

    subgraph Engine["2. Offline Ranking Engine (patchqueue · 0 Network · 0 Deps)"]
        J["Exact Asset & Platform Digest Join"]
        E["5 Package Evidence Kinds & Conflict Holds"]
        G["Grouped Actions: PATCH · MITIGATE · VERIFY_FIX"]
        J --> E --> G
    end

    subgraph Outputs["3. Owner-Only (0600) Outputs & Gated Handoffs"]
        B["First-View Brief & Detailed Queue JSON"]
        H["Scoped Owner Markdown & Spreadsheet CSV"]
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

[Set up & least-privilege readers](docs/setup.md) · [Read a result](docs/outputs.md) · [Trace dependencies & base layers](docs/installed-dependencies.md) · [Repeat a private run](docs/weekly-run.md) · [Install the wheel or use Python](docs/inputs.md#build-and-install-locally)

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
