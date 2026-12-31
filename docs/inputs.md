# Local input contract

[Workloads](#workloads) · [Threat feeds](#threat-and-scan-evidence) · [Trivy](#trivy-json) · [Portable JSON](#scanner-neutral-json) · [Limits](#processing-limits) · [Python API](#python-api)

Use JSON files in AWS CLI `inspector2 list-findings` and `inspector2 list-coverage` output shape, as documented by the [Inspector v2 API](https://docs.aws.amazon.com/inspector/v2/APIReference/API_ListFindings.html). Chunking across accounts or regions is supported through repeated flags. Don't pass a filtered file as if it represented a complete account inventory.

Repeated Inspector finding identifiers must agree on account, region and resource identity across all rows before selecting the latest status. A conflicting identity rejects the input regardless of file order.

## Workloads

```json
{
  "workloads": [
    {
      "account": "111111111111",
      "region": "us-east-1",
      "resource_type": "AWS_EC2_INSTANCE",
      "resource_id": "i-00000000000000001",
      "workload": "payments-api-a",
      "owner": "payments",
      "change_target": "payments/amazon-linux-2023/prod",
      "observed_at": "2026-12-09T19:00:00Z",
      "deployed": true,
      "environment": "prod",
      "exposure": "public",
      "criticality": "crown_jewel",
      "privileged": false
    }
  ]
}
```

| Field | Mapping and interpretation |
|---|---|
| `account`, `region`, `resource_type`, `resource_id` | Match the scanner resource, not the data collector's account. On EC2, use the instance ID as reported by Inspector. On ECR use `repository-name@sha256:<64 hex characters>`, without the registry hostname. Use the repository's account and region as reported by Inspector. |
| `observed_running_tasks` | Optional positive integer for `deployment_source=ecs_describe_tasks`. Counts distinct running tasks observed for this workload, container and scoped digest at `observed_at`. Omission leaves the count unknown. [Private ECS inventory](workload-inventory.md#convert-existing-describetasks-exports-offline) |
| `task_definition_counts` | Optional object for counted ECS observations. Keys are task-definition family:revision and values are positive integers. Their sum may be smaller than the running-task total when definitions were missing. |
| `workload` | Unique within one scanner asset. An ECR image may map to several workloads; keep a separate row for each. |
| `owner`, `change_target` | Optional. Only set a common change target if all its assets can be addressed by the same owner-controlled patch or rollout. An omitted change target restricts grouping to the asset and workload. |
| `observed_at` | Required. Record when these facts were checked, with time zone. One timestamp represents the whole row; do not stamp stale attributes with the extraction time. |
| `deployed`, `privileged` | Boolean or null. An omission means unknown. Source deployment from runtime inventory. |
| `environment` | `prod`, `nonprod`, or `unknown`. |
| `exposure` | `public`, `private`, or `unknown`. Confirm via ingress and network configuration. A public IP or a Dockerfile is not enough. |
| `criticality` | `crown_jewel`, `standard`, or `unknown`. Use an approved service registry or owner review. |

For ECR multi-architecture images, use the optional [offline digest map](ecr-image-evidence.md#multi-platform-digest-map) to resolve an index or a deployment-time tag to a platform manifest. Supply the ECR registry account for cross-account pulls. If the Inspector finding doesn't expose both repository and digest, the finding is retained with an unmapped-identity reason.

For Inspector OS packages, grouping across assets requires matching package architecture. A recognized language package manager can group observations without architecture when the package path identifies the same manifest or binary. A path change, different owner or different rollout target requires separate actions. Absent a [conflicting version claim](outputs.md#conflicting-fix-reports), explicit no-fix spellings such as `NotAvailable`, `NOT_AVAILABLE` and `not available` produce MITIGATE with a null fix. A missing candidate version on its own can produce VERIFY_FIX. A PARTIAL finding may yield different actions for its individual packages.

Inspector exports may label a Python package `PYTHON`. A recognized manifest such as `requirements.txt` identifies a declaration. Installed evidence requires distribution metadata under `site-packages` or `dist-packages` that matches both the package name and reported version. For the `GO` label, only a file named `go.mod` or `go.sum` identifies a module declaration. An executable-looking path with `GO`, `GENERIC` or an unfamiliar manager stays unknown. None of these labels alone establishes an installation or a shared change target.

Package URLs and paths with parent-directory traversal stay visible as reported. They cannot identify a file for grouping a language or generic package change across assets. The original spelling of a usable file path remains part of the action identity.

## Threat and scan evidence

The age clock starts at Inspector's [`firstObservedAt`](https://docs.aws.amazon.com/inspector/v2/APIReference/API_Finding.html). A scanner-neutral exporter can provide a finding-level `first_observed_at` timestamp with an offset or epoch seconds. Use the time that scanner first observed the finding on the asset. A Trivy report creation time, advisory publication date or latest scan time describes a different event. Inputs without first-observation evidence have unknown age.

For exact-identity Trivy or GCP findings that lack a scanner `first_observed_at`, you can explicitly record local observations with `patch-raccoon observe --findings FILE --history private/history.json --scope NAME --as-of TIMESTAMP` (schema `patch-raccoon/observation-history/v1`, owner-only `0600` file, monotonic `--as-of`, never using GCP `createTime`, Trivy dates, or advisory dates). Owner-only mode (`0600`), UID, and `flock` write-lock enforcement apply on POSIX; on Windows, rely on equivalent restrictive directory and file ACLs. Pass `--observation-history` and `--observation-scope` together to `rank` (or `observation_history` and `observation_scope` to `diagnose()`) for read-only evaluation. Native scanner `first_observed_at` always takes strict precedence (including future timestamps, which remain unknown). Unbound reports and findings with unknown advisory, package name, or version are skipped and remain unknown. Disappearing from a partial capture never infers closure, and changing image digest, package version, manager, architecture, path, or CPE resets identity.

- KEV is joined exactly on the finding's primary CVE ID. Vendor and KB identifiers are flagged rather than expanded into guessed CVEs. `dateReleased` is a catalog property, not proof of a recent download; obtain a current file. An inconsistent declared count is rejected.
- Use the official daily EPSS CSV, plain or gzip. The model metadata line must carry a score date to prove freshness. Undated, stale, and future feeds are reported and do not override Inspector's fallback. `--as-of` sets the freshness clock. A historical evaluation also needs historical input snapshots; the flag does not rewind the inputs.
- `list-coverage` reports scan rows. Several rows can describe one asset across scan types or repeated exports. There is no fleet denominator or proof of complete scan coverage. An absent finding or stale scan cannot establish successful remediation.
- Our evidence model distinguishes a reported package fix version from the actual availability of the fixed build in your estate. Validate package source, architecture, deployment, and scan after a change. No automatic reopen, closure, or suppression is implemented.

## Trivy JSON

Pass the local JSON result of a Trivy v2 report, such as the output of `trivy image --scanners vuln --format json`. Patch Raccoon does not invoke Trivy or fetch its database. It imports vulnerability rows only. Descriptions, secret matches, OCI image environment variables, and misconfiguration messages are not added to the queue. A report with no vulnerability rows does **not** certify coverage.

For an inventory join, Trivy's reported artifact name must be a full repository reference with a `sha256` digest, and the exact reference must also be in `Metadata.RepoDigests`. A tagged image, a local archive/image config hash, or a filename isn't a production identity. When an exact join is unavailable, findings remain visible with an unbound identity. Confirm you use the scanned **platform manifest** digest in inventory rather than an OCI index or another platform's digest. Native `os-pkgs` results omit `path` unless `PkgPath` is present rather than recording Trivy's image/OS display banner, so matching OS package fixes with a reported architecture can share an owner-assigned `change_target` across images. File and repository scans do not automatically bind to live workloads.

Trivy and scanner-neutral findings keep placeholder manager and architecture values such as `unknown` or `N/A` in private evidence. Where grouping requires those fields, placeholders keep each asset's patch separate even when the owner and change target match. Trivy preserves spaces in `PkgPath` and in a `Target` used as a path. An empty `PkgPath` still allows the target fallback for language results. Distinct paths can now produce separate finding references and action IDs. Reconcile previously grouped tickets before switching to the new IDs.

## Scanner-neutral JSON

Use this contract to write a small exporter for another scanner. One row describes one package finding on one asset. Repeat the same adapter-provided `id` for duplicates only, and send one active snapshot per source. Conflicting records for the same key in one run fail instead of choosing one arbitrarily.

```json
{
  "format": "patch-raccoon/v1",
  "source": "sample-adapter",
  "findings": [{
    "id": "stable-source-finding-id",
    "asset": {
      "resource_type": "APPLICATION",
      "resource_id": "team-a/example-api"
    },
    "advisory": "CVE-2099-9000020",
    "severity": "HIGH",
    "package": {
      "name": "example-lib",
      "reported_version": "1.2.3",
      "evidence_kind": "declared_manifest",
      "fixed_version": "1.2.4",
      "manager": "pypi",
      "arch": "amd64",
      "path": "requirements.txt"
    }
  }]
}
```

For `google-artifact-analysis`, keep the reported `packageType` in `manager` and preserve exact paths. The converter records `affected_cpe`, `fixed_cpe` and `fixed_package` when supplied, joins package-level `architecture` from paired `kind: "PACKAGE"` occurrences for the same digest when coordinates match unambiguously (never inferring from tags or image platform hints), and preserves path-bound `fileLocation[].layerDetails` (`index`, `diff_id`, `chain_id`, `command`, and `base_images`) under `package.layer_details` (plus `layer_details_incomplete: true` when the same path also appears without layer metadata). Uncompressed `diff_id`, `chain_id`, OCI distribution layer digests, package paths, and `base_images` hints are distinct concepts and are never conflated. A denied same-package, same-platform version is evidence (`disputed_version`), not an upgrade. See [conflicting fix reports](outputs.md#conflicting-fix-reports).

- `source` is an ASCII adapter name with letters, numbers or hyphens. `inspector` and `trivy` are reserved. Use stable finding IDs, not credentials or personal identifiers.
- Use `APPLICATION`, `HOST`, `CONTAINER_IMAGE`, or `FILESYSTEM` with an inventory ID you can verify. Qualify non-AWS IDs by your own tenant/environment where needed. `CONTAINER_IMAGE` requires a repository plus digest, not a tag. The same `asset` shape is used for matching the flat workload rows above. Omit `account` and `region` on portable asset types. An adapter that intentionally emits an Inspector asset type must include both.
- `severity` is one of `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`, `UNTRIAGED`. Optional `cves` lists verified equivalent CVE identifiers when the primary advisory is not a CVE. Do not infer equivalence from a link or advisory description.
- Each package needs `name` and `reported_version`. Older exporters can send `installed_version` as an alias. If both fields are present, their values must agree. Specify `evidence_kind` when your source establishes how it found the version. Omission gives `unknown`, including for older exporters. See the five [evidence kinds](outputs.md#package-evidence). A single reported `fixed_version` is a candidate to verify and deploy. Comma-delimited alternatives do not identify one safe fix. Leave it out when unknown. To group across verified change targets, supply the package manager and architecture. Include a lockfile path where it represents a separate change. A portable adapter can explicitly set `manager: "generic"` and supply a concrete package path for an architecture-independent component. This groups only within that adapter’s namespace. Unknown Inspector package managers remain local.

For an Artifact Analysis v1 export, use the [offline GCP converter](setup.md#gcp-project-scoped-artifact-analysis-export). When `google-artifact-analysis` reports unknown package evidence, the ranker checks labels such as `PYTHON`, `GO` and `MAVEN` against matching manifest paths such as `requirements.txt`, `go.mod` and `pom.xml`. A match adds `manifest_provenance_unknown` and preserves the original label and unknown evidence. Confirm the installed copy before treating a live image as evidence for higher priority. A matching KEV entry still warrants P1.

For a new scanner format, start with the portable contract above rather than renaming an unrelated file to JSON.

For optional ECR push/pull ages, lifecycle receipts and protected-tag evidence, see [ECR image observations](ecr-image-evidence.md).

## Processing limits

The `workload`, `owner` and `change_target` labels each accept up to 1,024 UTF-8 bytes after trimming. JSON reports, including their final newline, must fit within 128 MiB. The renderer checks the serialized size before writing to stdout or replacing an output file.

Use local regular files, not URLs or FIFOs. Each JSON file is limited to 64 MiB. Daily EPSS CSV accepts plain or gzip input and limits expanded text and line size. For native Inspector pages, use the [capture manifest and collector](collection.md) and `--findings-dir`.

Inventory accepts up to 200,000 workloads. A digest map accepts up to 200,000 image records (including duplicate, future and empty records) and 150,000 manifest entries, including skipped entries. When resolving an index requires scanning its children, each lookup charges the full child count against a shared limit of 200,000 references before candidate allocation.

The ranker checks two expansions before building the corresponding rows:

- **Inspector:** each active package finding can produce up to 4,096 pairs of supported resources and vulnerable packages. Two supported resources and three packages cost six pairs. The total limit is 150,000 pairs across all files or verified pages in a run, after latest-finding selection and exclusions.
- **Evidence:** across all scanners, up to 200,000 rows and 1,000,000 copied ECS task-definition entries per run. Each package observation contributes one row per matching workload, including stale observations, or one row if unmatched. Two observations matching three workloads cost six rows.

Limits are inclusive. They bound row counts, not total memory. Exceeding a limit raises `InputError` in Python. The CLI exits 2 without emitting a report or replacing an existing output file. A smaller `--top` only changes presentation. Collect narrower, complete scopes with matching counts and inventories. Do not drop pages, alter findings or treat a subset as a full snapshot. If one finding alone exceeds the limit, this version cannot rank it.

Empty or filtered snapshots do not prove that new findings stopped or old ones were fixed.

## Python API

Patch Raccoon runs on Python 3.11 or newer and has no runtime dependencies. The distribution and console command are named `patch-raccoon`. Import the library as `patchqueue`.

### Build and install locally

Use a clean checkout of the reviewed revision when building a distributable artifact. Setuptools packages Python modules under `patchqueue/`. Build a wheel with a Python environment that already has pip, setuptools 64 or newer, and wheel. Install the result into an empty virtual environment. Both commands work offline.

```sh
artifacts=$(mktemp -d)
python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir "$artifacts" .
python3 -m venv "$artifacts/venv"
"$artifacts/venv/bin/python" -m pip install --no-index --no-deps "$artifacts"/patch_raccoon-*.whl
(cd "$artifacts" && ./venv/bin/patch-raccoon --demo)
```

### Read a complete export

`diagnose` accepts local file paths and returns a private dictionary with the same content as the CLI's JSON report. Its return value and input errors may include identifiers and file paths. Keep both inside the processing environment. The example prints two counts.

```python
from datetime import datetime, timezone
from pathlib import Path
from patchqueue import Policy, diagnose

private = Path("private")
report = diagnose(
    private / "findings.json",
    policy=Policy(datetime.now(timezone.utc), sla_days={"CRITICAL": 15, "HIGH": 30}),
    max_finding_age_hours=48,
)
print(len(report["queue"]), report["finding_age"]["sla"]["overdue_findings"])
```

For reproducible results, provide a fixed, timezone-aware `Policy.as_of` and reuse the same local snapshots. Omitting `policy` uses the current UTC time. A validation or read failure raises `patchqueue.InputError`. No partial result is returned.

| Argument | Accepted input |
| --- | --- |
| `findings` | One local path, a nonempty ordered sequence of local paths, or `Capture(directory)` for a verified Inspector page capture. Complete Inspector, Trivy, and portable files can be used together. |
| `expect_total` | Optional independent, nonnegative count of distinct Inspector finding identifiers before filtering. Use Inspector inputs only. A capture manifest may also supply this count. |
| `workloads`, `kev`, `epss` | Local inventory JSON, CISA KEV JSON, and FIRST daily EPSS CSV or gzip. |
| `coverage` | One complete coverage JSON path or an ordered sequence of paths. |
| `digest_map`, `base_lineage` | Local manifest map and reviewed base-image bindings. A digest map requires `workloads`. |
| `package_graph` | Optional private image and dependency graph receipt file beside its content-addressed blobs. [Input contract](installed-dependencies.md) |
| `retirement_scope` | Explicit reviewed image scope bound to the supplied workload file and any digest map by SHA-256. Results appear under `retirement_review`. |
| `ecr_image_evidence` | Optional private ECR metadata JSON (`patch-raccoon/ecr-image-evidence/v1`). Results appear under `ecr_image_evidence`. [Input contract](ecr-image-evidence.md) |
| `previous` | Prior private queue or compact snapshot. Requires comparable Inspector captures with verified counts and explicit account filters. |
| `expected_finding_drop` | Optional nonnegative integer rollout expectation. Requires a verified `Capture` that includes `ACTIVE` findings and `previous`. |
| `suppression_review` | Optional reviewed Inspector suppression sidecar JSON (`patch-raccoon/suppression-review/v1`). Results appear under `suppression_review`. |
| `observation_history`, `observation_scope` | Optional read-only local observation ledger JSON (`patch-raccoon/observation-history/v1`) and its pinned scope label; pass both together. |
| `max_finding_age_hours` | Positive integer. Adds update and collection freshness diagnostics. |
| `policy` | `Policy(as_of, max_context_age_hours=48, max_runtime_age_hours=48, max_epss_age_days=7, high_epss=0.10, top=20, sla_days=None)`. SLA keys use uppercase severity names and values are nonnegative elapsed-day limits. |

All paths may be strings or path-like objects such as `pathlib.Path`. Generate the capture and comparison with the same scope on every run.

```python
from patchqueue import Capture, diagnose

current = diagnose(Capture("private/current"), previous="private/previous-snapshot.json")
print(current["delta"]["counts"])
```

The [input formats](inputs.md), [page collection recipe](collection.md), [snapshot comparison rules](history.md), and [output schema](outputs.md) describe the evidence behind these fields. For consumers that need allowlisted aggregate metrics, use the CLI's `--format metrics-jsonl`.
