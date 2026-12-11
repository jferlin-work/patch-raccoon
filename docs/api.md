# Use Patch Raccoon from Python

Patch Raccoon runs on Python 3.11 or newer and has no runtime dependencies. The distribution and console command are named `patch-raccoon`. Import the library as `patchqueue`.

## Build and install locally

Use a clean checkout of the reviewed revision when building a distributable artifact. Setuptools packages Python modules under `patchqueue/`. Build a wheel with a Python environment that already has pip, setuptools 64 or newer, and wheel. Install the result into an empty virtual environment. Both commands work offline.

```sh
artifacts=$(mktemp -d)
python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir "$artifacts" .
python3 -m venv "$artifacts/venv"
"$artifacts/venv/bin/python" -m pip install --no-index --no-deps "$artifacts"/patch_raccoon-*.whl
(cd "$artifacts" && ./venv/bin/patch-raccoon --demo)
```

## Read a complete export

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
| `max_finding_age_hours` | Positive integer. Adds update and collection freshness diagnostics. |
| `policy` | `Policy(as_of, max_context_age_hours=48, max_runtime_age_hours=48, max_epss_age_days=7, high_epss=0.10, top=20, sla_days=None)`. SLA keys use uppercase severity names and values are nonnegative elapsed-day limits. |

All paths may be strings or path-like objects such as `pathlib.Path`. Generate the capture and comparison with the same scope on every run.

```python
from patchqueue import Capture, diagnose

current = diagnose(Capture("private/current"), previous="private/previous-snapshot.json")
print(current["delta"]["counts"])
```

The [input formats](inputs.md), [page collection recipe](collection.md), [snapshot comparison rules](history.md), and [output schema](outputs.md) describe the evidence behind these fields. For consumers that need allowlisted aggregate metrics, use the CLI's `--format metrics-jsonl`.
