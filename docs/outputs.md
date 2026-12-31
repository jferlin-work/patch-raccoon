# Output contracts

[Brief](#first-view) · [Work and impact](#what-is-affected-and-which-patches-cover-the-most) · [JSON](#detailed-json-schema-version-3) · [Actions](#action-and-verification) · [Runtime](#what-runtime-evidence-proves) · [Gaps](#review-gaps-and-exclusions) · [SLA](#finding-age-and-sla) · [Packages](#package-evidence) · [Handoffs](#private-markdown-and-csv-handoffs) · [Metrics](#aggregate-only-json-lines)

The CLI writes to stdout by default. `--output PATH` atomically replaces a local file after a successful write. On POSIX the new file is owner-readable and owner-writable, not world-readable. It does not append or transmit anything.

Use real directories for queue and observation history outputs. On POSIX the directory chain must be controlled by the operator or root. Shared writable parents must have the sticky bit. The macOS system aliases for `/tmp` and `/var` are supported.

The ranker's private command-line diagnostics escape control and non-ASCII characters and shorten long messages, retaining the start and end. They can still contain paths or finding identifiers. Keep stderr private. Gate and metrics input failures emit generic messages; Python exceptions retain the underlying details.

**What `--top` controls:** It caps brief cards and developer-text action rows and sets the size of the severity-first comparison. It does not rerank or truncate the private JSON or action handoffs. The impact summary uses the full ranked queue.

## First view

Start with the [walkthrough](README.md). Request `--format brief --output PATH` for a real file; the default report is private JSON. Use the advisory ID to check the installed release with its vendor. IDs distinguish separate advisories on the same copy, including cases with multiple candidate versions.

**Order.** Act now (P0), Next (P1), Review (P2) and Plan (P3) express urgency, not deadlines. P0 and P1 come first, including urgent hosts. Check the counts and up to three sample IDs beyond `--top` against the full queue. Without inventory, remaining cards follow queue order with EC2 hosts separate. Supplying `--workloads`, even an empty list of rows, orders P2/P3 before the cutoff as follows:

1. Observed deployments and other non-image work.
2. EC2 host or AMI changes, not container rebuilds.
3. Platform-inferred images. Verify the running digest.
4. Images without confirmed workloads. Missing, stale, future, inactive and unknown observations are distinct.

A card follows its strongest match. Section counts include hidden work. This order affects only display, never policy, gates, tickets or JSON.

**Why fewer cards than actions?** See [no-fix checks](#unavailable-fixes-and-repeated-brief-cards) and these two display rules. Use JSON or CSV for individual targets and IDs.

- **One OS copy, multiple fixes.** Digest, architecture, reported version, path and layer where present, workload scope and history state must agree. The most urgent action sets the heading. Up to eight [reported fixes](https://docs.aws.amazon.com/inspector/v2/APIReference/API_VulnerablePackage.html) show up to three advisory labels each. These are not guaranteed minima. A higher number does not necessarily fix every advisory. Confirm the release stream and rescan. Use JSON for omitted or shortened values.
- **Same patch, unmatched images in one repository.** The card counts images and samples advisories and up to eight IDs. Scanner, account, region, package and versions, path, layer, priority, deployment signals and checks must agree. Compatible Inspector Python labels can match the same installed metadata path. Both architectures may be absent, but known cannot match unknown or different. Conflicting versions, verified routes, inferred workloads, stale observations, ambiguous identity and multi-fix cards prevent this shortcut. Check every build separately.

**Shared checks** count displayed cards, not workloads. Inventory, rebuild, lineage, inferred digest, package execution and kernel checks appear once above the cards when repeated. A unique check stays local. Image kernel headers are not a host-kernel determination and never lower priority.

Cards show distinct findings and assets, up to three workload names and three scope groups. Counts cover all confirmed workloads; inferred children stay separate. Task counts describe the capture time. Verified base builds apply only to the named copy. Human views shorten digests and omit separate account IDs. Numbered labels disambiguate collisions in one view only. Use the action ID to recover full scope in private JSON or CSV. [Try the reader cases](reader-trial.md)

## What is affected and which patches cover the most?

Brief and text use the whole ranked queue. Private Markdown and `summary-csv` first apply `--handoff-owner` or `--handoff-target` when given. Empty selections omit Markdown tables and leave CSV headers only. Keep the summary separate from action exports:

```sh
umask 077
mkdir -p private
patch-raccoon rank --findings examples/inspector.json --workloads examples/workloads.json \
  --as-of "$(cat examples/as-of.txt)" --kev examples/kev.json --format summary-csv --output private/summary.csv
```

| Summary CSV row | How to read it |
|---|---|
| `work` | One per nonempty `work_category`. Each proposed change counts once in `actions`. `distinct_findings` can overlap across categories; a mixed group is not wholly observed. |
| `work_closing` | Reviewed retirement candidates (blank without scope) and potential exception reviews for undisputed no-fix mitigations, not approved exceptions. |
| `scope` | Distinct assets and finding references by kind, account, region and repository for images, by account and region for EC2, or by kind for portable hosts, applications and filesystems. Unbound reports have unknown asset count. Human views show up to five groups by known-exploited, Critical, total findings and stable scope fields; CSV includes all. |
| `observed_patch` | Top five existing PATCH groups by distinct findings, then assets and action ID. Require at least two findings **or** two assets after selecting observed deployments. |
| `platform_inferred_patch` | Fallback only if no observed group qualifies. Same test on fresh, active platform inferences; observed column blank. Does not change the gate or create shared targets. |

Never sum across row types. Findings per change divides distinct ranked findings by all proposed changes (undefined with none), **not** time saved. The largest qualifying group points to a candidate, not verified removals. Use its action ID, not its one-based position.

Within a group count a workload name once per account and region, not once per task or rolling digest. Observed beats inferred. Missing inventory is unknown. An unmatched bound image requires supplied inventory and no matching row; unresolved index children, stale or future matches and unbound assets are not negative evidence. Refresh unknown inventory. For unmatched images check [reviewed scope and fresh digest evidence](ecr-image-evidence.md#retirement-review), never delete on this basis.

Critical is scanner-rated; untriaged is separate. Known-exploited counts catalog matches, not local attacks. No catalog or checkable CVE leaves the count unknown (`?` or blank). Partial results include `kev_unknown`. These are input counts, not fleet coverage.

## Detailed JSON (schema version 3)

The default `--format json` is for a **private** consumer. It includes policy, scanner and threat-feed availability, diagnostics, a severity baseline, and the ordered `queue`.

| Field | Consumer use |
|---|---|
| `queue[].id` | Correlate the same proposed change across runs. Within a single policy version and rollout scope, adding a matching CVE isn't a new issue. Changing the scope, package/version, or action can produce a new ID. Do not treat it as a permanent asset, CVE, or global issue ID. |
| `queue[].priority` and `action` | Route a human review. Actions are `PATCH`, `MITIGATE`, and `VERIFY_FIX`. They are not instructions to execute changes. |
| `queue[].owner`, `change_target`, `fixed_version` | Identify the reported owner, inventory-supplied change target, and candidate package version. Unknown values remain null. |
| `queue[].evidence[]` | Private source references, source type, advisory, package, asset, workload, context, threat signals, and reason codes. Avoid copying these rows verbatim into other systems. |
| `baseline.top_refs` | Ordered source finding references in the severity comparison. The older `top_arns` remains for AWS entries only. |

Private evidence can include `package_context.dependency` (Trivy target, package, immediate parents and reachable direct dependencies) or `package_context.os_support` (a reported end-of-support flag for the sole matching OS result). Parent versions are observed versions. The nearest explicitly direct dependencies on each reported path are listed under `direct_introducers`. A lookup that exceeds 256 edges sets `search_limited` and omits the unfinished list. Ambiguous IDs and contradictory duplicate reports withhold attribution. These fields inform the private brief. The metrics and outbound ticket plan retain their existing fields. [Package update guide](installed-dependencies.md)

The portable `finding_ref` is a namespaced stable hash. Inspector still uses its original ARN. Different scanners can report the same underlying problem under different references.

For a supplied Inspector build graph, `package_context.build_graph_match` is `exact_installed_copy` or `unconfirmed` on eligible observations. A match adds its private graph digest and the dependency explanation for that copy. [Evidence contract](installed-dependencies.md)

For any supported scanner, `package_context.reported_fix_versions` preserves distinct version-like entries from a comma-separated fix field. The private brief identifies the advisory and package path when available. The list is sorted for stable replay. Its order has no preference or version meaning. For a list, the selected `fixed_version` stays null. When Inspector also says `fixAvailable=NO`, the same private observation records `scanner_also_reports_no_fix` and the brief shows both claims. An explicit denial still disputes a separate concrete target for the same identified package copy and advisory. Malformed lists, explicit wildcards or comparators, and lists longer than 16 entries supply no choices. The parser does not evaluate ecosystem-specific version syntax or ranges. Replays that disagree on optional context retain only fields in agreement.

For `google-artifact-analysis`, private evidence can include `package_context.gcp_layer_details` (a canonically ordered list of path-bound `index`, `diff_id`, `chain_id`, `command`, and `base_images` entries reported in `fileLocation[].layerDetails`) and `package_context.gcp_layer_details_incomplete: true` when an unattributed observation shared that exact path. These fields are investigation provenance only: an uncompressed `diff_id` or `chain_id` is not a distribution layer digest, `base_images` hints do not verify build lineage or shared build ownership, and layer presence never proves package execution, rollout, or closure. Ranking, urgency, action IDs, fix claims, owner routing, `base_layers` rebuild recommendations, and `metrics-jsonl` are unchanged.

## Action and verification

Priority tells you how soon to investigate. Read the action and its `verification_steps` to decide what to check.

| Action | What to verify |
|---|---|
| `PATCH` | The scanner names a candidate fixed version. Check the affected copy and, after an approved change, verify the version on the host or in the replacement artifact. For an image rollout, check which digest the intended workload actually runs. |
| `MITIGATE` | Read whether the scanner explicitly reports a fix as unavailable or supplies no confirmed version. Check the installed copy against the vendor advisory for that release. If the vendor documents a temporary protection and your team approves and applies it, verify its effective setting or behavior on the affected workload. Otherwise, leave protection unverified. |
| `VERIFY_FIX` | Check the installed copy and consult the advisory for that release. Schedule a patch only when you can identify an applicable fixed version. |

Both no-fix actions have a null `fixed_version`. Mixed unavailable and unknown groups describe both. Developer text includes evidence kind, version, scoped reasons, steps and action ID up to `--top`. Private JSON, Markdown and CSV retain steps beyond the display limit.

### Conflicting fix reports

When one observation names a fixed version and another explicitly reports no fix for the same package copy and advisory, the queue returns `VERIFY_FIX` with a null `fixed_version`. A single Inspector finding can also disagree with itself when `fixAvailable=NO` accompanies a concrete package fix. Check the installed release and both claims against the vendor advisory. A P0 conflict still needs attention now.

In private JSON, each member of that decision retains its `finding_ref`, priority and the reason `conflicting_fix_reports`. Its `fix_observation` records the scanner’s `reported_fixed_version` and whether it explicitly `reported_unavailable`. A member with null and false supplied neither claim. The group takes its highest member urgency. A disputed version cannot supply a package or base rebuild recommendation.

Cross-record matching requires the same scanner, exact scoped asset, advisory, package name, reported version and usable path. Architecture, epoch, release and evidence kind must also agree. The manager must match unless Inspector identifies the same copy under compatible labels. A `PYTHON` observation can match a recognized Python manager at the same manifest or matching distribution metadata. A `GO` observation can match `GOMOD` or `GOBINARY` at the same module manifest. The original manager remains in each private evidence row.

A layer hash records build provenance. A missing layer hash on one finding does not erase a disagreement at an identified package path. OS packages need a known architecture. Recognized language managers can identify a copy by path when both omit architecture. An unverified asset or package copy cannot corroborate another finding. An internally inconsistent finding with `fix_scope_unverified` stays tied to its own reference. An omitted version or multiple candidate releases alone do not establish an availability conflict.

For GCP Artifact Analysis, check the affected platform (`affected_cpe`) and any reported destination (`package_context.fixed_cpe` and `package_context.fixed_package`) in private JSON. A different platform or package cannot supply a direct version upgrade. The converter preserves a concrete but explicitly denied target as `disputed_version` alongside the no-fix marker. Review the two claims in `fix_observation`.

If GCP reports opposing claims on the same image, advisory, package and version, the queue compares the available package type, architecture, CPE and path. When comparing opposing GCP claims, case differences within `PYTHON`, `GO`, `MAVEN` or `PYPI` do not separate copies. These four labels remain distinct from one another and from labels such as `PIP`. Evidence retains the original spelling. Other package types are case-sensitive. Different known values keep the decisions independent. Missing details can leave both claims plausible. Missing version labels such as `unknown`, `UNKNOWN` and `N/A` overlap one another, not concrete versions. They cannot establish an exact copy. In that case each gets its own `VERIFY_FIX` action with `fix_scope_unverified`. `VULNERABILITY` occurrences alone carry no package architecture; include paired `PACKAGE` occurrences for the same image digest so unambiguous matching package architecture can be recorded (image platform hints are never inferred). Only matching, complete evidence can combine the claims into one verification or share a cross-image `PATCH` target. Reconvert old exports to recover platform details. The affected CPE and resolved architecture distinguish action IDs, so reconcile old ticket mappings before syncing.

## Remediation surface

Each private evidence row identifies the artifact or host to investigate in `remediation_surface`. The row’s `remediation_evidence.basis` records how the scanner identified it. Use the action and package evidence to decide whether to patch, mitigate, or verify a candidate fix. A surface alone never changes priority.

| Surface | Operator check |
|---|---|
| `ecr_image_build` | Trace the package to the build input for the affected image. Verify the replacement image digest after rebuilding. When the basis is `inspector_image_without_digest_binding`, resolve the repository and digest before attributing any rollout. |
| `ec2_instance_package` | Check the package on the instance. Where available, the private `ec2_launch_ami` field identifies its launch image. Compare the image package inventory or build recipe with the instance before choosing an AMI change or an in-place patch. |
| `container_image_build` | Check the package in the identified container image and inspect its build inputs. |
| `host_package`, `application_dependency`, `filesystem_artifact` | Check the reported host, application dependency, or scanned filesystem respectively. A filesystem scan needs a separate link to the deployed artifact. |
| `verify_artifact_source` | The scanner report lacks a bound asset identity. Identify the specific artifact before routing a change. |

Contradictory Inspector account, region or parsed native resource identifiers withhold inventory and runtime confirmation. An EC2 row with a conflicting scope uses `verify_artifact_source`. Detailed output retains the scanner's raw reachability and usage fields for investigation.

### What runtime evidence proves

- A matched ECS row counts distinct running tasks per workload, container and scoped digest at `context_observed_at`. Read `observed_running_tasks` and `task_definition_counts` once even across repeated findings. Stale or future counts are not current; absence is unknown. `ecs_capture.counts.tasks_observed=0` means no described tasks in that capture. Verify the listing. Single-workload cards sample revisions; inspect private JSON for all. Neither replica nor revision counts change ranking, metrics or tickets.
- Only fresh, positive, directly observed [ECS inventory](workload-inventory.md#interpret-ecs-evidence) can set `remediation_evidence.rollout_observation` to `ecs_running_image_digest`. Match account, region, registry repository and platform digest. Check the replacement digest on every intended task. For [Kubernetes](workload-inventory.md#interpret-kubernetes-evidence), verify each running container, including sidecars, rather than trusting a PodSpec tag. An index or platform hint is not an observed child.
- ECR reachability describes paths relative to Dockerfile instructions. Positive `inUseCount` and fresh `lastInUseAt` indicate image use, not package execution. Initial data can lag 36 hours and then refresh daily. Missing dates, especially for multi-architecture images, cannot establish inactivity. [AWS runtime semantics](https://docs.aws.amazon.com/inspector/latest/user/findings-understanding-runtime-reachability.html) · [ECR usage](https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html)
- For EC2, `package_runtime_observed` needs a non-declaration, `REACHABLE`, `PROCESS_OBSERVED_IN_EC2_RUNTIME` and fresh `lastObservedAt`. This timestamp is a proxy. Absence can miss intermittent processes. Presence proves neither vulnerable code-path execution nor public exposure. Check the booted kernel for a host kernel update. For ECS on EC2, manually map `containerInstanceArn` through `DescribeContainerInstances` to the scoped EC2 ID. Image and host rollouts are separate. [Fargate host responsibility](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security-shared-model.html)

## Review gaps and exclusions

For active findings, `excluded_finding_type` is the sum of the code, network reachability and other finding-type counts. For active package findings, `excluded_resource_type` is the sum of Lambda and other unsupported resource occurrences. A Lambda code finding is counted once under code. The parent totals and their breakdowns overlap. Unknown source labels never become diagnostic keys. [Inspector finding types](https://docs.aws.amazon.com/inspector/v2/APIReference/API_Finding.html)

Excluded findings need separate review. A modeled EC2 network path does not establish a listening service; check the configuration and subsequent network scan. For Lambda packages, bind function version, code hash and versioned layer ARN; check eligible `$LATEST` and actual alias routing separately. For code findings match detector and path to the build revision. Keep snippets private. [AWS finding types](https://docs.aws.amazon.com/inspector/latest/user/findings-types.html) · [Lambda coverage](https://docs.aws.amazon.com/inspector/latest/user/scanning-lambda.html)

Suppressed counts cover supplied records only. ACTIVE-only captures cannot establish zero suppressions. Filter reasons and review dates are not finding fields. [Review suppression evidence](history.md#review-suppressions-offline)

The private `p2_review_reasons` object counts distinct P2 actions for each reason across the full queue. Counts can overlap. A fully documented high-severity action can have only `severity_needs_review`. Missing context can count both a context gap and an unknown owner. Within each tier, actions with a confirmed live workload sort first, then distinct findings and scoped assets, both descending. EPSS, P2 scanner exploit availability, severity-baseline position and stable action ID break remaining ties. This changes display order, not the priority rules or the severity baseline; unmatched scans are not safe by default. The text summary also gives separate counts for excluded findings and unsupported resource occurrences, including on empty queues.

## Finding age and SLA

Use `--sla critical=15,high=30` for your own limits. `age_days` counts completed 24-hour periods from UTC `first_observed_at` to `--as-of`, but overdue starts immediately **after** the exact deadline. A missing or future observation means unknown age. `sla_overdue` is null without a configured severity or known age. No SLA is assumed.

When `--observation-history` and `--observation-scope` are supplied, `first_observed_at` remains strictly scanner-reported (`null` for Trivy and raw GCP). Evidence rows add `local_first_observed_at` and `age_source` (`"scanner"`, `"local_history"`, or `null`), and `finding_age.by_source` separates `scanner` and `local_history` counts and SLA denominators. `brief`, `markdown`, and `text` label local observation history distinctly so it is never mistaken for scanner `firstObservedAt`, and `sources.observation_history` records the ledger schema, scope, capture count, and `last_recorded_at`. `metrics-jsonl` is unchanged.

Use `finding_age.sla` for distinct applicable, unknown-age and overdue totals. Per action, `oldest_age_days` uses known ages; `overdue_findings` and `sla_unknown_age_findings` count references once per action, can overlap across actions and are null without a policy. Brief flags unknown ages; brief and Markdown show overdue counts. SLA changes neither priority nor IDs.

## Package evidence

Each action and each of its evidence rows has an `evidence_kind`. The private report’s `package_evidence_counts` counts normalized package observations before matching them to workloads. One observation on an image used by three workloads adds one to its kind, even when the queue shows three evidence rows. Two scanners can contribute distinct observations for the same package.

| Kind | What supports it | Version fields in an evidence row |
|---|---|---|
| `declared_manifest` | A recognized dependency manifest or lockfile for the scanner’s reported ecosystem | `reported_version` and `declared_version` |
| `installed` | Recognized installed-package metadata for the reported package | `reported_version` and `installed_version` |
| `os_database` | A recognized operating-system package database path | `reported_version` and `installed_version` |
| `binary` | A compiled artifact identified by its analyzer, such as a Go binary | `reported_version` |
| `unknown` | The discovery method is absent, ambiguous, or unsupported | `reported_version` |

Portable exporters can explicitly supply a kind. Native scanner adapters use a conservative set of manager and path patterns. A filename such as `helm`, an OS manager without a database locator, or an imported SBOM with unspecified provenance stays unknown. A recognized path describes the scanner’s evidence and cannot establish that the package executed. Unavailable version fields are JSON null.

When a broad Inspector label and a compatible specific label identify the same change, the combined action uses the broad label for its ID. An unrelated broad label leaves existing action IDs alone. Separate install roots keep separate actions.

A manifest can warrant a source patch. Its version may differ from the installed build. When a declaration is the only package evidence, check the deployed artifact before routing a runtime patch to an owner. A KEV match still reaches P1. Workload deployment alone cannot promote a declaration to P0 or a Critical declaration to P1. `package_runtime_observed` requires a fresh Inspector EC2 package process observation and excludes declarations. A false value means execution is unconfirmed. ECR image usage and image path heuristics cannot set this flag.

**Migrating private consumers from v2.** Read `reported_version` wherever you need the original scanner value. Read `installed_version` only when your consumer requires evidence of installation. Distinct kinds now form separate change groups, and recognized kinds can change action IDs and Trivy finding references. Replay the same snapshot in both versions and reconcile any open Git or Jira work before adopting a new ID. A missing old ID cannot establish that a change shipped. The aggregate JSONL contract retains its v1 fields.

### Unavailable fixes and repeated brief cards

Mitigation and fix-verification checks can group when fresh deployed workload inventory supplies the same owner and change target, and the same advisory, package identity, path and remediation surface match. Disputed claims or insufficient identity evidence stay separate. This can replace earlier per-scope action IDs with a shared action ID; compare memberships in two private JSON reports before syncing tickets. A missing old ID does not establish closure.

If inventory does not establish a shared change target, equivalent no-fix cards are shown once in the brief before applying its display limit. The representative retains its original action ID; the card tells you how many extra scopes and separate actions to look up by advisory and package in private JSON. No machine-facing actions, identities, or scope evidence are combined by this presentation shortcut. Repeated platform-digest and package-execution warnings appear in shared checks; a platform-inferred match is still not proof of the running digest.

### Reconcile Trivy action IDs

Trivy now preserves significant spaces in `PkgPath` and in `Target` when used as a file path. Placeholder manager or architecture values cannot justify grouping where those fields are required. An old action can acquire a new ID or split even if the source scan has not changed.

1. Save the old action-to-ticket mapping. Run the old and new versions offline against the **same saved snapshot**, inventory, policy, reference data and as-of time. Keep both private JSON outputs and record both tool revisions.
2. Compare evidence membership by full asset identity, advisory, package, version, manager, architecture and exact path. Check the original scan for path distinctions the older output lost. Compare workload membership separately: one finding can appear under several workloads. Count distinct action IDs, not expanded rows. Finding references can change too.
3. Mark an action **unchanged** only when the ID and membership agree. A **rekey** is the same work under a new ID. A **split** sends an old action’s members to multiple new IDs. For example, serving two workloads from one copy does not by itself prove a split. Flag any changed or ambiguous membership for manual review.
4. Retain the old ticket references beside the proposed mapping and review each split with the owner. A missing ID is not proof of a fix. Do not close, create or sync live tickets until the mapping has been reviewed.

## Package-location diagnostics

Private `package_diagnostics` counts package observations before workload joins. Each code includes a next check. Rows with a matching observation carry `diagnostic_codes`.

| Code | Next check |
|---|---|
| `declared_installed_versions_differ` | The same scanner reported different declaration and installation versions for a package on the same scoped asset. Compare paths and environments. Several installations can be legitimate. |
| `generic_executable_unverified` | An Inspector `GENERIC` executable path suggests a bundled tool. Verify which release ships that copy; the scanner's component fix version is not an upstream tool version. |
| `dependency_bundled_in_npm` | The matching installed package metadata is nested inside npm's own dependencies. Check whether an npm or parent image update addresses that bundled copy. |
| `image_kernel_package_scope` | An OS package in a scanned image has a recognized kernel or kernel-header package name. Inspect its contents and advisory, and verify any host-kernel impact independently. |

These diagnostics preserve the original finding, priority and candidate version. Examples: [a bundled npm dependency](https://github.com/nodejs/nodejs-dependency-vuln-assessments/issues/215) and [kernel packages in a container](https://github.com/aws/containers-roadmap/issues/2305).

## Private Markdown and CSV handoffs

Use Markdown for one section per proposed change. Use CSV for a spreadsheet: there is one row per action and scoped asset/workload, with filterable columns for asset kind, repository, short digest, full digest, workload and confirmation status. The full asset ID, account and region remain available in CSV. Paths and verification steps are readable text, not JSON in cells. The `action_priority` and `action_reasons` describe the parent change. Scope priority, reasons and verification steps describe that row only. For each action, only the first (`scope_row=primary`) row carries its `findings` and `assets` totals; other rows leave them blank. The `findings` column counts distinct scanner finding references within each action. One finding can cite multiple packages and count in several actions, so adding the column can exceed the report’s distinct finding total. Assets can overlap across actions too. Filtering spreadsheet rows can hide an action’s primary row; do not treat the filtered sum as scope coverage. Count unique action IDs, not rows, to measure changes. `grouped_changes_in_export` is export-wide metadata: read it from any row, do not sum it. Missing fields are empty, and formula-like values are neutralized.

Use the advisory IDs beside each workload to check vendor guidance, especially when two actions refer to the same package and version. Developer text and Markdown show the distinct IDs for that scope. Flat CSV appends them in a comma-separated `scope_advisories` column. Readers that validate the exact header should allow this trailing column. The legacy `csv-detail` layout stays unchanged.

For a shared change, the heading gives the overall priority. Markdown’s scope priority and CSV’s `scope_priority` give the highest urgency among findings on that row’s asset and workload. A single advisory can set that urgency. Use private JSON for the priority of each individual finding.

To send a smaller private handoff, export one exact owner or change target at a time:

```sh
patch-raccoon rank --findings private/findings.json --workloads private/workloads.json \
  --format csv --handoff-owner 'example-platform' --output private/out/platform.csv
patch-raccoon rank --findings private/findings.json --workloads private/workloads.json \
  --format markdown --handoff-target 'example/base-image' --output private/out/base-image.md
```

Omit both filters to export the entire queue, including actions below `--top`. Filtering does not rerank or split the evidence inside an action. Actions with no assigned owner or target remain in the unfiltered export. A filter with no matches produces a header-only CSV or an explicit Markdown message. Create the output directory first. These formats require a local output file for real inputs.

**Protected images:** `--ecr-image-evidence` with explicit inputs and private `--output` adds a filtered warning in Markdown or two optional columns in flat CSV. [Protected-image counts and their limits](ecr-image-evidence.md). The default CSV header is unchanged without this input.

**Existing automated CSV readers:** change `--format csv` to `--format csv-detail` to retain one action per row and the original `assets`, `workload_scope`, `verification_steps` and `base_rebuilds` JSON columns. The detailed private JSON report is unchanged. [Base rebuild handoffs](installed-dependencies.md#read-a-rebuild-in-a-private-handoff)

A blank workload is not a zero count or proof of safety. Check its status and next step, and consult private JSON for exact evidence. A confirmed image deployment is not confirmation that a vulnerable package ran.

## Aggregate-only JSON Lines

```sh
patch-raccoon rank --demo --format metrics-jsonl
```

The CLI emits one newline-terminated JSON object per run with `schema: "patch-raccoon.metrics.v1"`. The record contains an ISO UTC `as_of` timestamp and nonnegative aggregate counts.

- `findings_ranked`, `actions_total`, `actions_by_priority`, `actions_by_type`
- `urgent_findings_outside_severity_top`, `comparison_size`
- `evidence_without_fresh_context`, `evidence_without_owner`, `evidence_without_epss`

The only dynamic values are timestamps and numeric counts under a fixed allowlist. The projection omits CVEs, resource IDs, accounts, repo names, file paths, package names, finding refs, and action IDs. The counts can still reveal operational posture. Review whether aggregate sharing is appropriate, especially for a very small team. The CLI does not automatically ship or append the record. A consumer with normal JSON parsing can read it independently of the scanner and ticketing system.

For time-series ingestion, treat each record as a snapshot, not a delta. Dedupe retransmitted snapshots at the consumer. Alert on collection failure or stale observations separately. A failed metrics run produces no JSONL record and a generic error on stderr. Keep diagnostics separate from the metrics stream. A zero count is not evidence of zero risk.

## Read the closing review and input scope

The closing review gives one deduplicated finding total, then orders nonempty categories by their distinct finding count (ties follow the work table order). Changes and findings are separate counts; findings can overlap across categories. An unmatched image is not a deletion candidate. Unassessed retirement remains explicit. Existing summary CSV fields retain their original meanings.

For ECS and Kubernetes converter files, unfiltered private brief, text, Markdown and queue JSON carry the declared capture scope, freshness, observed task or Pod count, usable workload-row count and missing/unusable digest skips. Other skip reasons stay in the original converter receipt. A missing or inconsistent receipt is not evidence of absence and does not alter the queue. The report does not include provider labels, duplicate raw metadata, or claim coverage outside the supplied listing. No new metrics or ticket fields.

[Review capture gaps and monitor freshness](weekly-run.md#read-a-receipt-and-hand-off-to-delivery).
