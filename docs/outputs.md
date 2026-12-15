# Output contracts

The CLI writes to stdout by default. `--output PATH` atomically replaces a local file after a successful write. On POSIX the new file is owner-readable and owner-writable, not world-readable. It does not append or transmit anything.

The ranker's private command-line diagnostics escape control and non-ASCII characters and shorten long messages, retaining the start and end. They can still contain paths or finding identifiers. Keep stderr private. Gate and metrics input failures emit generic messages; Python exceptions retain the underlying details.

**What `--top` controls:** It caps brief cards and developer-text action rows and sets the size of the severity-only comparison. It does not rerank or truncate the private JSON or action handoffs. The impact summary uses the full ranked queue.

## First view

For a mitigation or a fix that still needs verification, use the advisory ID on the card to check the vendor guidance. Two advisories can affect the same package copy and need different checks. When the scanner lists several possible releases, the ID appears beside those choices.

`python3 -m patchqueue --demo --top 2` shows two brief cards. With your own data, use `--format brief --output PATH` and keep the file private. Bare finding inputs still return JSON.

**Which cards appear first?** The brief shows all P0 cards first, then P1, regardless of workload evidence. If urgent cards exceed `--top`, the header reports how many P0 and P1 actions are below the card limit and samples up to three of their IDs. Check the full private queue for the rest.

Without inventory, the other cards follow queue order, with P2/P3 EC2 changes collected in a separate host section. With `--workloads` (even `{"workloads":[]}`), the remaining P2/P3 cards use this order before the cutoff:

1. Images with a confirmed deployment and other non-image changes, in queue order.
2. EC2 host changes. These are host patches or AMI checks, separate from container rebuilds.
3. Images with only platform-inferred workload matches. Verify the running digest.
4. Images without a confirmed workload. Missing, stale, future, inactive and unknown observations remain distinct. An inventory gap does not show that an image is unused.

Urgent EC2 cards stay in the global P0/P1 order and identify themselves as EC2 hosts. A card covering several workloads stays with its strongest match. Named sections have P2/P3 counts in the header even when no cards fit. This display order does not change priority, gate results, ticket plans or the detailed queue. “Act now (P0),” “Next (P1),” “Review (P2)” and “Plan (P3)” give relative urgency, not deadlines.

**Why can there be fewer cards than changes?** [Repeated no-fix checks](#unavailable-fixes-and-repeated-brief-cards) can share a card. Different advisories for the same OS package copy can also share a card when the exact image digest, architecture, reported version, path and layer (where supplied), workload scope and history state agree. A missing path does not prove a package is installed. The most urgent action sets the heading. Each advisory retains its [scanner-reported fixed version](https://docs.aws.amazon.com/inspector/v2/APIReference/API_VulnerablePackage.html). These are not guaranteed minimum versions. Check the vendor’s release stream and rescan the replacement image rather than assuming that a higher number fixes every advisory. Cards show up to eight reported fixes and up to three advisory labels per fix. Check the action IDs in private JSON for omitted values or versions too long to show intact. The private JSON and CSV preserve separate action IDs and targets.

The same patch candidate on several images in the **same repository with no inventory match** can share a display card. It counts images, samples advisories for each displayed scope, and shows up to eight separate action IDs. This is not evidence that one build fixes them all. Scanner, account, region, package, reported and fixed versions, path, layer, priority, deployment signals and checks must agree. Recognized Inspector Python labels can match when the scanner identifies the same installed metadata path. Two such rows can both lack an architecture, but a known architecture cannot match an unknown or different one. Check the build for each image. A conflicting version, verified route, inferred workload, stale observation or ambiguous identity prevents this shortcut. Same-image cards listing several candidate fixes stay separate. For the complete list of images, advisories and scopes, use the private action CSV or JSON.

Cards show up to three workload names and three distinct scope groups; counts cover all confirmed workloads, not just those displayed. Platform-inferred child-digest candidates are counted separately and are not asserted to run that child digest. Match the action ID in `--format text` or `--format json` for reason codes or individual observations.

Each card shows distinct findings and assets covered. The opening counts grouped actions in the full queue even when the first view is capped. Findings per proposed change is distinct ranked findings divided by all proposed changes, or not applicable when no actions exist. It describes queue shape, not time saved or a one-to-one estimate of duplicates removed: one finding can require multiple changes. It is derived from the same counts as metrics v1, which retains its exact schema.

The brief states how many Inspector finding records in the supplied inputs were suppressed and excluded, not an account-wide total. Zero is expected for an active-only collector capture and does not show that no suppressions exist. Inspector [findings](https://docs.aws.amazon.com/inspector/v2/APIReference/API_Finding.html) provide status, not the applied suppression reason or review date. [Suppression filters](https://docs.aws.amazon.com/cli/latest/reference/inspector2/list-filters.html) can contain a rule reason, but are separate inputs that Patch Raccoon does not join; a rule's update timestamp is not a review date.

**Shared checks** count displayed cards, not workloads or findings. Repeated inventory, rebuild, base-lineage, inferred-digest, package-execution and image-kernel checks appear once at the top. A check affecting only one displayed card stays on that card. Verify image headers versus shipped packages and check the host kernel separately; this diagnostic never suppresses or demotes a finding. Cards retain scope status, reasons and paths. Human-readable formats use short image digests and omit separate account IDs; use the action ID to recover full scoped identifiers from private JSON or CSV. If two short labels in a view would look identical, that view numbers the distinct assets; these labels are not stable identities.

In the first view, a running-task count belongs to the displayed workload and image at the indicated capture time. An out-of-window count cannot confirm deployment now. A verified base build appears beside the package copy it covers. Actions for other packages and separate workload rollouts remain in the queue. When a source layer has no verified rebuild for that copy, the first view asks for build lineage. The [reader trial](reader-trial.md) exercises each case with fictional inputs.

## What is affected and which patches cover the most?

Brief and developer text use the full ranked queue before `--top`. Private Markdown shows the same work and impact tables before the action detail, using only the selected handoff if a route filter is applied. For a spreadsheet, use a separate private file instead of mixing summary and action rows:

```sh
python3 -m patchqueue --findings examples/inspector.json --workloads examples/workloads.json \
  --as-of 2026-12-09T20:00:00Z --kev examples/kev.json --format summary-csv --output summary.csv
```

- **Work to review** partitions proposed changes by operation and deployment evidence, before the display limit. Observed and platform-inferred matches are not interchangeable. A change with mixed evidence has its own row; not every finding in it has an observed match. A bound image counts as unmatched only when the inventory explicitly reports no workload row; possible index children, stale/future matches and unbound evidence remain unknown. Unmatched is only a retirement-review lead. If that is the largest work bucket, the next step calls for a reviewed retirement scope and fresh evidence for the same image digest, not deletion. Host patches are distinct. Undisputed no-fix mitigations are not fix-verification work or granted exceptions. Each row counts distinct scanner finding references, not per-package observations or removals. The same reference can span several rows. Summary CSV has one `work` row per nonempty category with `work_category`, `actions` and `distinct_findings`. The `work_closing` row reports reviewed retirement candidates in that selection (blank if no reviewed scope) and no-fix mitigations to consider for an exception (not approved exceptions). The work block points to the largest existing grouped patch candidate, if qualifying deployment evidence exists. For unknown workload evidence, supply `--workloads` or refresh running image digests if inventory was supplied. That is not a retirement review. The closing sentence reports retirement separately and leaves it unknown if no reviewed retirement scope was supplied.
- **Impact** counts each scoped asset and finding reference once per group, even when several packages or workloads repeat it. Image groups use kind, account, region and repository; EC2 hosts use account and region. Portable host, application and filesystem inputs are summarized by kind. Unbound reports have their own unverified row with unknown asset count. Brief, text and Markdown show up to five groups, sorted by known-exploited, Critical and total finding counts, then stable scope fields. The CSV includes every `scope` row, with full scope fields. One finding can belong to several groups.
- **Workload matches** count distinct workload names within account and region, not tasks. A rolling deployment across images in the same group counts once. A name with both an observed match and a platform inference counts only as observed there. Zero matches in supplied inventory do not establish inactivity. Missing inventory is unknown.
- **Critical** counts scanner-rated Critical findings. Untriaged is separate. **Known-exploited** counts matches in the supplied catalog, not local attacks. With no catalog or no checkable CVE, the count is unknown. Partial results show known matches plus the number unchecked (`kev_unknown`). Unknown counts use `?` in text and empty cells in CSV. These are input counts, not fleet coverage.
- **Largest grouped patches** ranks up to five existing PATCH actions by distinct finding references, then distinct assets and action ID. At least two findings or two assets must remain after selecting **observed deployments**. The `observed_patch` CSV rows count only those observations. If no patch meets that threshold, the view can fall back to the same threshold on fresh, active **platform-inferred matches**, shown separately with a reminder to verify the running digest. The opt-in summary CSV uses `platform_inferred_patch` for this fallback, with inferred workload counts and a blank observed-workload column. It does not combine observed and inferred rows or include missing, inactive, stale or future evidence. No new actions or shared change targets are inferred. A queue number is the one-based position in this selected queue, not a stable ID. Use the summary CSV action ID to find the whole action in JSON. These are patch candidates, not evidence of package execution, verified remediation or findings removed. The fallback does not change the gate.

Optional `--handoff-owner` or `--handoff-target` filters apply before any summary is computed in Markdown or `summary-csv`. An empty selection omits the Markdown tables and yields headers only in summary CSV. Do not sum work, scope and patch rows together. The ordinary action CSV and aggregate metrics are separate contracts.

## Detailed JSON (schema version 3)

The default `--format json` is for a **private** consumer. It includes policy, scanner and threat-feed availability, diagnostics, a severity baseline, and the ordered `queue`.

| Field | Consumer use |
|---|---|
| `queue[].id` | Correlate the same proposed change across runs. Within a single policy version and rollout scope, adding a matching CVE isn't a new issue. Changing the scope, package/version, or action can produce a new ID. Do not treat it as a permanent asset, CVE, or global issue ID. |
| `queue[].priority` and `action` | Route a human review. Actions are `PATCH`, `MITIGATE`, and `VERIFY_FIX`. They are not instructions to execute changes. |
| `queue[].owner`, `change_target`, `fixed_version` | Identify the reported owner, inventory-supplied change target, and candidate package version. Unknown values remain null. |
| `queue[].evidence[]` | Private source references, source type, advisory, package, asset, workload, context, threat signals, and reason codes. Avoid copying these rows verbatim into other systems. |
| `baseline.top_refs` | Ordered source finding references in the severity comparison. The older `top_arns` remains for AWS entries only. |

Private evidence can include `package_context.dependency` (Trivy target, package, immediate parents and reachable direct dependencies) or `package_context.os_support` (a reported end-of-support flag for the sole matching OS result). Parent versions are observed versions. The nearest explicitly direct dependencies on each reported path are listed under `direct_introducers`. A lookup that exceeds 256 edges sets `search_limited` and omits the unfinished list. Ambiguous IDs and contradictory duplicate reports withhold attribution. These fields inform the private brief. The metrics and outbound ticket plan retain their existing fields. [Package update guide](package-updates.md)

The portable `finding_ref` is a namespaced stable hash. Inspector still uses its original ARN. Different scanners can report the same underlying problem under different references.

For a supplied Inspector build graph, `package_context.build_graph_match` is `exact_installed_copy` or `unconfirmed` on eligible observations. A match adds its private graph digest and the dependency explanation for that copy. [Evidence contract](installed-dependencies.md)

For any supported scanner, `package_context.reported_fix_versions` preserves distinct version-like entries from a comma-separated fix field. The private brief identifies the advisory and package path when available. The list is sorted for stable replay. Its order has no preference or version meaning. For a list, the selected `fixed_version` stays null. When Inspector also says `fixAvailable=NO`, the same private observation records `scanner_also_reports_no_fix` and the brief shows both claims. An explicit denial still disputes a separate concrete target for the same identified package copy and advisory. Malformed lists, explicit wildcards or comparators, and lists longer than 16 entries supply no choices. The parser does not evaluate ecosystem-specific version syntax or ranges. Replays that disagree on optional context retain only fields in agreement.

## Action and verification

Priority tells you how soon to investigate. Read the action and its `verification_steps` to decide what to check.

| Action | What to verify |
|---|---|
| `PATCH` | The scanner names a candidate fixed version. Check the affected copy and, after an approved change, verify the version on the host or in the replacement artifact. For an image rollout, check which digest the intended workload actually runs. |
| `MITIGATE` | Read whether the scanner explicitly reports a fix as unavailable or supplies no confirmed version. Check the installed copy against the vendor advisory for that release. If the vendor documents a temporary protection and your team approves and applies it, verify its effective setting or behavior on the affected workload. Otherwise, leave protection unverified. |
| `VERIFY_FIX` | Check the installed copy and consult the advisory for that release. Schedule a patch only when you can identify an applicable fixed version. |

Both no-fix actions have a null `fixed_version`. For a group with both explicitly unavailable and unknown observations, the steps describe both. Text lists the verification steps directly beneath each displayed action. The action ID at the end of the row distinguishes groups with the same package name. Developer text labels the evidence kind and reported version. Each workload line gives the local reason, including the severity or specific input that warrants checking. Actions with several locations include the asset alongside each reason so repeated workload names remain distinguishable. Keep this detailed text private. `--top` limits both the action rows and their checks. Private JSON, Markdown and CSV include the steps for every group.

### Conflicting fix reports

When one observation names a fixed version and another explicitly reports no fix for the same package copy and advisory, the queue returns `VERIFY_FIX` with a null `fixed_version`. A single Inspector finding can also disagree with itself when `fixAvailable=NO` accompanies a concrete package fix. Check the installed release and both claims against the vendor advisory. A P0 conflict still needs attention now.

In private JSON, each member of that decision retains its `finding_ref`, priority and the reason `conflicting_fix_reports`. Its `fix_observation` records the scanner’s `reported_fixed_version` and whether it explicitly `reported_unavailable`. A member with null and false supplied neither claim. The group takes its highest member urgency. A disputed version cannot supply a package or base rebuild recommendation.

Cross-record matching requires the same scanner, exact scoped asset, advisory, package name, reported version and usable path. Architecture, epoch, release and evidence kind must also agree. The manager must match unless Inspector identifies the same copy under compatible labels. A `PYTHON` observation can match a recognized Python manager at the same manifest or matching distribution metadata. A `GO` observation can match `GOMOD` or `GOBINARY` at the same module manifest. The original manager remains in each private evidence row.

A layer hash records build provenance. A missing layer hash on one finding does not erase a disagreement at an identified package path. OS packages need a known architecture. Recognized language managers can identify a copy by path when both omit architecture. An unverified asset or package copy cannot corroborate another finding. An internally inconsistent finding with `fix_scope_unverified` stays tied to its own reference. An omitted version or multiple candidate releases alone do not establish an availability conflict.

For GCP Artifact Analysis, check the affected platform (`affected_cpe`) and any reported destination (`package_context.fixed_cpe` and `package_context.fixed_package`) in private JSON. A different platform or package cannot supply a direct version upgrade. The converter preserves a concrete but explicitly denied target as `disputed_version` alongside the no-fix marker. Review the two claims in `fix_observation`.

If GCP reports opposing claims on the same image, advisory, package and version, the queue compares the available package type, architecture, CPE and path. When comparing opposing GCP claims, case differences within `PYTHON`, `GO`, `MAVEN` or `PYPI` do not separate copies. These four labels remain distinct from one another and from labels such as `PIP`. Evidence retains the original spelling. Other package types are case-sensitive. Different known values keep the decisions independent. Missing details can leave both claims plausible. Missing version labels such as `unknown`, `UNKNOWN` and `N/A` overlap one another, not concrete versions. They cannot establish an exact copy. In that case each gets its own `VERIFY_FIX` action with `fix_scope_unverified`. The raw converter supplies no architecture. Only matching, complete evidence can combine the claims into one verification. Reconvert old exports to recover platform details. The affected CPE now distinguishes action IDs, so reconcile old ticket mappings before syncing.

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

A matched ECS row can carry `observed_running_tasks` in private JSON evidence. Read one count per workload, container and scoped image digest at `context_observed_at`. Several findings may repeat the same observation.

| Evidence in the export | What the count means |
|---|---|
| `context_state=fresh` with a count | This many distinct running tasks used that digest in the supplied capture. |
| `context_state=stale` or `future` with a count | The count belongs to the recorded observation time. The current count is unknown. |
| Count absent | No count is available for this match. Older inventory, an unmatched registry scope or a skipped digest can all leave it absent. |
| `ecs_capture.counts.tasks_observed=0` in converted inventory | The capture contained zero described tasks. Check its scope and listing before drawing conclusions. |

For a displayed confirmed workload with a single capture, the private brief samples task-definition revisions. When workloads share the card, use private JSON for the separate capture counts and complete revision evidence. Private JSON exposes `task_definition_counts` at the original observation time. Each count stays scoped to its workload, named container and digest. Replica and revision counts do not affect queue order or appear in aggregate metrics or outbound ticket payloads. The private converted inventory preserves capture scope and exclusions. [Reading the ECS capture](ecs.md)

A fresh, positive ECS task inventory match on the observed image digest adds `remediation_evidence.rollout_observation = "ecs_running_image_digest"`. For a planned image patch, that observation identifies a workload to check for the replacement digest after rollout. Package execution requires separate evidence. A generic workload inventory, Inspector’s image-in-use count, or a platform-inferred child digest alone cannot establish an ECS observation. Private text, Markdown and CSV show the distinct surfaces and evidence codes for a change group. Read each JSON evidence row to see which asset supplied each fact. [Inspector EC2 details](https://docs.aws.amazon.com/inspector/v2/APIReference/API_AwsEc2InstanceDetails.html) · [ECS container digest](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Container.html)

## Review gaps and exclusions

For active findings, `excluded_finding_type` is the sum of the code, network reachability and other finding-type counts. For active package findings, `excluded_resource_type` is the sum of Lambda and other unsupported resource occurrences. A Lambda code finding is counted once under code. The parent totals and their breakdowns overlap. Unknown source labels never become diagnostic keys. [Inspector finding types](https://docs.aws.amazon.com/inspector/v2/APIReference/API_Finding.html)

The private `p2_review_reasons` object counts distinct P2 actions for each reason across the full queue. Counts can overlap. A fully documented high-severity action can have only `severity_needs_review`. Missing context can count both a context gap and an unknown owner. Within each tier, actions with a confirmed live workload sort first, then distinct findings and scoped assets, both descending. EPSS, P2 scanner exploit availability, severity-baseline position and stable action ID break remaining ties. This changes display order, not the priority rules or the severity baseline; unmatched scans are not safe by default. The text summary also gives separate counts for excluded findings and unsupported resource occurrences, including on empty queues.

## Finding age and SLA

Each evidence row includes `first_observed_at` in UTC and `age_days` in completed 24-hour periods at the run's `--as-of` time. A missing or future first observation gives a null age. For example, run `python3 -m patchqueue --findings private/findings.json --sla critical=15,high=30 --format text` to count findings past your own limits. A finding becomes overdue strictly after its deadline, including a fraction of a day. At exactly 15 elapsed days a 15-day SLA is still within target.

Private JSON reports `finding_age` across distinct ranked finding references. With `--sla`, its `sla` object counts applicable findings, applicable findings with unknown age, and confirmed overdue findings. Each action reports `oldest_age_days` across known member ages. Its `overdue_findings` and `sla_unknown_age_findings` count distinct findings covered by your policy, once per action even when several workloads share it. Both counts are null without a policy. A row's `sla_overdue` is null for an unconfigured severity or unknown age. One finding can contribute to more than one action. Use the report-level total to avoid double counting.

The brief flags unknown ages separately, even when no finding is confirmed overdue. Check the scanner's first observation on the asset before treating the change as within its deadline. When a change includes overdue findings, brief and Markdown output show its overdue count. SLA data is diagnostic and leaves priority and action IDs unchanged.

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

These diagnostics preserve the original finding, priority and candidate version.

## Private Markdown and CSV handoffs

Use Markdown for one section per proposed change. Use CSV for a spreadsheet: there is one row per action and scoped asset/workload, with filterable columns for asset kind, repository, short digest, full digest, workload and confirmation status. The full asset ID, account and region remain available in CSV. Paths and verification steps are readable text, not JSON in cells. The `action_priority` and `action_reasons` describe the parent change. Scope priority, reasons and verification steps describe that row only. For each action, only the first (`scope_row=primary`) row carries its `findings` and `assets` totals; other rows leave them blank. The `findings` column counts distinct scanner finding references within each action. One finding can cite multiple packages and count in several actions, so adding the column can exceed the report’s distinct finding total. Assets can overlap across actions too. Filtering spreadsheet rows can hide an action’s primary row; do not treat the filtered sum as scope coverage. Count unique action IDs, not rows, to measure changes. `grouped_changes_in_export` is export-wide metadata: read it from any row, do not sum it. Missing fields are empty, and formula-like values are neutralized.

Use the advisory IDs beside each workload to check vendor guidance, especially when two actions refer to the same package and version. Developer text and Markdown show the distinct IDs for that scope. Flat CSV appends them in a comma-separated `scope_advisories` column. Readers that validate the exact header should allow this trailing column. The legacy `csv-detail` layout stays unchanged.

For a shared change, the heading gives the overall priority. Markdown’s scope priority and CSV’s `scope_priority` give the highest urgency among findings on that row’s asset and workload. A single advisory can set that urgency. Use private JSON for the priority of each individual finding.

To send a smaller private handoff, export one exact owner or change target at a time:

```sh
python3 -m patchqueue --findings private/findings.json --workloads private/workloads.json \
  --format csv --handoff-owner 'example-platform' --output private/out/platform.csv
python3 -m patchqueue --findings private/findings.json --workloads private/workloads.json \
  --format markdown --handoff-target 'example/base-image' --output private/out/base-image.md
```

Omit both filters to export the entire queue, including actions below `--top`. Filtering does not rerank or split the evidence inside an action. Actions with no assigned owner or target remain in the unfiltered export. A filter with no matches produces a header-only CSV or an explicit Markdown message. Create the output directory first. These formats require a local output file for real inputs.

**Protected images:** `--ecr-image-evidence` with explicit inputs and private `--output` adds a filtered warning in Markdown or two optional columns in flat CSV. [Protected-image counts and their limits](ecr-image-evidence.md). The default CSV header is unchanged without this input.

**Existing automated CSV readers:** change `--format csv` to `--format csv-detail` to retain one action per row and the original `assets`, `workload_scope`, `verification_steps` and `base_rebuilds` JSON columns. The detailed private JSON report is unchanged. [Base rebuild handoffs](layers.md#read-a-rebuild-in-a-private-handoff)

A blank workload is not a zero count or proof of safety. Check its status and next step, and consult private JSON for exact evidence. A confirmed image deployment is not confirmation that a vulnerable package ran.

## Aggregate-only JSON Lines

```sh
python3 -m patchqueue --demo --format metrics-jsonl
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

[Walkthrough and next enrichment gates](operator-evidence-roadmap.md).
