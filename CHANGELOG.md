# Changelog

## Unreleased

## 0.7.0

- **Lazy CLI & API startup:** Defer engine, output, routing, AWS, and issue-tracker imports across `patchqueue` and `contrib` entrypoints (moving shared GCP image patterns into `patchqueue.inputs`), cutting `patch-raccoon --version` (~59%) and `connect --help` (~40%) startup latency.
- **Ranking speed & peak memory:** Cut 20k-finding `diagnose()` + multi-format `render()` CPU time by ~39% and 25k-finding replay peak RSS by 11.7 MiB, and remove unused `build_copy_architectures` from `patchqueue.adapters`.
- **File, state & transport hardening:** Verify inputs on non-blocking file descriptors (`O_NONBLOCK` + `fstat`), reject symlinks on atomic outputs and `0600` SQLite ledgers, scrub `AWS_ENDPOINT_URL*` overrides in collectors, align Jira Cloud redirect/proxy checks, and unify sovereign AWS region validation in fleet rollups.
- **Contract & copy-paste accuracy:** Align interactive setup/simulator snippets, the 19-command CLI explorer, CLI help, and `pyproject.toml` (Python 3.11–3.15) with the v3 queue schema, real `evidence_kind` values, `observe`, `--init-routing`, `--discover`, batch `deliver prepare`, `route`/`deliver` flags, and installed `npm query` package graphs.
- **Single-source offline walkthrough & examples:** Ship the zero-CDN interactive guide at [`docs/index.html`](docs/index.html) (with [`docs/walkthrough.html`](docs/walkthrough.html) as an offline hash-preserving redirect), add architecture/workflow diagrams across `README.md` and `docs/`, and bundle runnable policy, routing, ECR protection, and OCI digest-map examples under `examples/`.
- **Decision matrix & contributor workflow:** Document how improvements are evaluated and recorded in [`CONTRIBUTING.md`](CONTRIBUTING.md#decision-matrix) and the interactive reference hub.
- **Streamlined ticket setup, ID discovery & assignee routing:** Add `connect --init-routing` / `--routing-policy` / `--discover` (read-only project, issue-type, and security-level IDs), direct `plan` from saved setups with printed `Plan SHA-256`, batch `deliver prepare` flags (`--all-issues`, `--allow-route-labels`, `--allow-route-assignees`, `--discover-project-id`), and confidential owner-to-assignee delivery across GitHub, GitLab, Jira Cloud, and Jira Server/Data Center.
- **Path-bound GCP `layerDetails` provenance:** Preserve validated `fileLocation[].layerDetails` (`index`, `diff_id`, `chain_id`, `command`, `base_images`) in portable `package.layer_details` and private `package_context.gcp_layer_details` (plus `layer_details_incomplete` when unattributed entries share the same path) without altering ranking, action IDs, fix claims, rebuild recommendations, or `metrics-jsonl`.
- **Package-level GCP architecture evidence:** Join validated, unambiguous `kind: "PACKAGE"` occurrence `architecture` values onto matching `VULNERABILITY` rows in `contrib.gcp_occurrences` so matching OS/native packages can group safely across images while differing, unspecified, missing, or conflicting architectures stay separate (preserving existing finding IDs when absent).
- **Opt-in local observation history aging clock:** Add `patch-raccoon observe` (`patchqueue/observation_history.py`, schema `patch-raccoon/observation-history/v1`) plus read-only `--observation-history` / `--observation-scope` (`observation_history` / `observation_scope` in `diagnose()`). Tracks exact-identity Trivy and GCP observations separately from scanner `first_observed_at` (`local_first_observed_at`, `age_source`, `finding_age.by_source`), enforces `0600` monotonic non-symlink ledgers, ignores GCP `createTime` and Trivy dates, leaves unbound or future clocks unknown, and preserves `metrics-jsonl` unchanged.

## 0.6.0

- Install the offline analyzer and optional-use operator commands together. Use `patch-raccoon` for setup, ranking, collection, routing, ticket planning and weekly previews. Existing checkout commands remain compatible for this release.
- Reuse the same reviewed account/region, tags and routing policy in weekly previews; the run picks one evaluation time for all stages. Collection and ticket writes remain separate explicit actions.

- Add developer-only lint and scoped type checks to the existing Linux workflow.

- Group report writers and ticket operations by responsibility. Keep existing imports, command aliases, evidence, approvals and private output behavior.

- Make the evidence policy easier to review by separating threat, context, fix and grouping decisions without changing recommendations or reason order.

- Combine saved configuration and least-privilege access in [Setup](docs/setup.md), and ECS and Kubernetes in [Workload inventory](docs/workload-inventory.md). Command behavior is unchanged. The [previous guides](https://github.com/jferlin-work/patch-raccoon/tree/f8ee37ae4fe13bc74dd1677879cf31060224f9a8/docs) remain available at their original names.

- Replace duplicate entry points with [one offline walkthrough](docs/README.md) and consolidate the operator references. Separate individual ticket previews from live writes and default the Kubernetes example to one approved namespace. No CLI behavior changed.
- Looking for an old link? The [pre-consolidation docs](https://github.com/jferlin-work/patch-raccoon/tree/ed1fb375291cddf72b9348193540af75f856d0d2/docs) preserve all original names, design proposals, prior art and examples. These are historical references, not current operator instructions.

- Add the [guided weekly pilot](docs/weekly-run.md#guided-pilot): build scoped inventory, tags and routing in one private preview and shortlist P1 plus the largest observed grouped patch without sending tickets.

- Route executable-looking Inspector GENERIC observations to unverified bundled-tool review and point to upstream tool releases. Explain how to supply inventory capture scope in readable reports.

- Preserve converter-reported workload age, scope, and coverage gaps in weekly preview health receipts without adding a collector or credential requirement.

- Lead closing reviews with the largest nonempty evidence bucket and show scoped workload-capture limits in private operator output. Keep ranking, routing and CSV compatibility unchanged.

- Allow explicitly opted-in, urgently routed base-image verification tickets without asserting build lineage. Keep verification distinct from patch delivery and lifecycle closure.
- Give unmatched image reviews an evidence-dependent next step; surface mapped tag disagreements and explain unclassified actions in the private routing preview.

- Clarify what to do when deployment or retirement is unknown, and add a runnable offline example of an urgent OS-image finding held for review.

- Lead private brief, text, Markdown, and summary CSV with work counts and visible inventory uncertainty. Separate reviewed retirement and potential exception follow-up from supported patches.
- Record findings per distinct change and the assessed unmatched-image share in private run receipts and comparable snapshot history. Keep legacy snapshots readable.
- Offer exactly approved action/finding thresholds for bounded private GitHub ticket summaries and put urgent blockers first in nondeliverable ticket previews.

- Bound oversized private GitHub ticket summaries. Keep detailed references in the local plan and preserve the privacy boundary on GitLab and Jira.
- Explain private cross-scope owner conflicts and show unverified OS image reviews even without a layer match when scanner evidence identifies the package.

- Refuse grouped delivery plans that hold P0 or P1 actions; report opaque action IDs and hold reasons, and offer a non-deliverable diagnostic preview.

- Support explicitly approved grouped ticket apply on private GitLab and supported Jira installations. Enterprise deliveries use the opaque reference only, enforce confidentiality before sending, and verify every receipt. No unattended or live setup changes.

- Add configurable owner, team and application tag precedence and private conflict details. Route likely base-image fixes to the image owner for manual review without claiming verified lineage or enabling delivery.

- Make grouped planner input failures actionable, support matching routing previews for retirement, and add an opt-in owner requirement plus a worked offline example.

- Add a [private, evidence-gated remediation note preview](docs/ticket-planning.md#verified-gone-note-preview) for an exact reviewed ECS Python patch. Neither missing nor CLOSED findings authorize a note by themselves; no command sends this note or closes the issue.

- Add [explicitly approved grouped private GitHub delivery](docs/ticket-delivery.md#approved-grouped-delivery), including verified repository identity, per-request receipts, and manual reconciliation. Unrouted drafts remain preview-only.

- Add an [offline grouped ticket review](docs/ticket-planning.md) with exact routing, priority and issue limits, dated exception reviews, and opt-in retirement drafts. This does not send tickets or infer closure from a scanner lifecycle status.

- Add read-only connection checks for self-managed GitLab and Jira Server/Data Center. Keep Jira and GitLab elevated detail in preview unless audience authorization can be verified; keep exact decision fingerprints private.

- Add a [weekly Inspector preview](docs/weekly-run.md) with a verified previous snapshot, private per-run receipts, and a missed-run check. This does not send tickets or install a schedule.

- Add a [private fleet rollup](docs/collection.md#fleet-rollup) for verified scopes, with owner, team or account totals and evidence-backed environment comparisons.

- Verify multiple explicit Inspector account/region captures offline against pinned manifests and independent counts. Keep failed and unavailable scopes visible; never treat a partial run as a complete account list.

- Show the impact summary in Markdown, scoped to the selected handoff. If no grouped patch has enough observed deployment evidence, show eligible platform-inferred matches separately and ask readers to verify running digests.
- Combine compatible unmatched image candidates in the brief without merging their underlying actions. Give lower-priority EC2 changes their own heading and keep all urgent changes first.

- Score blinded reader trials against the actions actually printed on cards or rows, not IDs referenced by summary text. Keep the worked quick-start demo out of held-out cases. The private facilitator manifest records per-reader decision units; CLI report formats are unchanged.

- Reuse each action’s reason text across flat CSV scope rows without changing the export. Clarify the checkout and installed-wheel commands and what `--top` limits.

- Put P0 and P1 first in the private brief, report urgent overflow and show identical unrouted patch candidates across unmatched images on one card without merging actions.
- Summarize impact by repository or host group and the largest grouped patches on observed workloads in brief, text and a separate [summary CSV](docs/outputs.md#what-is-affected-and-which-patches-cover-the-most).
- Allow protected-image KEV counts in private Markdown and flat CSV, restricted to selected actions. Without ECR evidence the CSV header is unchanged.

- Refuse oversized [Inspector and workload expansions](docs/inputs.md#processing-limits) instead of producing a partial queue. Keep private command-line errors on one printable line and preserve generic gate and metrics input errors.

- Give confirmed deployments room in the [private brief](docs/outputs.md#first-view). Separate inferred and unconfirmed P2/P3 images before the card limit. Count repeated checks, including image kernel checks, once in the header.
- Show compatible OS package copies with several scanner-reported fixes on one card. Keep advisory-specific versions and separate machine-readable actions; do not assume one version fixes every advisory.

- Surface protected-image known-exploited findings in private brief and text reports with counts and bounded action IDs. Keep full metadata in JSON.
- Group no-fix checks only for a compatible shared inventory target and advisory. Visually combine repeated unrouted no-fix cards before the brief cutoff and pool repeated workload-evidence checks. Reconcile no-fix action IDs before ticket sync.

- Preserve spaces in Trivy package paths and path-like targets. Placeholder manager or architecture values no longer support shared patches where those fields are required. [Reconcile Trivy action IDs](docs/outputs.md#reconcile-trivy-action-ids) before syncing tickets.

- Show the advisory IDs for each asset and workload in developer text and Markdown. Flat CSV adds a trailing `scope_advisories` column. The legacy `csv-detail` layout is unchanged.

- With an SLA policy, show each action’s count of findings with unknown age separately from confirmed overdue findings. Missing dates do not establish compliance or change priority.

- Add a ranked queue and a separate workload CSV exercise to the optional blind reader trial. These are test materials, not reader results.

- Flag matching GCP manifest paths for Python, Go and Maven when package evidence is unknown. A manifest does not prove installation. For literal-path checks, reconvert the original GCP export: older converted files may have lost significant spaces.

- Withhold disputed Artifact Analysis fixes, including case variants of `PYTHON`, `GO`, `MAVEN` and `PYPI`. Preserve platform and fix evidence, and keep uncertain copies separate for verification. Reconvert old exports and check [action ID changes](docs/outputs.md#conflicting-fix-reports) before syncing tickets.

- Identify the advisory on private mitigation and fix-verification cards so separate checks on the same package copy can be distinguished without opening JSON.

- Keep native Trivy `os-pkgs` display banners out of package file paths when `PkgPath` is absent so OS updates preserve `change_target` and group across shared builds; unify AWS region/partition (`aws-eusc`) and GCP Artifact Registry image validation across setup, collectors and converters; support `--kev`, `--epss`, `--digest-map` and `--coverage` in saved `start.py` setups; and remove duplicate deployment-gap sentences in the private brief.

- Document least-privilege evidence setup and provider APIs. Convert local Artifact Analysis v1 JSON for one exact image digest without contacting GCP.

- Add the offline Kubernetes-to-ECR workload converter and private ECR age, lifecycle-policy, protected-tag and exact-image KEV evidence, without changing retirement decisions.

- The optional offline gate reports distinct findings with directly observed and inferred-only live workload matches separately. Gate results and ranking are unchanged.

- Compare action membership and observed versus explicitly expected finding drops across compatible verified snapshots. Absent findings do not prove closure or a rollout.
- Add advisory-only unverified shared-source-layer groups and an opt-in, offline known-exploited/critical-live-fix gate. No default pipeline or remediation behavior changes.

- Optional offline suppression review notes flag explicitly blank reasons and overdue reviews without altering the queue.

- Show Inspector scan gaps and unidentified coverage rows separately from findings, without inferring a fleet coverage percentage.

- The brief shows findings per proposed change and excluded suppression records from the supplied inputs. Aggregate metrics v1 is unchanged.

- Brief cards sample confirmed workloads and scope details, pool repeated base-lineage checks, and show urgency as Act now (P0), Next (P1), Review (P2), or Plan (P3). Full scope evidence remains in private outputs.
- Flat CSV counts findings and assets on one primary row per action so spreadsheet sums do not multiply whenever workloads share a change.

- Within a priority tier, actions on confirmed live workloads now come first, followed by findings and assets covered. Priority tiers and action IDs are unchanged.
- The private brief shows scope counts and pools repeated checks. Human-readable output shortens image digests and leaves out empty routing labels. Markdown and CSV can be scoped to one owner or change target.
- CSV is now spreadsheet-friendly and scoped per asset/workload; use `--format csv-detail` for the previous one-row-per-action nested schema. [Output and migration guide](docs/outputs.md)
- Snapshot errors now explain how to collect a verified capture. The collector guide includes a strict per-repository count example for stale aggregates.

- The developer text names the confirmed workload and gives its specific review reason. The fictional no-fix example now points to its own package path.

- Inspector can use a private build dependency graph to identify which project brings in an installed package copy. A read-only npm query can supply the graph. [Setup and worked example](docs/installed-dependencies.md)

- For Inspector, Trivy and portable inputs, the private brief retains multiple reported fix versions so a developer can check which applies to their release. An explicit Inspector denial also withholds a conflicting target on the same identified copy.

- The private brief and detailed JSON show which packages pull in a vulnerable dependency when native Trivy reports the relationship. An explicit OS end-of-support flag prompts a vendor coverage check. [Package update guide](docs/installed-dependencies.md)

- The private brief explains catalog exploitation separately from a local attack and names the local reason for each shared change. The first-view trial now generates separate reader packets and a blank facilitator scorecard.

- Generate private ECR base-lineage maps from reviewed final-stage records, SLSA v1 statements and local OCI platform metadata. Saved runs accept the map with `connect --base-lineage`.

- Private ECS inventory and briefs distinguish task-definition revisions sharing an image digest and identify tasks with missing revision evidence. Existing exports still work.

- A saved setup can target multiple GitHub, GitLab and Jira projects. Choose local preparation, selected destinations or all destinations per run. Optional issue delivery keeps separate mappings and stops uncertain writes for reconciliation.

- Added a connection wizard and repeatable local runs. Teams can save their source, issue destination and optional first-observed SLA limits. Runs prepare a brief, evidence and optional private ticket draft.

- Added a checkout starter for the offline demo, private reports from local files, and an opt-in single-account Inspector capture. The AWS plan runs offline. Collection requires a named SSO profile, region, account and independent count.

- The demo opens with a plain-language brief for each displayed action. It identifies where to act, why and how soon, and what to verify. Private exports can select `--format brief --output PATH`.

- Private ECS inventory and JSON evidence preserve the number of distinct running tasks seen for each service, container and image digest. The converter records its capture scope and exclusions. [#11](https://github.com/jferlin-work/patch-raccoon/issues/11)

- Private text, Markdown and CSV link verified base builds to the package actions and image components they cover. Components without a verified rebuild remain visible.

- Private CSV and Markdown handoffs identify which workload is confirmed for each artifact and what to verify when deployment evidence is missing or out of date.

- Inspector now recognizes Python pins and matching installed metadata reported under `PYTHON`, and module manifests reported under `GO`. Compatible labels can identify one change or one disputed fix. Ambiguous executables and separate install roots stay distinct.

- The collection guide explains how to retry a count mismatch with a fresh, independently verified scope while preserving the last successful capture.

- Conflicting fix reports for the same package copy now route to verification at their original urgency. Private evidence retains each finding’s claim, and disputed versions are withheld from patch and base rebuild recommendations. [#14](https://github.com/jferlin-work/patch-raccoon/issues/14)

- The text summary lists verification steps beneath each displayed package action, so a replacement or rollout check stays with the patch it verifies.

- Urgent findings without a candidate fix now guide reviewers to the installed copy and vendor advisory. Verification steps distinguish an explicitly unavailable fix from an unknown version and explain how to check an approved temporary protection. [#9](https://github.com/jferlin-work/patch-raccoon/issues/9)
