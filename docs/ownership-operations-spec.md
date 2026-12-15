# Ownership, delivery, coverage and weekly operations

> Historical design spec. It describes acceptance criteria, not current setup or a release checklist. For current commands and limitations, use [the guides](README.md#find-the-right-guide).

Status: proposed contract, not a feature list. Keep implementation PRs and evidence receipts linked as they land. Baseline: Patch Raccoon #58. No live accounts, ticket destinations, or production jobs are enabled by this plan.

Existing behavior: [collection](collection.md), [inputs](inputs.md), [ticket delivery](ticket-delivery.md), [history](history.md), and [operations](operations.md). Those guides remain authoritative for current commands; this spec describes proposed changes.

## The operator's contract

A team should be able to answer: which approved scope was read, what ownership evidence exists, what fix should be routed where, what was actually sent, and which next check would prove the finding gone? A missing scope is **unknown**, never healthy. A matching image does not prove package execution; a platform match does not prove the running digest; no match does not prove an artifact is unused. Inventory and routing enrichment must not quietly alter the gate, priority, action IDs, or existing machine output. All new integrations are opt-in.

Keep provider credentials in the provider's established credential store or runtime injection, not in sidecars, plan bodies, arguments shown in logs, output, sample files, or CI. Use private file permissions and atomic writes. Preserve the last verified checkpoint when a run fails. Treat capture tags, destinations supplied by data, and ticket content as untrusted input. Never follow a URL or command from a capture.

## 1. Read-only resource tag receipts

Inputs are explicitly selected resource identities in one AWS account and region, and the operator's approved credential profile. Confirm the account before collection. Collect ECR repository resource tags and EC2 instance resource tags using only read permission; paginate where applicable. Provider image labels or tag names are not equivalent to AWS ownership tags. If image-scoped resource tags cannot be read with verified semantics, mark that coverage unsupported; never invent an empty tag set or inherit repository tags as direct image evidence.

Write fixed-name manifest and resource data files. The manifest binds account, region, UTC observation time, content SHA-256, row count, completeness of the requested supported scope and per-kind coverage. Keep four states distinct: complete, partial, unsupported, not requested. The receipt is incomplete if any requested kind is partial or unsupported; completed kinds can still be read on their own, and unrequested kinds do not invalidate it. The file digest establishes integrity, not the identity of whoever produced it; trust the operator-selected provenance. Fail closed on bad counts, contradictory identities, oversized inputs, unknown format or digest mismatch. A legitimate empty tag list on a confirmed captured resource differs from a resource not listed. A denied call, repeated cursor and interrupted write must not yield a complete receipt. Do not print tag values in errors.

## 2. Ownership and routing preview

* Map exactly named tag keys to owner, team, app, environment and criticality. Allow mapping by asset and fix family. Normalize only documented values. Use reviewed values for identities such as teams; never treat arbitrary tags as addresses, credentials, or destinations.
* Route separately for app dependency, base rebuild, host/AMI patch, bundled tool binary, unused-artifact **review**, and no-fix/exception. A rule can specify an approved destination alias, issue type, and labels. Ambiguous or unsupported action type stays unrouted; a default owner is not permission to send a ticket.
* Resolve tag owner first, then matching rule, then default triage owner. Make provenance explicit. Preserve explicit verified inventory values; where values disagree, report that fact rather than choosing silently. If conflicting tags block deterministic resolution, surface the conflict and keep the action in review. Assign no person from stale/future evidence. Report missing and conflicting owner tags as separate deduplicated review items with scoped asset counts, not vulnerability findings. Unknown coverage is separate from missing tags.
* Fill unpopulated environment and criticality only from valid mapped tag evidence, with source and timestamp. No implicit escalation or demotion. Repository-level evidence, when used for images, must be labelled as repository inheritance, not as an image tag.
* Initial delivery is a private offline preview. Require fixtures for exact/different accounts with same repository name, field precedence, values that conflict, absent and unselected resources, unbound image identities, stale/future input, all six fix families, and unchanged ranking and gate.

## 3. Destination checks and ticket confidentiality

* GitLab: support configured HTTPS origin plus a fixed, explicitly selected project. Provide an explicit read-only project check (not implicit contact on a dry run). Bind credentials and API calls to that origin; don't forward secrets on redirects. For commits require a project type and access that support confidential issues, request confidentiality and verify the result. If uncertain after a write, reconcile by stable marker; do not resend automatically.
* Jira: detect Cloud, Server or Data Center via authenticated, explicit read-only metadata. Report detected type; reject unknowns or mismatched setup. Support only tested deployment-specific endpoints and issue formats. Require a verified project issue-security level and an exact intended reader set before confidential writes, not a generic claim that a project is private. Explain if the destination cannot confirm the security level. GitHub must use a verified private repository by default, not an assumed issue-level privacy setting.
* Default payload is reference-only/minimal. Package-and-fix is a separate explicit level. Full evidence is a separate opt-in for a verified private destination and uses a documented field allowlist, not original exports, credentials, user/person tags, absolute file paths or unredacted raw records. If the capability or privacy guarantee is absent or ambiguous, refuse to write. A deliberate public opt-out never permits private evidence. Preview works offline and shows proposed exact fields, not credential material.
* Fixtures: local synthetic transport for all deployment types, certificate/HTTPS/origin/rejected redirect behavior, read-only project check, missing permission, unsupported confidentiality, host change, detail redaction, security level mismatch, uncertain write reconciliation, and no real issue creation.

## 4. Ticket plan, cap and lifecycle

1. Select only reviewed destination/route and minimum priority. Group within the same approved destination and evidenced scope. Use verified change target when present; otherwise use normalized package, scanner-supported fix and remediation surface with scope/evidence compatibility. Don't group incompatible versions or repairs, or collapse advisory-specific evidence. Keep underlying action IDs and stable membership in the private plan. Produce a deterministic candidate order and a cap with counts for each hold reason. Report distinct observations versus tickets so their sums are not confused.
2. A plan must bind its evidence and policy fingerprints, destination, detail level and selected membership. A changed plan or stale observation needs review. Applying is separately invoked, with explicit approval, privacy check and recovery state. No shared mapping across destination identities. Persist ticket ID/marker only after a verified receipt; if outcome is uncertain, reconcile remote marker before retrying.
3. Plan a single idempotent **verified gone** note only after a newer verified-equivalent same-scope complete capture proves matching findings absent. A filter, failed account, ineligible scan, deletion from inventory alone, or rekey without proof is not absence. If the action is reduced, report that amount and leave the original ticket open. Never close a ticket automatically. Test reproducible note identity across retries, finding reappearance, partial windows and races.
4. Retirement review is opt-in and non-destructive. Include known push/pull ages, lifecycle status, retention/protected flags and verified owner source. State what is unknown. An unmatched asset is a candidate for review, never deletion. No cloud action can originate from the ticket flow.
5. No-fix exceptions need a named owner and valid review/expiry date. Flag overdues relative to the evaluation timestamp, independent of operating-system timezone. Keep ticket creation opt-in and distinct from mitigation, retirement or proof of fix. Test date boundaries, conflicting owners and missing dates.

## 5. Multi-account coverage, rollup and environments

Set an explicit expected set of account/region scopes. Use an authorized delegated reader with account filters and independently checked totals, or separate per-account captures with explicit profile selection. Do not silently enumerate or assume roles from report values. Bind each input to account, region, time range, integrity and source completeness; reject duplicates and mismatches. Show missing, denied, stale and verified scopes separately. Partial batches may have descriptive statistics for readable scopes, but cannot produce fleet-wide completeness, clean attestations, or verified-gone transitions. Freshness is declared once at a fixed evaluation time; do not mutate historical captures.

Roll up scopes by owner, team or account with unknown/conflict buckets and provenance. Distinct finding identity includes provider/account/region so a CVE in multiple scopes does not collapse unrelated findings. Retain original action IDs, asset membership and contribution counts; do not sum overlapping package observations as distinct findings. Compare environments by compatible change fingerprint (fix kind, package/ecosystem, supported candidate and comparable surface). An absent environment stays unknown unless coverage is sufficient for the stated comparison; never infer production presence from a repository name or from another environment. Show which environments and counts are evidenced, not a cross-environment change or ticket authorization. Reuse offline receipts instead of exporting sensitive source data. Test mixed accounts, overlapping regions, duplicate/backdated/out-of-order inputs, partial coverage and same package with distinct candidate fixes.

## 6. Weekly workflow and health

The operator chooses a schedule and separately approves any write-enabled destination. Default runs collect, check completeness and freshness, rank, compare with the previous verified compatible run and produce a ticket preview. Optional sync must use the explicit reviewed apply mechanism, after validation and destination privacy checks. Do not start a cron or cloud task in this PR.

Use an owner-only state directory, single-run lock, deterministic run IDs, immutable receipts, verified checkpoint pointer and documented retention. Retention keeps the last known-good snapshot, comparison partner, and unresolved remote-write receipts. If a run fails, preserve partial work and leave previous untouched; recover by checking the lock owner and uncertain delivery receipt before rerunning. Do not delete an active lock or retry an unverified remote write. Use separate alerting for a missing scheduled receipt, because a job that never started cannot report failure itself.

Health JSON should record schema version, scheduled/started/completed times, run ID, per-stage status and safe failure code, input IDs/hashes, observations and freshness, expected/read/failed accounts, comparison baseline, and tickets created/updated/held with explicit unknown current counts if not verified. Provide an offline health check against expected cadence with a grace period. E.g. fresh complete is distinct from partial, failed, missed and duplicate skipped. Tests cover clean run, stale inputs, lock contention, partial scope, retry, expired receipt and preserved checkpoint. A receipt does not prove the schedule is installed.

## Delivery order and merge gates

| PR slice | Independent proof before integration |
| --- | --- |
| Tag receipt collector | Mock official read call shapes and exact scope/coverage receipt; denied/missing and image-tag semantics |
| Ownership and routing preview | Same fixture from collector and resolver; precedence, conflict and provenance without rank drift |
| Destination/privacy foundation | Mock hosted/self-hosted edition, transport, detail allowlist and fail-closed restrictions |
| Ticket planning/lifecycle | Deterministic grouping/cap and dry-run evidence; no auto-close or deletion; full negative controls for verified gone |
| Multi-account capture index | Exact per-scope binding, verified totals/checksums and partial-result reporting |
| Account/team/owner rollup and environment view | Known counts and identities on multiple fictional accounts with partial/future and incompatible-fix cases |
| Ops recipe and health | Local run/expiry/lock/recovery tests. Wire write opt-in only after destination and ticket guarantees exist |

Independent development may run in parallel, but test the actual combined contracts before wiring a live delivery path. Each PR should pass a clean offline CLI run, relevant fixtures, full repository checks and independent review on the exact candidate before hosted checks and merge. Recheck landed tree. Use one required hosted test workflow for the reviewed revision. No paid CI, data publication, production release, or live destination setup follows from merging the code. First operator acceptance and real provider checks are separate milestones.
