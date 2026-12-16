# Weekly Inspector preview and deadline check

Use a private operator-controlled host, a pinned `patch-raccoon` installation, and a dedicated working directory, not public CI. Nothing here installs a job.
The weekly command can collect read-only Inspector pages or replay a local capture. It ranks the
capture, compares it to the last successful preview and prepares private
tickets. **It never contacts a tracker.** Delivery is a separate, gated stage.

Choose **one** workflow. For an owner review with tags and workload exports, start with the [guided pilot](#guided-pilot). For a basic preview use the [baseline](#establish-a-baseline-once). Only after manual review consider [scheduling](#run-every-monday). [Read a receipt](#read-a-receipt-and-hand-off-to-delivery) · [Recover a failed run](#state-retention-and-recovery)

```mermaid
flowchart LR
    A["1. Scoped Inputs\n(Verified Inspector capture +\noptional ECS/K8s & tag receipts)"] --> B["2. Weekly Preview\n(patch-raccoon weekly run\nranks, compares & hashes)"]
    B --> C["3. Independent Monitor\n(patch-raccoon weekly check\nverifies slot & SHA-256)"]
    C --> D["4. Separate Human Gate\n(Review shortlist privately;\nno automatic ticket writes)"]
```

## Guided pilot

**Scope prerequisite:** dev and prod must have different, approved account/region
pairs for this pilot. The weekly collector and `brief.txt` cover the whole saved
pair, not just the inventory's cluster or the tag roster. If both environments
share a pair, or the intended readers cannot see the entire pair, stop. Separate
setup names do not provide isolation, and an unscoped brief is not safe to send.

Set the approved profile, region and account. Use the [same capture requirements](#establish-a-baseline-once) but **do not bootstrap a basic preview first**. From the private checkout, save a new setup once per environment (dev shown):

```sh
umask 077
patch-raccoon connect --source aws --profile "$PROFILE" \
  --region "$REGION" --account "$ACCOUNT" --destination none --save pilot-dev
```

Add a top-level `guided` field in `private/pilot-dev.json`, retaining the generated fields. This example shows only the addition:

```json
{
  "guided": {
    "provider": "ecs",
    "tag_scope": "private/dev-tag-scope.json",
    "routing_policy": "private/dev-routing.json",
    "workload_context": "private/dev-context.json"
  }
}
```

Use `"provider": "kubernetes"` and add `"cluster": "reviewed-cluster-label"`
for Kubernetes. Use the [reviewed tag roster](resource-tags.md) and
[private routing policy](resource-tags.md#routing-and-owner-precedence). These files and the optional
context are part of the setup identity; if the approved scope or routing rules
change, use a new baseline rather than silently comparing unlike runs.
A saved local `kev` path is optional; record its version and date each week.
Missing KEV data cannot prove a finding is not known exploited. Do not set a
separate `workloads` path with guided mode.

`workload_context` is optional. Its shape is
`{"workloads":[{"workload":"exact generated label","owner":"build-team","change_target":"reviewed/build"}]}`.
Copy labels from the first private `workloads.json` or the converter's output
and verify the owner and exact shared change target before signing off on the
setup. Environment, criticality, exposure, and privileged may also be supplied as
reviewed context. The overlay cannot set a digest, timestamp or deployment
state and never invents a row. No shared change target is guessed from tags.
If bootstrapping without the context to learn labels, use a separate scratch
setup name so its result is not the pilot baseline.

### Run the command

For each scope, organize the fresh exports in a private per-run folder:

- `capture.json` contains only `{"observed_at":"<real ISO timestamp with offset>"}`.
- ECS: complete `describe-*.json` batches and optional `listed.json` from
  [ListTasks/DescribeTasks](workload-inventory.md#capture-one-cluster-with-the-aws-cli). Include the list to reconcile scope.
  Kubernetes: the complete `pods.json` from the [reviewed context and namespace scope](workload-inventory.md#capture-pods-in-one-approved-namespace).
- Offline: `resource-tags/` contains the complete private collector receipt for
  the reviewed roster. `--collect` runs the existing read-only Inspector and tag
  collectors with the saved profile, but still consumes the supplied workload
  exports. It requires a fresh independent count with `--expect-total`.

For the first verified offline preview, use the new capture and inputs together:

```sh
patch-raccoon weekly run pilot-dev --bootstrap \
  --capture private/dev-week1-inspector --guided-inputs private/dev-week1-inputs
patch-raccoon weekly check pilot-dev --within-hours 1
```

Next week replace **both** paths with the new captures, reuse the setup and omit `--bootstrap`.
Run dev and prod separately. Do not point either setup at the other's inputs.
The receipt locates the hashed `brief.txt`, `workloads.json`, tag receipt,
`routing.json` and `pilot-review.json`. `patch-raccoon weekly check`
verifies their hashes and the saved setup. No apply-ready ticket file is made.

### Two weekly runs, then decide

1. Week 1: record the baseline for both scopes and time active triage. Review
   dev first and inspect prod as a preview until its owner approves the exact
   scope and delivery. Review coverage gaps, withheld routes and the exact
   authorized audience before sharing a scope-specific brief privately.
2. Review all P1s and at most one largest non-P0 group on digest-confirmed
   running images per environment, ordered by distinct findings then images.
   Every scope of that optional group must be digest-confirmed and its owner
   and route resolved. If the largest is already P1 it appears once. Do not
   substitute a platform inference. A conflict, missing route, or verification-only item needs
   manual resolution or a review-only decision, never a silent downgrade.
   P0 is surfaced separately for immediate human escalation outside this
   limited batch, not dropped. The selected candidates are **not** approved
   deliveries. A person authorizes and sends only the agreed shortlist.
3. Week 2: repeat with fresh captures and the same scope. Record **distinct
   findings on digest-confirmed running images**, **pilot tickets actually
   closed**, and **active triage hours** per environment and week. Store actual
   tracker closure receipts and verify replacement evidence separately.
   ACTIVE-only rows disappearing, expired coverage, or a missing workload
   match are not remediation or ticket closure. Blank means not measured.
4. Stop after the second run; use owner feedback and measured outcomes to
   decide whether to extend. Keep feature development frozen after this
   guided workflow and the bundled Go component fix. Do not add features
   on the strength of a synthetic run or more output alone.

## Establish a baseline once

Use one setup per account, region and policy. This example is fictional.
Replace the profile, region and account with an authorized scope. Keep the
working directory fixed and the input and output on private storage.

```sh
umask 077
cd /srv/patch-raccoon
patch-raccoon connect --source aws --profile example-reader \
  --region us-east-1 --account 111111111111 --destination none --save team
patch-raccoon weekly run team --bootstrap --capture private/first-capture
patch-raccoon weekly check team --within-hours 1
```

For a delivery preview, replace `--destination none` at setup with a
[configured private target](ticket-delivery.md), for example
`--target github:sample-org/review`. Choose this before the baseline.
Team policy, workload inventory and a digest map are optional. The helper
rejects other saved inputs rather than silently ignoring them. For this basic setup the fingerprint covers the configuration, not the bytes of referenced files. Guided mode additionally binds its reviewed setup inputs.
Publish new inputs atomically at the same paths; do not edit them during a run.

The capture must have the exact filters generated by
`patchqueue.inputs.single_account_inspector_filters` (`single_account_filters`): one EQUALS rule on each of `awsAccountId`,
`findingStatus=ACTIVE` and `findingType=PACKAGE_VULNERABILITY`. Require a
fresh, **independent** `expectedTotal` for this account and region, including
when it is zero. Use the [collector's counting instructions](collection.md).
Never set it from the returned page count or copy last week's number.
A delegated reader can do this once per member. One green setup cannot
stand in for a fleet; check every member against a separate expected roster.

## Run every Monday

The following commands illustrate a basic setup (`team`). A guided setup also needs `--guided-inputs` with a fresh matching bundle on every run. Do not automate a pilot without approval.

Set `SLOT` from the scheduler's **intended** Monday start, such as
`2026-12-14T02:00:00Z`. Use the exact same UTC slot for a retry and for
the independent check; derive it from the schedule, not the worker's output.
Start collection at or after that instant. Supply a new slot each week.
Ad hoc previews may omit `--scheduled-at`; they cannot satisfy a slot check.

1. On a collection host, obtain the independent count for this week's exact
   scope. If count acquisition or authorization fails, fail the collection job.
   Do not reuse an older capture as this week's input. Use a per-run private
   directory and a read-only role. The preferred handoff for an unattended
   runner is a verified capture directory with no cloud credentials in the
   ranking job. Set `CAPTURE` to a **new** destination, and provision the
   matching filters in `private/filters.json`:

   ```sh
   set -eu
   umask 077
   cd /srv/patch-raccoon
   patch-raccoon collect --filters private/filters.json \
     --region "$REGION" --destination "$CAPTURE" --expect-total "$EXPECTED_TOTAL"
   ```

2. After a successful collection, pass the completed directory to the
   ranking host. From the same private working directory as the baseline:

   ```sh
   set -eu
   umask 077
   cd /srv/patch-raccoon
   patch-raccoon weekly run team --scheduled-at "$SLOT" --capture "$CAPTURE" --max-age-hours 24
   ```

   **Alternative, not a second job:** on a host with an approved, already
   active SSO role profile and the independent count, use
   `patch-raccoon weekly run team --scheduled-at "$SLOT" --collect --expect-total "$EXPECTED_TOTAL"`
   instead of steps 1–2's collector and replay. This explicitly allows the
   existing read-only AWS CLI calls under the same writer lock. It cannot
   renew an expired SSO login. Either input mode accepts `--bootstrap` only
   for the first successful preview. Never put that flag in the schedule.

3. Rank and compare use the same [snapshot checks](history.md) as
   `--previous`. Counts, checksums, page order, account, region, filters and
   time ordering must hold. A repeated or overlapping capture fails. A
   policy-version change can prevent action comparison; inspect
   `comparison` before relying on a delta. Absence in ACTIVE-only data does
   not prove resolution: it can reflect expired scan eligibility, removed
   assets or findings omitted by an ACTIVE-only filter. The run does not
   check scanner coverage, send a “verified gone” note or verify remediation.
   The run rejects future or stale collection windows,
   future finding updates, and empty, stale or future supplied inventory. Every
   supplied inventory and digest-map row must match the setup account and region.
   The capture age limit is 1–167 hours, default 24. Inventory uses the
   policy's context window at ranking time. Old or missing finding updates
   are reported separately: an old, still-open finding can be freshly collected.

4. Use a separate deadline monitor, ideally outside the collection job's
   failure domain. Example: schedule the producer Mondays at 02:00 UTC and
   the following check at 05:00 UTC. Set each scheduler's timezone explicitly.
   Require this week's start, not merely any success in the last seven days.

   ```sh
   cd /srv/patch-raccoon || exit 3
   patch-raccoon weekly check team --scheduled-at "$SLOT" --within-hours 4
   ```

   Alert privately on nonzero exit, missing/malformed output, timeout or
   *absence of the monitor's own heartbeat*. The check neither creates state
   nor collects data. It checks the newest attempt for that exact slot, not the
   last green one; an ad hoc run cannot mask a scheduled run or vice versa. It
   rechecks the setup fingerprint, capture age and private output hashes.
   A run still marked running at the deadline needs investigation. The time
   window limits elapsed time from the requested slot to the check (or from
   the latest start when no slot is specified). Run on the due day, not hourly.

## Read a receipt and hand off to delivery

Save each command's single stdout JSON line and process exit status in a
private scheduler log. No terminal scraping is needed. Treat all receipts as
private operational data, not as the public metrics schema.

| Field | Meaning |
| --- | --- |
| `run_id`, `started_at`, `finished_at`, `stage`, `status`, `exit_code`, `failure` | UUID, UTC clocks, last phase and safe failure category. An interrupted job has no recorded final exit. |
| `scheduled_at`, `slot_id`, `phases` | Optional UTC slot and deterministic SHA-256 key over the setup name and normalized slot. A new attempt gets a new run ID. Phases list the work attempted and whether it passed, failed or was still running. |
| `inputs`, `accounts` | Source, manifest and supplied inventory file hashes, capture start and completion, age limit, collection vs. newest update age, inventory state, exclusions and expected/verified account counts. Resolve the account via the saved setup, not a public log. Verified scope does not imply all resources are scanned. |
| `assessment` | Scanner coverage and remediation are both `not_checked`, independent of capture verification. |
| `output`, `sha256`, `previous_run_id`, `comparison` | Directory under `private/`, reviewed artifact hashes, optional prior ID and baseline or comparison status. Raw captures use their own manifests. |
| `tickets` | Mode `preview`. Created and updated are zero because no sends were attempted. Planned and held back count distinct action proposals once, not once per destination. Null means planning did not finish. |

`run` returns 0 for a complete **preview**, 2 for a handled failure,
or 4 when the slot has already completed. A duplicate is skipped **before**
collection and identifies the original `completed_run_id`. It does not create
a second success or replace the earlier receipt. Use `check` to verify that
result. A failed or interrupted slot can be retried under the same key. If the
writer is busy or storage is unavailable, the failed attempt is reported to
stdout only; watch the producer's exit too. Invalid command syntax exits 2
before a run. `check` returns 0 for `ok` or 3 for `missing`, `incomplete`,
`missed`, `stale` or `invalid`. Read the nested `latest.run_id` and match it to the producer’s receipt when available.

**Optional separate sync stage.** Keep this disabled until the destination
owner explicitly approves the audience, payload, grouping and cap. Require
a fresh `check` result with the exact producer `run_id`, `comparison=compared`
and a trusted private output directory. Set `RUN` to `private/` plus that
receipt's `output`, never a glob for the newest directory. Review the plan:

```sh
patch-raccoon tickets team --run-dir "$RUN" --only "$TARGET"
```

Only for an approved, compatible, allowlisted plan and an explicitly selected
private destination, use the [existing writer](ticket-delivery.md) on the
delivery host with its own identity and persistent state:

```sh
patch-raccoon tickets team --run-dir "$RUN" --only "$TARGET" --apply
```

This is the existing per-action plan, **not** a grouped/capped sync.
Never feed a grouped draft to the legacy writer. If the required privacy
preflight, routing, minimum priority or cap cannot be enforced, stop at
preview. Do not use an anonymous-access denial as proof of issue-level privacy.

For an integrated delivery job, require a separate delivery receipt bound to
the preview ID, plan hash, exact destination and writer ledger. Populate
created and updated from confirmed writer outcomes; track unchanged, held,
pending and failed separately. Mark missing or ambiguous receipts incomplete.
Do not parse human console output as a transaction log. The preview baseline
is not a successful-delivery fingerprint. This helper does not implement or
enable that delivery adapter.

## State, retention and recovery

- Keep `private/team.json`, `private/weekly-team/history.sqlite3` (one JSON
  receipt per admitted attempt) and `private/weekly-team/writer.lock` on a
  single trusted local filesystem. The SQLite lock releases on process death.
  Do not delete it to bypass a busy writer. Only a complete receipt committed
  after output publication advances the comparison baseline.
- Retain the last successful `private/run-*/` in full, including
  `snapshot.json`, `queue.json`, `brief.txt`, any drafts and collector capture.
  Keep externally collected captures by reference in the scheduler log.
  Example policy: retain 13 weekly evidence sets, the comparison partner of
  the last success, and all unresolved handoffs.
  Rotate older unreferenced evidence only after a verified backup. Keep the
  small history database, lock files and `private/ticket-state/` outside
  rotation. Back up databases while idle or with SQLite's backup API.
- After a crash, first stop overlapping jobs. Inspect the last recorded
  stage. A renamed directory without a committed receipt is not a baseline.
  Quarantine orphaned directories and abandoned `.start-*` staging files
  once no writer is active. Preserve the evidence; do not guess at a pointer.
  Correct the cause and rerun the most recent **uncommitted** valid capture
  if still fresh, or collect a new one. If state was lost or altered, restore
  from a verified backup. For an intentional scope or setup change, start a
  new named baseline; never force the old comparison.
- A tracker timeout can follow a successful remote write. Stop that target,
  preserve the ledger, and [reconcile the exact receipt](ticket-delivery.md#retries-and-ambiguous-outcomes)
  before retrying. Never resend blindly, advance a failed delivery fingerprint,
  auto-close a ticket or infer that no findings exist from a missed run.

Completed run receipts include private aggregate `run_metrics` and `trend` values.
See [history metrics](history.md#track-workload-coverage-and-how-much-grouping-helps)
for denominators and why an unknown share is not zero.

The input health receipt also explains workload evidence gaps and retains the
sanitized, converter-reported scope, observation time and unusable digest count
when present. A publisher date is not a download time. Record the date, hash and acquisition time of [local feeds](collection.md#3-supply-local-threat-intelligence); a failed refresh is not a negative finding. There is no automatic feed updater.
