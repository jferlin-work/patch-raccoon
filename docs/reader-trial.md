# First-view reader trial

Use this companion to the [private pilot](pilot.md) to test whether a first-time reader can choose and verify work from the CLI's first view. This is a protocol. The cases are fictional. Human comprehension and elapsed review times remain unmeasured.

## Participant sheet

Give each reader one output format and one case packet at a time. Ask the same questions for each proposed change:

1. What did the tool find, and where would you act?
2. What would you do first, how soon, and why?
3. What would you check to decide whether your action worked? What can you already establish from this output?

“Cannot tell from this view” is a valid response. Let readers answer in their own words. Do not explain the codes, suggest a deadline, show the README's worked answers, or offer a developer view during this first pass.

## Pair the readers

Recruit two first-time readers with comparable experience per pair. Randomly assign one the brief and the other developer text. Give them independently labeled packets with the same source cases, order, commit and time budget. Keep format names, the facilitator key, worked README examples and JSON out of the packet. Keep readers separate until their answers are recorded. These views start from the same queue but may show different decisions under the card or row limit. Do not count an undisplayed action as a wrong answer. Compare comprehension on common decisions and report visibility differences separately.

For additional pairs taking the handoff exercise, alternate which held-out text case comes first. For the rollout exercise, alternate whether the first packet has lineage. Keep the before and after snapshots chronological. Only first exposure to a case counts toward the unaided result. Later answers after seeing another view or a named build are follow-up observations.

## Facilitator setup

From a clean source checkout, generate one pair's materials from the real offline CLI. Use a new output directory under a private location.

```sh
mkdir -p private
python3 -B -S tests/make_reader_trial.py private/reader-pair
```

Give one first-time reader only `reader-A.zip` and the other only `reader-B.zip`. The basic packet contains neutral instructions and one held-out context case. Keep `facilitator.zip` private. It contains the randomized format assignment, frozen analysis times, source revision, output hashes, displayed JSON actions, this key and a blank CSV scoring sheet.

From a downloaded source archive, supply `--archive-revision FULL_SHA` after independently checking the source revision. The facilitator manifest labels an operator-supplied revision. The program refuses an absent archive revision, a dirty Git checkout or an existing output directory.

**Onboarding is a separate exercise.** The README explains the demo outcomes, so the facilitator-only `optional-onboarding.txt` captures the actual `start.py` demo for a setup check. Do not show it during the held-out trial. Use a different cohort to test discovery and first run, or show onboarding only after recording the held-out responses. Keep onboarding observations separate from the comprehension scores. The legacy `--order quick-start-first` flag is accepted as an alias for context-first and does not include the demo in blind packets.

**Read the private manifest.** `assignment.json` schema `patch-raccoon.reader-assignment.v2` records ordered `decision_units` per reader and case: one card, one developer-text row, or one selected spreadsheet action. Each unit lists `action_ids` actually attached to that decision and any `hidden_sibling_action_ids` not shown on a combined card. IDs mentioned only in a summary, a diagnostic, or the urgent-overflow header are not decisions. `displayed-actions.json` remains keyed by case filename and now contains the union of actions displayed to either reader. Use the manifest, not that union, to locate a reader’s score rows.

Record the agreed time budget and comparable display conditions privately before starting. Use the prefilled reader, case and action ID to locate each row in `scores.csv`. All response and score fields start blank. After the session record attempted status, first exposure, help, elapsed seconds, the reader's own answer and the five scores. Mark unresolved answers explicitly. An empty sheet records zero observations.

Start the timer when each packet is first displayed. Record the time spent on each action until the reader gives a supported answer, identifies a missing fact, or reaches the agreed time limit. Preserve unanswered items. After recording the first pass, offer the developer report and record any revised answers separately.

## Add the queue and spreadsheet exercises

Use `--handoff` for the [issue 35](https://github.com/jferlin-work/patch-raccoon/issues/35) follow-up. It adds a ranked queue and a separate CSV case. Use `--order priority-first` on alternating pairs to put the queue before the context case. To replay the designated candidate, run the current generator against a trusted clean checkout of the earlier CLI. The following commands use an existing local commit and leave the two checkouts separate.

```sh
mkdir -p private
candidate=$(mktemp -d)
git worktree add --detach "$candidate" 03b14edce2c676f3f6d1aa577b83b8a3df5fe9d8
python3 -B -S tests/make_reader_trial.py private/handoff-pair --handoff --candidate "$candidate"
git worktree remove "$candidate"
```

Omit `--candidate` to test the current checkout in a separate session. The generator executes the selected checkout’s CLI, including its quick start and renderer projection. Only run code you trust. The pinned historical candidate above uses its verified one-row-per-action selection, labeled `known legacy renderer`. For any other older candidate without the projection, use the original generator from that revision to reproduce its packets; the new generator refuses to guess. In `assignment.json`, verify `revision` for the tested CLI and `generator_revision` for the fixtures and protocol. Preserve both with the output hashes. Check that the key matches this version before inviting a reader.

Record first-pass answers for both text cases before opening the spreadsheet case. Both readers receive the same filtered spreadsheet for an independent case. Score it separately from the text comparison. The scorecard has one row per reader and displayed action ID. When a card contains several IDs, record the shared response once or cross-reference it; do not treat those rows as independent decisions or require facts hidden on that card. Record any wrong workload, incorrect urgency or missed scope in that row. For the supplied cases, the expanded pair has 14 unscored rows and zero observations until readers respond.

## Facilitator key

Before inviting a reader, compare the following expectations against the detailed report at the recorded commit. Match the text and JSON by action ID. A missing answer in the first view is a presentation finding. Preserve it in the score even when the JSON makes the answer obvious.

| Case | Expected decision and evidence |
|---|---|
| `amber-wheel` | Review. Installed metadata identifies the affected copy in the image used by `sample-1`. High scanner severity warrants review. Inventory is fresh, private and nonproduction, with a low EPSS score and no KEV match. High severity alone explains this review. Score identification of that reason. The feed scores and inventory fields are facilitator context. Check the candidate update and replacement digest. |
| `fern-wheel` | Review. Installed metadata identifies the copy used by `sample-2`. With an elevated EPSS score, the missing production/nonproduction classification can change urgency. Holding everything else constant, production gives Next and nonproduction gives Plan. Credit the reader for identifying the missing production status and checking it for this workload. The forecast and alternative priorities are facilitator checks. |
| `maple-wheel` | Put this next in line. The supplied catalog marks the advisory as known exploited. The requirements file declares a version in the image used by `sample-3`. Verify the installed copy and version before committing to a runtime patch. Deployment alone cannot establish installation or execution. |

### Handoff case key

- In the ranked case, `spruce-lib` on `river` comes first at P0. The catalog and public deployment establish urgency. No fix is reported. Check the installed copy, vendor guidance and any approved temporary protection before claiming mitigation.
- `cedar-lib` covers two findings on two confirmed images for `lake` and `hill`. One shared change to `sample/cedar` can address both. Verify the candidate version, replacement scans and both workloads’ running digests. Confirmed deployment places it ahead of the unmatched `pine-lib` in the same P2 tier. That Critical finding still needs inventory and review. Image deployment alone leaves package execution unknown.
- In the spreadsheet case, `linden-lib` has one proposed update to 1.2.4 for `sample/grove`. The two rows share an action ID. The action is P1 because `north` is P1. The local priority for `south` is P2. Verify both replacements independently. Count the two findings and assets once from the primary row. `west` belongs to a different target and is absent from the handoff. Read the listed scope reasons as evidence. Do not require a reader to infer attributes absent from the CSV.

The labels indicate relative urgency. None of these inputs supplies a due date. Accept equivalent language and distinguish a proposed patch from evidence that it shipped. If a reader needs the developer report to identify a workload, reason or check, record which fact the first view failed to convey.

## Record and interpret the trial

Keep a private row per reader and action with a pseudonymous reader code, commit, case, action ID, elapsed seconds, and their answer. Score each of the five dimensions (what, where, why, how soon, verification) as correct, incorrect or unresolved. A reader correctly identifying the missing fact in a case designed with a gap earns credit. “Unresolved” means the reader could not answer a question that the first view should support. Record any request for help and the first incorrect inference verbatim, including an invented deadline or unsupported claim of protection.

Report readers and decisions attempted, the number correct on all five dimensions without help, the dimensions missed, and median elapsed time separately for resolved and unresolved responses. When views differ, report the number of visible decisions and shared action IDs before comparing comprehension. Small trials can reveal specific failures. Report their denominators and withhold claims about operational benefit. Preserve the first-pass record when retesting revisions with new readers.

A cold agent rehearsal can expose ambiguous fields or fixtures. Give each fresh agent only its assigned packet, score after answers are recorded, and label all results as mocks. Keep those results outside the human scorecard. Use new blinded packets for a revised CLI and retain the original revision with each first-pass record.

**Human acceptance remains pending.** Use the same five dimensions and time budget for both views. Compare paired results for the same case. Count readers and pairs separately from actions. Before accepting the first view, obtain unaided first-exposure answers that identify the change, workload or explicit scope gap, reason, relative timing and verification for every required case. Treat a wrong target, invented deadline, or unsupported claim of execution, rollout or protection as a failed case. Record all misses and unresolved answers, revise the view as needed, and retest failed cases with new readers. Report time as observed, without a speed target. CLI replays only verify the facilitator key.

## Paired rollout and base-build cases

From the repository root, use a fresh trial directory. This creates fictional raw inputs for the same service and container at two times. The second capture includes one repeated task observation. Generate brief, developer text and answer-key JSON for each capture, with and without lineage.

```sh
umask 077
trial_dir=$(mktemp -d)
python3 -S tests/make_reader_rollout.py "$trial_dir/input"
for phase in before after; do
  capture="$trial_dir/input/$phase"
  stamp=$(cat "$capture/observed-at.txt")
  python3 -S -m contrib.ecs_inventory "$capture"/tasks-*.json \
    --listed-tasks "$capture/listed.json" --observed-at "$stamp" \
    --output "$trial_dir/$phase-inventory.json" > "$trial_dir/$phase-converter.json"
  rollout_view() {
    python3 -S -m patchqueue --findings "$trial_dir/input/findings.json" \
      --workloads "$trial_dir/$phase-inventory.json" --as-of "$stamp" "$@"
  }
  for format in brief text json; do
    rollout_view --base-lineage "$trial_dir/input/lineage.json" --format "$format" \
      --output "$trial_dir/$phase-bound.$format"
    rollout_view --format "$format" --output "$trial_dir/$phase-unbound.$format"
  done
done
```

Give both readers in a pair the same lineage condition for their first packet, in their assigned formats. Ask which workload ran each digest at each observation, what changed, which build the reader can justify changing, and how they would check the result. Use a fresh pair for first-exposure evidence on the other lineage condition. Disclose the alternate condition and developer JSON only after recording first-pass answers.

In the facilitator key, the seedling service’s worker has three distinct running tasks at each observation. The digest ending in `a` moves from two tasks to one. The digest ending in `b` moves from one to two. The repeated observation contributes no additional task. Both digests still have the same fictional OS package finding. Verified lineage links both artifacts to one proposed base rebuild and two ordinary package actions. With lineage omitted, the layer match alone does not establish a shared build. Neither capture establishes the completion of a fix or a rollout.
