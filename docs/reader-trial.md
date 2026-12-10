# First-view reader trial

Use this companion to the [private pilot](pilot.md) to test whether a first-time reader can choose and verify work from the CLI's first view. This is a protocol. The cases are fictional. Human comprehension and elapsed review times remain unmeasured.

## Participant sheet

Give each reader one output format and one case packet at a time. Ask the same questions for each proposed change:

1. What did the tool find, and where would you act?
2. What would you do first, how soon, and why?
3. What would you check to decide whether your action worked? What can you already establish from this output?

“Cannot tell from this view” is a valid response. Let readers answer in their own words. Do not explain the codes, suggest a deadline, show the README's worked answers, or offer a developer view during this first pass.

## Pair the readers

Recruit two first-time readers with comparable experience per pair. Randomly assign one the quick-start brief and the other the existing developer text. Give them independently labeled packets with the same cases, order, commit and time budget. Keep format names, the facilitator key, worked README examples and JSON out of the packet. Keep readers separate until their answers are recorded. These two views use the same ranked actions, so the comparison measures presentation.

For additional pairs, alternate which case packet comes first. For the rollout exercise, alternate whether the first packet has lineage. Keep the before and after snapshots chronological. Only first exposure to a case counts toward the unaided result. Later answers after seeing another view or a named build are follow-up observations.

## Facilitator setup

Use the same candidate commit, frozen inputs and display width for every participant. Record the commit locally. Run from the repository root. The first case uses the documented quick start. The second adds three fictional findings to distinguish kinds of evidence that can receive similar timing labels. Keep the developer reports and this page off the participant's screen.

```sh
umask 077
trial_dir=$(mktemp -d)
git rev-parse HEAD > "$trial_dir/commit"
python3 -S -m patchqueue --demo --top 2 > "$trial_dir/first.txt"
python3 -S -m patchqueue --demo --top 2 --format text > "$trial_dir/first-legacy.txt"
python3 -S -m patchqueue --demo --top 2 --format json --output "$trial_dir/first.json"

PYTHONPATH=tests python3 -S - "$trial_dir" <<'PY'
import json
import sys
from pathlib import Path
from make_demo import ECR, cve, finding, target

out = Path(sys.argv[1])
findings, workloads = [], []
for n, package, digit, advisory, severity, environment, exposure in (
    (1, "amber-wheel", "a", 1, "HIGH", "nonprod", "private"),
    (2, "fern-wheel", "b", 21, "MEDIUM", "unknown", "private"),
    (3, "maple-wheel", "c", 20, "HIGH", "prod", "public"),
):
    image = f"sample@sha256:{digit * 64}"
    path = ("/app/requirements.txt" if n == 3 else
            f"/app/site-packages/{package.replace('-', '_')}-1.2.3.dist-info/METADATA")
    findings.append(finding(n, image, kind=ECR, package=package, manager="PYTHON", arch=None,
                            path=path, advisory=cve(advisory), severity=severity, image_count=1))
    workloads.append(target(image, f"sample-{n}", kind=ECR, owner="sample-team",
                            env=environment, exposure=exposure))
(out / "scan.json").write_text(json.dumps({"findings": findings}))
(out / "inventory.json").write_text(json.dumps({"workloads": workloads}))
PY

second_view() {
  python3 -S -m patchqueue --findings "$trial_dir/scan.json" \
    --workloads "$trial_dir/inventory.json" --kev examples/kev.json \
    --epss examples/epss.csv --as-of "$(cat examples/as-of.txt)" "$@"
}
second_view --format brief --output "$trial_dir/second.txt"
second_view --format text --output "$trial_dir/second-legacy.txt"
second_view --format json --output "$trial_dir/second.json"
```

Start the timer when each packet is first displayed. Record the time spent on each action until the reader gives a supported answer, identifies a missing fact, or reaches the agreed time limit. Preserve unanswered items. After recording the first pass, offer the developer report and record any revised answers separately.

## Facilitator key

Before inviting a reader, compare the following expectations against the detailed report at the recorded commit. Match the text and JSON by action ID. A missing answer in the first view is a presentation finding. Preserve it in the score even when the JSON makes the answer obvious.

| Case | Expected decision and evidence |
|---|---|
| Quick start, `demo-lib` | Start now. The advisory is in the supplied known-exploited catalog and fresh inventory places the affected image in the public `web-prod` workload. Check the affected copy, candidate `1.2.4`, replacement image and the digest actually deployed there. The image observation does not establish execution of the package. |
| Quick start, `no-patch-lib` | Same workload and urgency. No fixed version is reported available. Verify the installed copy and vendor advisory. If the vendor documents a temporary control, and operators approve and apply it, verify that control on the confirmed workload. There is no patch rollout to schedule from these inputs. |
| `amber-wheel` | Check first. Installed metadata identifies the affected copy in the image used by `sample-1`. High scanner severity warrants review. Inventory is fresh, private and nonproduction, with a low EPSS score and no KEV match. High severity alone explains this review. Score identification of that reason. The feed scores and inventory fields are facilitator context. Check the candidate update and replacement digest. |
| `fern-wheel` | Check first. Installed metadata identifies the copy used by `sample-2`. With an elevated EPSS score, the missing production/nonproduction classification can change urgency. Holding everything else constant, production gives Next and nonproduction gives Plan. Credit the reader for identifying the missing production status and checking it for this workload. The forecast and alternative priorities are facilitator checks. |
| `maple-wheel` | Put this next in line. The supplied catalog marks the advisory as known exploited. The requirements file declares a version in the image used by `sample-3`. Verify the installed copy and version before committing to a runtime patch. Deployment alone cannot establish installation or execution. |

On baseline `11a6cd0e`, the quick-start text prints each action ID and its verification steps but omits the confirmed workload name. Both Check-first cases print a combined gap-or-severity reason, and only the second adds `environment_unknown`. These are observations about the CLI output. Whether a first-time reader can explain the decisions remains open.

The labels indicate relative urgency. None of these inputs supplies a due date. Accept equivalent language and distinguish a proposed patch from evidence that it shipped. If a reader needs the developer report to identify a workload, reason or check, record which fact the first view failed to convey.

## Record and interpret the trial

Keep a private row per reader and action with a pseudonymous reader code, commit, case, action ID, elapsed seconds, and their answer. Score each of the five dimensions (what, where, why, how soon, verification) as correct, incorrect or unresolved. A reader correctly identifying the missing fact in a case designed with a gap earns credit. “Unresolved” means the reader could not answer a question that the first view should support. Record any request for help and the first incorrect inference verbatim, including an invented deadline or unsupported claim of protection.

Report readers and actions attempted, the number correct on all five dimensions without help, the dimensions missed, and median elapsed time separately for resolved and unresolved responses. Small trials can reveal specific failures. Report their denominators and withhold claims about operational benefit. Preserve the first-pass record when retesting revisions with new readers.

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
