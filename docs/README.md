# Walkthrough: from a scan to an owner handoff

Start at the root of a [source checkout](../README.md#try-it) with Python 3.11+.
All commands on this page use fictional inputs, write locally or print to the terminal,
and need no credentials. Use a private working directory even for practice.
The installed wheel lacks `start.py` and `contrib`; its demo is `patch-raccoon --demo --top 2`.

## See what changes your decision

Already ran `python3 start.py`? Keep that output. Otherwise run it now.

```sh
python3 start.py
```

Find **Showing 2 of 28 proposed changes**, then the two **Act now (P0)** cards for `web-prod`.

| Card | What to do | What would count as proof |
|---|---|---|
| `demo-lib` 1.2.3 | Find the build supplying the copy and review 1.2.4. | Rescan the replacement image, then verify its digest on the intended workload. |
| `no-patch-lib` 1.2.3 | No fix reported. Check the installed release against the vendor advisory. | If an approved temporary control applies, verify its effect on that workload. Otherwise protection stays unverified. |

The second finding ranks **24th in the severity-first comparison**. The supplied catalog lists exploitation in the wild and the image is on a public-facing service. That makes investigation urgent, not proof of a local attack. [Reproduce the comparison](pilot.md#offline-verification).

## Use your first export

Try a smaller case: one image, one library. This command writes only a brief.

```sh
python3 start.py local examples/portable.json
```

Open the **exact** `private/run-…/brief.txt` path printed. Look for:

- **Work to review:** one unknown-workload image patch. The demo above had 27 distinct findings but 28 proposed changes. One finding can cover multiple packages; don't sum finding counts across rows.
- **Review (P2):** `example-lib` 1.2.3 was found in the OS package database. Review 1.2.4. **Workload unconfirmed** means you don't yet know where that image runs.
- **Urgent changes beyond the card limit**, when present: the first cards are a sample. Inspect the full queue before deciding what can wait.

For your own run replace `examples/portable.json` with a complete local Inspector, Trivy v2 or portable export. Keep inputs, reports and errors private. [Other formats and GCP conversion](read-only-setup.md#use-a-file-instead) · [Paged Inspector captures](collection.md)

## Add deployment evidence

Replay the **same** finding twice at the fixture's original time, changing only the inventory. Use a POSIX shell for the rest of the examples.

```sh
umask 077
mkdir -p private
trial=$(mktemp -d private/walkthrough.XXXXXXXX)
as_of=$(cat examples/as-of.txt)
python3 -m patchqueue --findings examples/portable.json --as-of "$as_of" \
  --format brief --output "$trial/before.txt"
python3 -m patchqueue --findings examples/portable.json --as-of "$as_of" \
  --workloads examples/workloads.json --format brief --output "$trial/after.txt"
grep -E 'image patches:|Where:|Change target:' "$trial"/before.txt "$trial"/after.txt
```

**Before:** no deployment confirmed. **After:** one observed image patch on `example-checkout`, target `checkout/container`. The version and P2 priority stay the same. Now the owner can verify a concrete rollout. The inventory says the image is deployed, not that this library ran.

For real inputs use **fresh observations**, never the example clock. Add `--workloads FILE` to `start.py local`. For ECR, use the [ECS](ecs.md) or [Kubernetes](kubernetes.md) converter output to include capture scope, timestamp and skipped digests. An inferred platform match still needs the observed running digest. No match? Check scope and age before considering [retirement review](ecr-image-evidence.md#retirement-review).

## Save a setup and inspect the evidence

Optional: save once under an unused name. Repeat **only the last command** to get a new report. This separate example goes back to the original export without inventory.

```sh
python3 start.py connect --source file --file examples/portable.json \
  --destination none --save first-review
python3 start.py run first-review
```

Match the brief's action ID to `queue[].id` in the adjacent `queue.json`. Read `evidence[].advisory` and the reported path. Compare files **within this run**: a changed target can change the ID. [Setup options and read-only checks](connections.md)

## Optional weekly Inspector preview

Use [one guided setup per approved account and region](weekly-run.md#guided-pilot). The preview converts workload exports, checks tags, routes work and records a receipt at one evaluation time. It neither schedules a job nor contacts a tracker. If dev and prod share a scope, stop: names alone do not isolate their reports.

To rehearse two weeks without AWS, run this synthetic check. It verifies one routed candidate covering two findings and checks that tampering invalidates the receipt. It does not measure real triage time or ticket closures.

```sh
python3 -S -m unittest discover -s tests -p test_weekly.py -k guided_two_previews -v
```

## Hand off one change

In the same shell, prepare a private Markdown file for the fictional `shop` owner from the **after** run's inputs:

```sh
python3 -m patchqueue --findings examples/portable.json --as-of "$as_of" \
  --workloads examples/workloads.json --format markdown \
  --handoff-owner shop --output "$trial/shop.md"
cat "$trial/shop.md"
```

Check for `Owner: shop`, the target and action ID from `after.txt`, and `CVE-2099-9000020` from the [source export](../examples/portable.json). For real data inspect the file privately, confirm the intended audience can see every included scope and send only approved details. Owner filtering selects whole actions; it is not access control. A ticket, rebuilt image or missing finding alone doesn't verify a rollout.

## Find the right guide

| Question | Reference |
|---|---|
| What can I supply programmatically? | [Inputs, limits and Python API](inputs.md) · [Reader roles and APIs](read-only-setup.md) |
| What did we miss or misclassify? | [Output fields and exports](outputs.md) · [Coverage, history and CI gates](history.md) |
| Which package or build changes? | [Dependencies and base layers](installed-dependencies.md) · [Image identity and retention](ecr-image-evidence.md) |
| Who should see this? | [Tags and routing](resource-tags.md) · [Plan privately](ticket-planning.md) · [Separate, approved delivery](ticket-delivery.md) |
| Did the queue help? | [Compare actual decisions](pilot.md) · [First-reader trial](reader-trial.md) |
