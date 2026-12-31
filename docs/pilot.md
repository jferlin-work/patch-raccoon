# Private pilot and public feedback

Use a working directory controlled by the operator for private state. On POSIX, the directory must belong to the operator or root. A group- or world-writable directory also needs the sticky bit to prevent other users from renaming the private directory. Keep ticket and weekly SQLite files under the existing private tree.

[Human comparison](#compare-queues-with-a-human-review) · [Blind reader trial](reader-trial.md) · [Offline verification](#offline-verification)

You can test this on real data without uploading any of it. Start with one service team and one rollout domain. Run from your own authorized workstation or an approved private runner, not a public CI job. Use the [guided weekly pilot](weekly-run.md#guided-pilot) to prepare a repeatable Inspector preview. Use the protocol below to compare human decisions, not just output counts.

## Compare queues with a human review

Prepare a [private local run](README.md#save-a-setup-and-inspect-the-evidence) with one service and rollout domain. Use team aliases. Add only reviewed inventory and fresh [KEV, EPSS and coverage data](inputs.md#threat-and-scan-evidence) that you have. Missing evidence limits what you can test. Record the tool revision, policy, input hashes and evaluation time. Never invent missing ownership or exposure.

Use the **same immutable inputs and clock** for any [aggregate metrics](outputs.md#aggregate-only-json-lines). In a private POSIX shell, for example:

```sh
umask 077
mkdir -p private/out
as_of=$(date -u +%Y-%m-%dT%H:%M:%SZ)
patch-raccoon rank --findings private/findings.json --workloads private/workloads.json \
  --kev private/kev.json --epss private/epss.csv.gz --as-of "$as_of" \
  --output private/out/queue.json
patch-raccoon rank --findings private/findings.json --workloads private/workloads.json \
  --kev private/kev.json --epss private/epss.csv.gz --as-of "$as_of" \
  --format metrics-jsonl --output private/out/metrics.jsonl
```

Omit unavailable optional inputs on **both** commands. Only use outputs if both succeed. Keep logs private. A stale or failed run needs a separate alert; preserve the dated last-good result instead of publishing zero.

Open the detailed queue locally. Choose a fixed review budget, for example 20 changes. Walk `baseline.top_refs` and map those findings to the actions in `queue`. Count a proposed fix once even if several baseline findings point to it. Increase `--top` if you need more baseline findings to fill the same review budget. Ask the owner to mark which changes they would actually make and why. Separately sample items in the verify queue for important issues the proposed ordering might have missed. Useful comparisons include:

- Which urgent fixes the owner agreed to ship and whether the priority change mattered.
- Which apparent duplicate or shared fix turned out to need separate work.
- Which findings could not be ranked confidently because an input was stale or missing.
- Which high-impact issue was too low in the queue, or whether none was found in the sample.

For the first pilot, prioritize the owner’s time. For each ordering, label the first 20 proposed actions “worth acting on now,” “unnecessary now,” or “insufficient evidence.” Record how many were actually reviewed. Duplicate recommendations or wrong-owner handoffs that reached the owner consume a review slot. Sample below the cutoff independently. An owner-confirmed urgent miss is a reason to revisit how you weigh the cost of delay. Keep raw labels and operational measurements local.

For the paired brief-versus-developer-text exercise, use the [first-view reader protocol](reader-trial.md). It includes fictional cases, an answer key and criteria for recording unaided decisions.

### Measure time to identify and verify a change

Use the same frozen inputs for both orderings. Before opening the queue, record what evidence would establish the right package copy, change location and deployment for the sampled advisory. For an image, keep the original child digest, package path and intended workloads locally. For a host, keep the instance identity and package database or process observation. Include at least one declaration and one case with missing deployment evidence.

For each sample, measure elapsed review time until the reviewer identifies a change with supporting evidence or records the specific missing input. Count correct change locations, wrong change locations, unresolved cases and duplicate proposed changes. Report the denominator and the median time separately for resolved and unresolved cases. Use different reviewers or alternate the order on comparable samples to reduce the advantage from having seen a case already. Rebuilds and ticket closures alone do not verify delivery. For an image rollout, inspect the replacement package at its original path and confirm the intended workloads report the replacement digest. Keep all pilot timings and identities private.

## Share only the feedback you intend

Keep the detailed queue private. Use operational metrics only within the approved local environment. For public feedback, use a constructed example and describe the general behavior. Do not attach a report, screenshots, logs, or sample production identifiers.

```text
Input shape: Inspector / Trivy / portable JSON. Parsed: yes / no.
Useful change: [what would we do first now, in generic terms?]
Wrong or missing signal: [where did deployment, ownership, grouping, or priority mislead us?]
Evidence reviewed: [owner review / synthetic only / not yet reviewed]
Next change: [one generalizable rule, fixture, or documentation fix]
```

For a reproducible bug, reconstruct the smallest synthetic example that triggers it. Share that example instead of redacting a full production export. No public feedback is posted automatically.

## Offline verification

To reproduce the [walkthrough](README.md) comparison, run `patch-raccoon rank --demo --format json`. Inspect `baseline.urgent_findings_total` (5) and `queue[1].best_severity_baseline_rank` (24). In `--format metrics-jsonl`, `urgent_findings_outside_severity_top` is 4 with `comparison_size` 20. These are fictional outcomes, not a measured time saving.

The public fixtures exercise parsing, ranking and grouping offline. Evaluate prioritization with an owner-reviewed pilot.

| Check | Result |
|---|---|
| Regression suite | Every PR to main and each main push runs the offline suite and synthetic demo on Python 3.13. PRs that change anything beyond README.md and Markdown under docs/ also run Python 3.11, 3.12, 3.14 and 3.15. The `offline-tests` check verifies every required result. |
| Offline execution | The full demo runs with Python site packages off, a minimal environment, and an audit hook that rejects sockets, network-library requests, and subprocess creation. |
| Inspector outside sample | 7 finding references and 9 candidate actions parsed from the [DefectDojo public fixture](https://github.com/DefectDojo/django-DefectDojo/blob/cfebb2092345c3a7be0a0e6249fe98537ea1ec49/unittests/scans/aws_inspector2/aws_inspector2_many_vul.json). |
| Trivy outside sample | 4 finding references and 4 candidate actions parsed from the [Trivy public golden report](https://github.com/aquasecurity/trivy/blob/d18962e8f8177361e8397924f6aa6838c4a351aa/integration/testdata/alpine-310.json.golden). It is a local archive export and does not receive a deployment identity. |
| Synthetic mixed-source demo | 27 distinct findings. The policy marks 5 urgent, including 4 outside the severity baseline’s top 20. Two worker images share one Python requirements file and one image has a second manifest. Those observations yield two patch groups. |
| Package discovery | A synthetic live image declares one version and contains installation metadata for another. The CLI keeps the observations separate, counts each once across multiple workloads, and preserves the deployment fact for both. A fresh EC2 process observation can establish package execution. ECR image usage cannot. |
| ECS to ECR to base build | Three synthetic running tasks use two of four platform digests. Twelve package findings on four images share a verified base. The queue reports one base rebuild covering 12 observations, two images with a matching workload, two unmatched images, and zero observed package executions. [End-to-end test](../tests/test_service_workflow.py) |
| Mixed-severity scale replay | A generated 110,000-finding capture with 1,100 verified pages and 987,521,627 input bytes produced 1,480 package actions. The generator deliberately repeats 40 image digests and 37 package names. This checks completeness at volume. It does not measure reduction on a production workload. [Generator](../tests/scale_replay.py) |
| Metrics privacy | A test embeds private-looking identifiers in the input and verifies that the detailed queue retains relevant evidence while aggregate JSONL forwards none of those values. |

Regenerate the bundled examples with `python3 -S tests/make_demo.py`. The generator writes the observations, dated feed and replay clock together. Reproduce the local checks with `python3 -S -m unittest discover -s tests -v` and `patch-raccoon rank --demo --format metrics-jsonl`. For source-shape checks, download the two linked public inputs to a private directory, then run `patch-raccoon rank --findings PATH --format metrics-jsonl` on each. Neither upstream fixture is bundled.

For the first real pilot, sample the top 20 proposed fixes and a small sample from the verify queue. Have the service owner independently mark which changes they would ship, whether each owner's scope is right, and whether any high-impact issue was ranked too low. Compare to the severity baseline in the same snapshot. A smaller queue alone is not proof. Avoid automated actions until the team has reviewed enough cases to trust the working rules.

Reproduce the volume check with `python3 -S tests/scale_replay.py --findings 110000`. Allow at least 1 GB of temporary space for the generated inputs plus memory for the normalized queue. The script times the ranking subprocess separately from fixture generation. The core reads pages individually and retains normalized findings and action groups in memory.
