# Private pilot and public feedback

You can test this on real data without uploading any of it. Start with one service team and one rollout domain. Run from your own authorized workstation or an approved private runner, not a public CI job. Use the [guided weekly pilot](guided-pilot.md) to prepare a repeatable Inspector preview. Use the protocol below to compare human decisions, not just output counts.

## 1. Prepare local input

From the repository root:

```sh
umask 077
mkdir -p private/out
python3 -m patchqueue --demo
```

Save an existing Inspector or Trivy JSON export to `private/findings.json`. Copy `examples/workloads.json` as a shape reference and replace all synthetic rows with fresh facts for your own slice. Use role or team aliases, not individual names or emails. Save it as `private/workloads.json`. Put current local KEV and EPSS files in the same directory. For Inspector, you can also include a separate complete `list-coverage` export with `--coverage`.

If you only have findings, omit the optional inputs you do not have. That still tests parsing and ranking, but cannot validate owner routing or workload-based urgency. Do not guess deployment, exposure, ownership or patch scope to make a pilot look complete.

## 2. Compare queues with a human review

```sh
RACCOON_AS_OF="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 -m patchqueue \
  --findings private/findings.json --workloads private/workloads.json \
  --kev private/kev.json --epss private/epss.csv.gz --as-of "$RACCOON_AS_OF" \
  --output private/out/queue.json
python3 -m patchqueue \
  --findings private/findings.json --workloads private/workloads.json \
  --kev private/kev.json --epss private/epss.csv.gz --as-of "$RACCOON_AS_OF" \
  --format metrics-jsonl --output private/out/metrics.jsonl
```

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

## 3. Share only the feedback you intend

Keep the detailed queue private. Use operational metrics only within the approved local environment. For public feedback, use a constructed example and describe the general behavior. Do not attach a report, screenshots, logs, or sample production identifiers.

```text
Input shape: Inspector / Trivy / portable JSON. Parsed: yes / no.
Useful change: [what would we do first now, in generic terms?]
Wrong or missing signal: [where did deployment, ownership, grouping, or priority mislead us?]
Evidence reviewed: [owner review / synthetic only / not yet reviewed]
Next change: [one generalizable rule, fixture, or documentation fix]
```

For a reproducible bug, reconstruct the smallest synthetic example that triggers it. Share that example instead of redacting a full production export. No public feedback is posted automatically.
