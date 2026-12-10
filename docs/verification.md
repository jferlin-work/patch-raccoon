# Verification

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

Regenerate the bundled examples with `python3 -S tests/make_demo.py`. The generator writes the observations, dated feed and replay clock together. Reproduce the local checks with `python3 -S -m unittest discover -s tests -v` and `python3 -m patchqueue --demo --format metrics-jsonl`. For source-shape checks, download the two linked public inputs to a private directory, then run `python3 -m patchqueue --findings PATH --format metrics-jsonl` on each. Neither upstream fixture is bundled.

For the first real pilot, sample the top 20 proposed fixes and a small sample from the verify queue. Have the service owner independently mark which changes they would ship, whether each owner's scope is right, and whether any high-impact issue was ranked too low. Compare to the severity baseline in the same snapshot. A smaller queue alone is not proof. Avoid automated actions until the team has reviewed enough cases to trust the working rules.

Reproduce the volume check with `python3 -S tests/scale_replay.py --findings 110000`. Allow at least 1 GB of temporary space for the generated inputs plus memory for the normalized queue. The script times the ranking subprocess separately from fixture generation. The core reads pages individually and retains normalized findings and action groups in memory.
