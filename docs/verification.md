# Verification

Evidence for version 0.2.0. These checks establish parser compatibility and defined behavior, not that the policy improves a real team's response.

| Check | Result |
|---|---|
| Regression suite | 30 tests on Python 3.12 and 3.13 in the development environment. Includes ranking, fix grouping, stale input, digest matching, privacy, and parsing failures. |
| Offline execution | The full demo runs with Python site packages off, a minimal environment, and an audit hook that rejects sockets, network-library requests, and subprocess creation. |
| Inspector outside sample | 7 finding references and 9 candidate actions parsed from the [DefectDojo public fixture](https://github.com/DefectDojo/django-DefectDojo/blob/cfebb2092345c3a7be0a0e6249fe98537ea1ec49/unittests/scans/aws_inspector2/aws_inspector2_many_vul.json). |
| Trivy outside sample | 4 finding references and 4 candidate actions parsed from the [Trivy public golden report](https://github.com/aquasecurity/trivy/blob/d18962e8f8177361e8397924f6aa6838c4a351aa/integration/testdata/alpine-310.json.golden). It is a local archive export and does not receive a deployment identity. |
| Synthetic mixed-source demo | 25 distinct findings and 5 findings the policy marked urgent. 4 are outside the severity-only top 20. No real workload data was used. |
| Metrics privacy | A test embeds private-looking identifiers in the input and verifies that the detailed queue retains relevant evidence while aggregate JSONL forwards none of those values. |

Reproduce the local checks with `python3 -S -m unittest discover -s tests -v` and `python3 -m patchqueue --demo --format metrics-jsonl`. For source-shape checks, download the two linked public inputs to a private directory, then run `python3 -m patchqueue --findings PATH --format metrics-jsonl` on each. Neither upstream fixture is bundled.

For the first real pilot, sample the top 20 proposed fixes and a small sample from the verify queue. Have the service owner independently mark which changes they would ship, whether each owner's scope is right, and whether any high-impact issue was ranked too low. Compare to the severity baseline in the same snapshot. A smaller queue alone is not proof. Avoid automated actions until the team has reviewed enough cases to trust the working rules.
