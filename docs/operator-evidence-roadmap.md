# Operator evidence: roadmap and acceptance

> Design notes. Proposal sections are not operator instructions. Use [the guides](README.md#find-the-right-guide) for shipped behavior.

## Goal and scope

An operator with a private export should be able to tell why a result is uncertain,
what to collect next, and whether a fix is usable on the actual build. Keep the
engine offline and dependency-free. No automatic suppression, change in priority,
credential handling, outbound issue fields, or ticket creation in this work.
Public fixtures, logs, and docs use no employer data.

## 1. Read the run before adding a feed (implemented)

Start from a clean checkout. No account or installation is needed:

```sh
python3 -S -m patchqueue --demo --format brief
python3 -S -m unittest discover -s tests -p 'test_inventory_capture_receipt.py' -v
python3 -S -m unittest discover -s tests -p 'test_work_summary.py' -v
```

For your own files, [convert ECS task observations](ecs.md) or [convert the Pod
listing](kubernetes.md) and pass the result as `--workloads`. Read scope first:
a reconciled task listing covers the listing you supplied; a description-only
file covers just those descriptions; a Pod list covers those Pods. If digests
were missing, collect current observed digests instead of calling the images
unused. Use the private original receipt for all skip reasons. A fixture with
one unmatched action covering three findings and three observed actions
sharing one finding leads with unmatched, while the global union counts each
reference once. Keep existing CSV semantics and no-inventory, malformed,
future, stale, scope and privacy controls.

## 2. Verify vendor fixes and their availability (proposal)

Accept versioned local advisory and repository receipts separately. Join on
vendor, exact distro release, source package, installed binary and version,
and architecture/support channel where relevant. Keep scanner, vendor and
repository facts as separate cited claims with input hashes and observation dates.
Use native distro ordering; string comparison is not valid. Start with
explanations only: backport confirmed by vendor, fix in another channel,
vendor fix not visible in pinned snapshot, vendor says no fix, or unknown.
A missing package in an incomplete snapshot is not proof of unavailability.
Do not infer from public data that an organization has an entitlement.

Acceptance: reproduce the
[Bookworm backport](https://security-tracker.debian.org/tracker/CVE-2025-6965),
compare the wrong release and a negative/native unresolved case;
exercise [Ubuntu Pro vs standard](https://documentation.ubuntu.com/security/security-updates/osv/);
exercise [AL2023 pinned vs newer repository](https://docs.aws.amazon.com/linux/al2023/ug/alas.html)
and an incomplete capture. Require no recommendation downgrade,
no new action IDs, no network calls, and clear conflicting evidence.

## 3. Confirm a package copy with Syft (local spike passed; integration proposed)

Test the optional dependency against a synthetic multi-platform OCI layout in
a disposable workspace. Compare native JSON for final filesystem and all
layers on the same child digest, the sibling child, and a source declaration.
The expected success is one exact installed copy, not more catalog rows.
Require a separately trusted capture receipt to bind the tool version, requested
platform, child manifest digest, final-filesystem mode and exact report bytes.
A config digest, index digest, tag, declaration, overwritten layer or raw SBOM
provided without a trusted receipt must not upgrade installed evidence.
Never infer execution or a direct parent from the catalog alone.

A local run of pinned Syft 1.57.2 on synthetic OCI data demonstrated the
counterexample: final-filesystem ARM64 saw only the installed copy;
all-layers also listed a deleted copy under the very same child digest.
AMD64 returned a different package, and enabling a declaration cataloger
introduced a manifest-only package under the ARM64 digest. The image
configuration ID differed from the child manifest digest. These tests
support the receipt requirement; they are not Raccoon ingestion tests.
[Syft catalogers](https://oss.anchore.com/docs/guides/sbom/catalogers/) ·
[Scope settings](https://oss.anchore.com/docs/reference/syft/cli/).

## Release sequence

Land operator output separately from feed experiments. Require exact-commit
local tests and the existing Linux check, then independent review. Measure a
private before/after replay holding the findings and evaluation time fixed:
capture scope, invalid digest skips, newly confirmed matches, wrong matches,
and top-20 changes with reasons. Keep raw input private and disclose only
authorized aggregate results. No finding absence, successful replay or passing
CI authorizes ticket delivery, suppression or deployment.
