# Keep enrichment fresh without giving the ranker credentials

> Proposed feed acquisition and freshness checks. This is not a running updater. See [the collection guide](collection.md#3-supply-local-threat-intelligence) for supported local inputs.

## Where this belongs

Reuse the existing [weekly preview and health receipt](weekly-run.md). The
receipt shows scanner capture timing separately from optional workload
observations. The first increment adds the reported converter scope, observation
time, age state, and a short list of evidence gaps to the existing receipt.
It does not install a schedule, change existing gates, or make a cloud call.
Optional sources without evidence are not assessed; absence is not a negative
finding.

## Acquisition policy (next increment)

| Source | When to refresh | Credentials and limits |
| --- | --- | --- |
| [Canonical public OSV](https://documentation.ubuntu.com/security/security-updates/osv/), [Debian tracker](https://www.debian.org/security/), [Amazon Linux advisory metadata](https://docs.aws.amazon.com/linux/al2023/ug/alas.html) | Check once per day when configured; pin the accepted snapshot for each run. Proposed warning after 48 hours without a successful source check; after 7 days, show last-good as reference only. | Public vendor metadata needs no supplied secret for these sources. Availability in a private mirror or an entitled Ubuntu Pro repository is a separate operator export. |
| [CISA Known Exploited Vulnerabilities](https://github.com/cisagov/kev-data#update-schedule) | Check daily when configured. CISA updates the catalog when entries change; several days with unchanged content can be normal. Validate the catalog version, release timestamp, and declared entry count. | Public catalog; no key. |
| [FIRST EPSS daily CSV](https://www.first.org/epss/data.html#daily-csv) | Check the bulk file daily after its expected publication window. Evaluate its score date separately from check age; record model version from the file, not from the API URL. | Public data; no key. Never send private finding or asset data to fetch scores. |
| Private package mirror receipt | On repository/pin change and before asserting fix availability. Distinguish complete, partial, and not provided. | Use the organization's existing read-only mirror credentials outside the ranker, or import an already-authorized local export. No credentials needed to replay it. |
| [Syft on local OCI archives](https://oss.anchore.com/docs/guides/sbom/getting-started/) | Regenerate when the image child digest, parser version, or evidence policy changes. Identical immutable inputs do not need a daily re-scan. | No key for local files; keep online enrichment off. Pulling a private image is outside Raccoon and uses the operator's existing registry mechanism. |
| ECS/Kubernetes workloads and cloud scanner exports | Collect from the intended scope immediately before a real run; evaluate against the configured age limits. | Local exports need no keys. Live AWS collections use scoped temporary credentials from [IAM Identity Center](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html) or an approved role. Kubernetes collection uses an existing read-only context. No new long-lived key. |
| Optional [Inspector SBOM exports](https://docs.aws.amazon.com/inspector/latest/user/sbom-export.html) | Only as a deliberate operator action for a scoped artifact. | Raw local replay needs no keys. Generating an AWS export is separate; it writes to the operator's S3 destination and uses the documented KMS permissions. Do not silently enable it. |

## Receipt and failure states

For each enabled source persist a schema version, canonical source key and
provenance reference, explicit scope and completeness, publisher revision or
timestamp when actually supplied, acquisition/validation times, latest attempt
and last accepted snapshot, parser version, exact artifact hash, and applicable
freshness policy. Artifact receipts also bind the observed child digest and
collection mode. Scope-bearing details remain in private receipts; summaries
use known labels and counts only. Never retain authentication headers, tokens,
credential locations, or private repository URLs in an outbound record.

Separate last attempted, last successfully checked, and last content change.
A validated not-modified response may advance checked time for the independently
pinned artifact, but never publisher time or workload observation time. If the
publisher provides no clock, show that it is unknown. Do not substitute local
file modification time. A failed, incomplete, future-dated, or wrong-scope
download cannot replace the last good snapshot. A private health check should
show the gap, age and next action without using stale data to clear findings,
rank work, or authorize ticket delivery.

Show check health and snapshot suitability separately. For example, “checked
today, unchanged” is normal for CISA KEV, while “checked today, scores from
yesterday” may be stale for EPSS after the expected daily publication window.
The proposed 48-hour warning is about time since a **validated check**, not
the publication age of every feed. Show an actual validation or acquisition
failure immediately, even if the last successful check was recent. An absent
EPSS score is unknown, not zero; neither feed proves applicability to an asset
or can authorize a change.

Use bounded fetches outside the engine, conditional requests when available,
schema and scope checks, an atomic local promotion after verification, and
retention of the current and previous accepted snapshots for replay. Report
authentication expiry separately from source errors and gaps. No account setup,
registry login or feed fetch is driven by strings read from report data.

## Acceptance

- A fresh complete snapshot is pinned and its source and observation clocks are
  distinct in the receipt.
- Unchanged, timeout, rate limit, missing, corrupt and partial snapshots never
  give false freshness or overwrite last good bytes.
- Wrong release, channel or platform and duplicate contradictory inputs stay
  unknown; no cross-source fallback suppresses a scanner finding.
- Expired credentials produce an operator instruction naming the existing
  connection type, never a request to paste a key into Raccoon.
- Existing private health output retains scope, timestamps and gap codes after
  a failed weekly run; previous baseline and ticket behavior are unchanged.


### Offline acceptance fixtures for the public-feed adapter

These are requirements for the next increment, not tests of a running updater.
Use synthetic bytes and fixed times. Compare acquisition outcome, validated
check time, publisher release or score date, exact SHA-256 of the accepted
artifact, and suitability at the evaluation time.

| Fixture | Expected result |
| --- | --- |
| CISA KEV unchanged after a weekend; conditional HTTP 304 with matching source and validated cached bytes | Advance validated check only; keep release date, version, and hash. Do not report a missed daily publication. |
| HTTP 304 without a matching validated cache | Record the validation gap; no accepted artifact and no advancement of validated check. |
| Valid EPSS file with an older score date after the expected publication window | Record a good check and an out-of-date score snapshot separately; do not label it newly scored or substitute zero for missing scores. |
| Timeout or rate limit with last-good bytes available | Show the failed attempt; keep accepted bytes and all prior accepted clocks. Apply source suitability policy to the retained snapshot. |
| Valid corrected payload with the same publication date and a different digest | Keep both immutable snapshots with their provenance; retain the original publisher date and record the new acceptance time. |
| HTTP 200 with incomplete bytes or a mismatched CISA declared count | Show transport success and validation failure; preserve last good and do not advance validated-check time. |
| HTTP 200 with an implausibly future publisher date | Reject promotion; record the validation failure and preserve last good. |

A changed EPSS model version does not, by itself, establish that the underlying
risk changed. A transport-only update must produce identical ranking and
ticket decisions in an offline replay.
