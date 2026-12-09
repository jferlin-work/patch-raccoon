# Local input contract

Use JSON files in AWS CLI `inspector2 list-findings` and `inspector2 list-coverage` output shape, as documented by the [Inspector v2 API](https://docs.aws.amazon.com/inspector/v2/APIReference/API_ListFindings.html). Chunking across accounts or regions is supported through repeated flags. Don't pass a filtered file as if it represented a complete account inventory.

## Workloads

```json
{
  "workloads": [
    {
      "account": "111111111111",
      "region": "us-east-1",
      "resource_type": "AWS_EC2_INSTANCE",
      "resource_id": "i-00000000000000001",
      "workload": "payments-api-a",
      "owner": "payments",
      "change_target": "payments/amazon-linux-2023/prod",
      "observed_at": "2026-12-09T19:00:00Z",
      "deployed": true,
      "environment": "prod",
      "exposure": "public",
      "criticality": "crown_jewel",
      "privileged": false
    }
  ]
}
```

| Field | Mapping and interpretation |
|---|---|
| `account`, `region`, `resource_type`, `resource_id` | Match the scanner resource, not the data collector's account. On EC2, use the instance ID as reported by Inspector. On ECR use `repository-name@sha256:<64 hex characters>`, without the registry hostname. Use the repository's account and region as reported by Inspector. |
| `workload` | Unique within one scanner asset. An ECR image may map to several workloads; keep a separate row for each. |
| `owner`, `change_target` | Optional. Only set a common change target if all its assets can be addressed by the same owner-controlled patch or rollout. An omitted change target restricts grouping to the asset and workload. |
| `observed_at` | Required. Record when these facts were checked, with time zone. One timestamp represents the whole row; do not stamp stale attributes with the extraction time. |
| `deployed`, `privileged` | Boolean or null. An omission means unknown. Source deployment from runtime inventory. |
| `environment` | `prod`, `nonprod`, or `unknown`. |
| `exposure` | `public`, `private`, or `unknown`. Confirm via ingress and network configuration. A public IP or a Dockerfile is not enough. |
| `criticality` | `crown_jewel`, `standard`, or `unknown`. Use an approved service registry or owner review. |

ECR multi-architecture manifest/index mapping and cross-account pulls should be normalized before producing these rows. Do not map a tag, guess the newest image, or substitute the ECS/EKS workload account for the scanner's account. If the Inspector finding doesn't expose both repository and digest, the finding is retained with an unmapped-identity reason.

## Threat and scan evidence

- KEV is joined exactly on the finding's primary CVE ID. Vendor and KB identifiers are flagged rather than expanded into guessed CVEs. `dateReleased` is a catalog property, not proof of a recent download; obtain a current file. An inconsistent declared count is rejected.
- Use the official daily EPSS CSV, plain or gzip. The model metadata line must carry a score date to prove freshness. Undated, stale, and future feeds are reported and do not override Inspector's fallback. `--as-of` sets the freshness clock. A historical evaluation also needs historical input snapshots; the flag does not rewind the inputs.
- `list-coverage` reports scan rows. Several rows can describe one asset across scan types or repeated exports. There is no fleet denominator or proof of complete scan coverage. An absent finding or stale scan cannot establish successful remediation.
- Our evidence model distinguishes a reported package fix version from the actual availability of the fixed build in your estate. Validate package source, architecture, deployment, and scan after a change. No automatic reopen, closure, or suppression is implemented.
