# Resource tags and owner routing

[Reader permissions](#read-only-access) · [Collect tags](#prepare-and-collect-the-scope) · [Check coverage](#read-the-receipt-before-trusting-coverage) · [Route with or without tags](#routing-and-owner-precedence)

This optional collector (`patch-raccoon collect tags`) reads a reviewed list of Amazon ECR repositories and EC2 instances in **one AWS account and one region**. It doesn't change a tag, discover an entire account, read image contents or automatically assign owners. The ranker itself does not contact AWS. Keep scope, captured tags and identifiers in private storage.

| Scope kind | Exact ID in the scope | What is read |
|---|---|---|
| `AWS_ECR_REPOSITORY` | Repository name, including any path such as `example/web` | [ECR ListTagsForResource](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListTagsForResource.html), for the exact repository ARN |
| `AWS_EC2_INSTANCE` | Instance ID such as `i-0123456789abcdef0` | [EC2 DescribeInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html), filtered by the exact reviewed instance IDs; checks each returned account and ID |
| `AWS_ECR_CONTAINER_IMAGE` | Repository name and immutable digest, separated by `@` | AWS resource tag collection is **unsupported**. ECR's [DescribeImages](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeImages.html) image tags are image reference labels, not AWS resource tags. Image/OCI labels and Docker tags must not supply owner evidence. No image tag request or image resource row is made. |

A repository tag describes the repository. It does not independently prove who owns a workload, image build or base image. A named owner in a tag also does not prove that person or team is authorized to receive the report.

## Read-only access

Use an existing AWS CLI v2 profile with a short-lived, administrator-approved reader identity in the **same** account. The script uses [STS GetCallerIdentity](https://docs.aws.amazon.com/cli/latest/reference/sts/get-caller-identity.html) to verify the account before any resource read. That STS call needs no separate IAM allow. The collector calls only the operations above. It doesn't create or switch roles, hop across accounts, or write credentials. To cover another account, prepare and verify another explicit scope and profile and run separately.

An administrator can permit `ecr:ListTagsForResource` on the specifically reviewed repository ARNs. `ec2:DescribeInstances` does not support per-instance resource authorization. If needed, allow it on `*` only for the approved account and region. The collector's exact instance filter limits what this tool requests; it is not a permission boundary. Use only the roles your administrator approves for this scope. See the [ECR action reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecr.html) and [EC2 action reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html).

For example, the following is a **fictional** policy for one repository and one EC2 region. Omit either statement if it is not needed; have your administrator supply the real scoped ARN, partition, account, and region. Do not add tag-write permissions.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "ecr:ListTagsForResource",
      "Resource": "arn:aws:ecr:us-east-1:111111111111:repository/example/web"
    },
    {
      "Effect": "Allow",
      "Action": "ec2:DescribeInstances",
      "Resource": "*",
      "Condition": {"StringEquals": {"ec2:Region": "us-east-1"}}
    }
  ]
}
```

## Prepare and collect the scope

In a private directory, save a JSON file with this shape. Record the exact tag keys you reviewed for ownership evidence. Keys are case-sensitive; data for other keys is discarded. Listing an image is optional and records that this surface was requested but is unsupported.

```json
{
  "schema": "patch-raccoon/aws-tag-scope/v1",
  "account": "111111111111",
  "region": "us-east-1",
  "tag_keys": ["Owner", "Team"],
  "resources": [
    {"kind": "AWS_ECR_REPOSITORY", "id": "example/web"},
    {"kind": "AWS_EC2_INSTANCE", "id": "i-0123456789abcdef0"}
  ]
}
```

Only invoke collection against an authorized profile with those reviewed inputs:

```sh
umask 077
mkdir -p private
patch-raccoon collect tags \
  --scope private/tag-scope.json --profile approved-reader \
  --destination private/resource-tags-current
```

Choose a **new** capture directory under an existing private parent. The CLI stages both files and then publishes the directory. POSIX capture directories are mode `0700` and both files are mode `0600`; on Windows use a restricted user-owned parent. The tool doesn't print tag keys, tag values, account IDs, resource identifiers, continuation tokens or filenames. Output files remain sensitive.

The collector accepts up to 1,000 reviewed resources and 50 tag keys. It bounds EC2 pagination, requests, parsed response size and request time (300 seconds by default). Confirm the intended scope and choose a smaller reviewed list or an approved longer budget if a read cannot complete. A duplicate or contradictory identity, malformed page, or repeated continuation discards the capture.

## Read the receipt before trusting coverage

The capture contains exactly these files:

- `manifest.json` (`patch-raccoon/resource-tags-manifest/v1`): account, region, UTC observation time (capture start), exact reviewed tag keys, count of saved records, requested counts, API sources, `resources_sha256` over the exact `resources.json` bytes, and `scope_sha256` over the canonical reviewed input.
- `resources.json` (`patch-raccoon/resource-tags/v1`): `resources` containing `kind`, `id` and `tags` for each verified record. The manifest supplies the common account and region. An empty tag object means no **reviewed keys** were present on that successfully read resource, not that it has no tags. A failed read does not create an empty row.

Coverage is separate for each kind: **complete** means all explicitly listed resources of that kind were read; **partial** means that one or more reads did not finish or resolve; **unsupported** means an explicitly requested kind lacks a resource-tag read; **not_requested** means no resources of that kind were requested. Treat partial kinds as unknown even when a few observed rows remain. This is a local evidence receipt, not a signed provider attestation or proof that tags have not since changed.

**Verify the scope separately.** Resource counts do not detect a swapped repository, instance or image. Compare the receipt's `scope_sha256` with the fingerprint computed offline from the original scope you independently reviewed and retained. The fingerprint includes schema, account, region, sorted exact tag keys and sorted `(kind, id)` resource pairs, including unsupported requested images. It uses compact JSON with sorted object keys, escaped non-ASCII text and a trailing newline, encoded as UTF-8. A changed roster or tag-key selection requires fresh review even when a capture has the same counts.

```sh
python3 - private/tag-scope.json private/resource-tags-current/manifest.json <<'PY'
from pathlib import Path
from sys import argv

try:
    from patchqueue.ops.collect_resource_tags import reviewed_scope_sha256
except ModuleNotFoundError:
    from contrib.collect_resource_tags import reviewed_scope_sha256
from patchqueue.inputs import read_json

try:
    expected = reviewed_scope_sha256(read_json(Path(argv[1])))
    actual = read_json(Path(argv[2])).get("scope_sha256")
except (ValueError, OSError):
    raise SystemExit("Could not verify local scope receipt.") from None
if actual != expected:
    raise SystemExit("Scope fingerprint differs from the reviewed original.")
print("Reviewed scope matches the capture receipt.")
PY
```

Exit `0` means the requested coverage is complete. Exit `3` means a capture was saved with partial or unsupported coverage; recheck the private receipt rather than treating missing evidence as missing ownership. Exit `2` means collection was rejected and no new capture was published. The report has no deployment or issue-tracking side effects. No live AWS validation has been run in the public test suite; automated tests use simulated CLI responses.

## Routing and owner precedence

Set `AS_OF` to the same ISO timestamp, including offset, used for the queue. Use this opt-in view to ask who should review a proposed change and where a ticket might go. The tool does not open issues, look up destinations, copy data to a tracker, edit inventory, alter priority, change gate results or merge actions. Keep the policy, optional tag receipt and preview private. A proposed owner or destination is not authorization to send anything.

To practice offline without tags, run `patch-raccoon route` with the bundled [synthetic routing policy](../examples/setups/routing-policy.json):

```sh
umask 077
mkdir -p private
patch-raccoon route --findings examples/inspector.json --workloads examples/workloads.json \
  --kev examples/kev.json --as-of "$(cat examples/as-of.txt)" \
  --routing-policy examples/setups/routing-policy.json \
  --output private/demo-routing.json
```

With your own private inputs and pinned tag receipt:

```sh
umask 077
patch-raccoon route --findings private/findings.json --workloads private/workloads.json \
  --as-of "$AS_OF" --routing-policy private/routes.json \
  --resource-tags-dir private/tag-receipt \
  --resource-tag-scope-sha256 REVIEWED_SCOPE_SHA256 \
  --output private/routing.json
```

Omit the tag directory to use reviewed rules and the triage fallback. An unpinned tag receipt is informational only and does not provide ownership, tag-absence or environment evidence. Use the same inputs and cutoff when comparing with a detailed `--format json` report. Routing options require a private local output and cannot be combined with the gate, aggregate metrics or normal handoff exports. They make no AWS calls.

### Set the policy

Use semantic tag keys and exact value mappings. For example, `OwningTeam=checkout` maps to an approved internal label only if you list that pair. An arbitrary cloud tag value does not become an assignee. Use any of the `owner`, `team` or `app` concepts as evidence for ownership. `environment` maps to `prod` or `nonprod`; `criticality` maps to `crown_jewel` or `standard`. Match keys and values exactly, including case. A fix-kind mapping replaces the default for the concepts it lists; unlisted concepts inherit their defaults. An empty object for a concept removes its default mapping.

Here is a fictional policy:

```json
{
  "schema": "patch-raccoon/routing-policy/v1",
  "default_owner": "triage",
  "tags": {
    "default": {
      "owner": {"Owner": {"checkout": "checkout-team"}},
      "team": {"OwningTeam": {"payments": "payments-team"}},
      "app": {"Application": {"sample-app": "checkout-team"}},
      "environment": {"Environment": {"production": "prod", "test": "nonprod"}},
      "criticality": {"BusinessImpact": {"tier-0": "crown_jewel", "standard": "standard"}}
    },
    "host_patch": {
      "owner": {"HostOwner": {"compute": "compute-team"}},
      "team": {},
      "app": {}
    }
  },
  "rules": [
    {"id": "checkout-repo", "fix_kind": "app_dependency", "owner": "app-fallback", "labels": ["dependency"],
     "issue_type": "Task", "destination": "github:example/checkout",
     "match": {"account": "111111111111", "region": "us-east-1",
               "resource_kind": "AWS_ECR_REPOSITORY", "resource_id": "sample/checkout"}},
    {"id": "base", "fix_kind": "base_rebuild", "owner": "images-team", "labels": ["base-image"],
     "issue_type": "Task", "destination": "jira:IMAGES"},
    {"id": "hosts", "fix_kind": "host_patch", "owner": "compute-team", "labels": ["host"],
     "issue_type": "Task", "destination": "jira:COMPUTE"},
    {"id": "bundled", "fix_kind": "bundled_binary", "owner": "release-team", "labels": ["build-tools"],
     "issue_type": "Task", "destination": "jira:BUILD"},
    {"id": "review-retirement", "fix_kind": "retirement", "owner": "registry-team", "labels": ["retirement-review"],
     "issue_type": "Task", "destination": "jira:IMAGES"},
    {"id": "no-confirmed-fix", "fix_kind": "no_fix", "owner": "security-team", "labels": ["verify-fix"],
     "issue_type": "Task", "destination": "jira:SEC"}
  ]
}
```

A rule matches one fix kind plus optional exact scope values. `kind` and `id` match the scanner asset; `resource_kind` and `resource_id` match its verified AWS tag resource. Both also accept `account` and `region`. Rule order, wildcards and implied specificity do not decide a tie. Matching rules must agree on owner and route fields, or the preview withholds the route. Destination, issue type and labels are inert reviewed labels, not API parameters, URLs to visit or commands.

A patch with verified language dependency evidence can be an `app_dependency`; a known bundled copy or binary can be a `bundled_binary`; host package/AMI work uses `host_patch`. `no_fix` covers both unavailable fixes and fixes requiring verification. The preview includes `base_rebuild` only for existing verified lineage recommendations, and `retirement` only for existing reviewed retirement candidates. An exact image with a proposed OS patch but no matching verified lineage component can be classified as `likely_base_image`. Recognized evidence is Inspector’s OS manager, an exact native Trivy image’s `os-pkgs` class, or explicit OS database evidence in the input. Explicit RPM, DEB or DPKG managers on exact images also support a likely-base review when evidence is installed or unknown; ambiguous APK alone does not. No layer hash is required; an unknown package, a filesystem result or an unbound image is not enough. To suggest its image owner and destination, add a rule with this fix kind (and optionally its own tag mappings). The private preview labels this `lineage_verified: false` and a routed suggestion `review_required`. It asks the image owner to trace the package to a build layer. It does not prove the package came from a base image, change priority, create a rebuild recommendation, or qualify for grouped ticket planning or apply. A shared layer hash, missing workload or age is insufficient to prove a rebuild or retirement. Unclassifiable patches and unverified artifacts stay visible as `unclassified` and do not get guessed destinations.

For Inspector `GENERIC` observations on a bound asset, a conventional `bin`, `sbin` or `libexec` path containing an extensionless tool name suggests a bundled binary. A manifest, package database or arbitrary path does not. The private route is `bundled_binary`, with `binary_verified: false` and `review_required` when the owner and destination resolve. Verify which upstream tool ships the copy and look for a fixed tool release, such as a Docker or Helm release. A scanner's component version (for example a Go standard library version) is not a tool version. This does not prove file contents, installation, execution or fix availability, and does not authorize grouped delivery.

### Use a private tag receipt

Supply a directory with exactly these input filenames:

- `manifest.json`: schema `patch-raccoon/resource-tags-manifest/v1`, exact 12-digit `account`, `region`, actual `observed_at`, `resources_sha256` (SHA-256 of the original `resources.json` bytes), `resource_count`, `complete`, and `coverage`. Coverage lists each of `AWS_ECR_REPOSITORY`, `AWS_ECR_CONTAINER_IMAGE` and `AWS_EC2_INSTANCE` as `complete`, `partial`, `unsupported` or `not_requested`. `complete` is true only when all requested kinds are complete. Include the reviewed `tag_keys` list to make missing tags distinguishable from uncollected keys. `scope_sha256` identifies the independently approved, canonical request roster. The optional `requested` map gives each kind's resource count; optional `sources` records the read APIs.
- `resources.json`: schema `patch-raccoon/resource-tags/v1`, with `resources` rows of `{"kind":"AWS_ECR_REPOSITORY","id":"sample/checkout","tags":{"Owner":"checkout"}}` or exact `AWS_EC2_INSTANCE` IDs. Empty `tags` on a successfully read resource can prove the reviewed keys were absent. Do not add an empty row for a resource that couldn't be read.

A digest-bound ECR finding can use its exact account/region/repository resource tags. These are not image labels, mutable image tags or orchestrator tags. Image-level AWS resource tagging is unsupported by this receipt, and an application image’s tags cannot assign its base build. Receipts without reviewed `tag_keys` can establish the keys actually present but cannot establish tag absence. A partial kind, stale/future observation, missing row, unbound asset, or uncollected key is unavailable evidence, not proof of missing tags. Freshness follows the configured context window and analysis clock.

Use a roster SHA from the reviewed scope, not a value copied from the unreviewed receipt you are about to trust. The collector's canonical scope digest includes the schema, account, region, sorted reviewed keys and sorted exact requested resources (including requested unsupported kinds). If the pin is given, a missing or different `scope_sha256` fails without replacing prior output. These hashes establish consistency and the declared scope, not who produced a receipt, the authenticity of its AWS data or fleet completeness.

### Read the preview

- An explicit owner on fresh workload inventory or verified base lineage stays in force. Otherwise ownership comes from mapped tags, then a matching rule, then the designated triage owner. `owner_source` says why. A tag-based owner can use destination metadata from a matching rule; tag values themselves never supply destinations or labels.
- Without a precedence policy, differing mapped owner/team/app values withhold the route. Set `"owner_precedence": ["owner", "team", "app"]` in the top-level policy (all three roles exactly once) to use the first role with any captured value. A missing role falls through; disagreement within the winning role or an unmapped winning value still blocks routing. This does not override an explicit inventory owner or resolve conflicting rules or scopes. Inspect `scopes[].owner_tag_resolution` for the selected role, conflicting mapped key/value pairs and unmapped keys. For a conflict, start with the action-level `owner_conflicts` list. Its 1-based scope numbers link mapped values and unmapped key names to the corresponding `scopes[]` entries. For grouped scopes with conflicting owners, `scope_owner_values` records the mapped evidence per scope, including when the same tag key has different values on different assets. A conflict has no selected route. A default triage assignment is not a verified owner or a ticket route. Sort review work by `status`, then open `scopes` and the referenced rules before acting.
- `owner_review` gives one row per distinct full scoped asset, whether one or many proposed actions reference it. `counts.owner_review_by_reason` deduplicates each reason for that asset. Check whether the reason was missing, unavailable, unmapped or contradictory. Nothing treats untagged images as unused.
- Each scope reports its `environment` and `criticality` with provenance. A mapped tag can fill an unknown in the preview, labelled `tag`, but disagrees visibly with explicit inventory rather than overwriting it. The inventory file and ranking stay unchanged.
- Relate ordinary preview IDs to `queue[].id` in the private JSON. Base and retirement entries use separate `base:` and `retire:` references; they are not newly invented patch actions. `queue_sha256` hashes the exact queue array serialized as sorted-key compact UTF-8 JSON. Check it and `as_of` before joining outputs. Any downstream planner must also validate its own destination and exact evidence. This preview stores approved labels, provenance and scope. For a disagreement it also includes explicitly mapped tag values; keep it private. Unmapped raw values are never printed.

For remaining unclassified actions, `unclassified_reasons` indicates which evidence is missing or incompatible (including unverified identity, no confirmed OS origin, a different remediation surface, or a separate verified rebuild). `counts.unclassified_by_reason` counts each action once per reason, so reasons can overlap. Mixed cases list `component_fix_kinds` without guessing a route.
