# Preview ownership and handoffs offline

Use this opt-in view to ask who should review a proposed change and where a ticket might go. The tool does not open issues, look up destinations, copy data to a tracker, edit inventory, alter priority, change gate results or merge actions. Keep the policy, optional tag receipt and preview private. A proposed owner or destination is not authorization to send anything.

```sh
umask 077
python3 -m patchqueue --findings private/findings.json --workloads private/workloads.json \
  --as-of 2026-12-09T20:00:00Z --routing-policy private/routes.json \
  --resource-tags-dir private/tag-receipt \
  --resource-tag-scope-sha256 REVIEWED_SCOPE_SHA256 \
  --format routing-json --output private/routing.json
```

Omit the tag directory to use reviewed rules and the triage fallback. An unpinned tag receipt is informational only and does not provide ownership, tag-absence or environment evidence. Use the same inputs and cutoff when comparing with a detailed `--format json` report. Routing options require a private local output and cannot be combined with the gate, aggregate metrics or normal handoff exports. They make no AWS calls.

## Set the policy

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

## Use a private tag receipt

Supply a directory with exactly these input filenames:

- `manifest.json`: schema `patch-raccoon/resource-tags-manifest/v1`, exact 12-digit `account`, `region`, actual `observed_at`, `resources_sha256` (SHA-256 of the original `resources.json` bytes), `resource_count`, `complete`, and `coverage`. Coverage lists each of `AWS_ECR_REPOSITORY`, `AWS_ECR_CONTAINER_IMAGE` and `AWS_EC2_INSTANCE` as `complete`, `partial`, `unsupported` or `not_requested`. `complete` is true only when all requested kinds are complete. Include the reviewed `tag_keys` list to make missing tags distinguishable from uncollected keys. `scope_sha256` identifies the independently approved, canonical request roster. The optional `requested` map gives each kind's resource count; optional `sources` records the read APIs.
- `resources.json`: schema `patch-raccoon/resource-tags/v1`, with `resources` rows of `{"kind":"AWS_ECR_REPOSITORY","id":"sample/checkout","tags":{"Owner":"checkout"}}` or exact `AWS_EC2_INSTANCE` IDs. Empty `tags` on a successfully read resource can prove the reviewed keys were absent. Do not add an empty row for a resource that couldn't be read.

A digest-bound ECR finding can use its exact account/region/repository resource tags. These are not image labels, mutable image tags or orchestrator tags. Image-level AWS resource tagging is unsupported by this receipt, and an application image’s tags cannot assign its base build. Receipts without reviewed `tag_keys` can establish the keys actually present but cannot establish tag absence. A partial kind, stale/future observation, missing row, unbound asset, or uncollected key is unavailable evidence, not proof of missing tags. Freshness follows the configured context window and analysis clock.

Use a roster SHA from the reviewed scope, not a value copied from the unreviewed receipt you are about to trust. The collector's canonical scope digest includes the schema, account, region, sorted reviewed keys and sorted exact requested resources (including requested unsupported kinds). If the pin is given, a missing or different `scope_sha256` fails without replacing prior output. These hashes establish consistency and the declared scope, not who produced a receipt, the authenticity of its AWS data or fleet completeness.

## Read the preview

- An explicit owner on fresh workload inventory or verified base lineage stays in force. Otherwise ownership comes from mapped tags, then a matching rule, then the designated triage owner. `owner_source` says why. A tag-based owner can use destination metadata from a matching rule; tag values themselves never supply destinations or labels.
- Without a precedence policy, differing mapped owner/team/app values withhold the route. Set `"owner_precedence": ["owner", "team", "app"]` in the top-level policy (all three roles exactly once) to use the first role with any captured value. A missing role falls through; disagreement within the winning role or an unmapped winning value still blocks routing. This does not override an explicit inventory owner or resolve conflicting rules or scopes. Inspect `scopes[].owner_tag_resolution` for the selected role, conflicting mapped key/value pairs and unmapped keys. For a conflict, start with the action-level `owner_conflicts` list. Its 1-based scope numbers link mapped values and unmapped key names to the corresponding `scopes[]` entries. For grouped scopes with conflicting owners, `scope_owner_values` records the mapped evidence per scope, including when the same tag key has different values on different assets. A conflict has no selected route. A default triage assignment is not a verified owner or a ticket route. Sort review work by `status`, then open `scopes` and the referenced rules before acting.
- `owner_review` gives one row per distinct full scoped asset, whether one or many proposed actions reference it. `counts.owner_review_by_reason` deduplicates each reason for that asset. Check whether the reason was missing, unavailable, unmapped or contradictory. Nothing treats untagged images as unused.
- Each scope reports its `environment` and `criticality` with provenance. A mapped tag can fill an unknown in the preview, labelled `tag`, but disagrees visibly with explicit inventory rather than overwriting it. The inventory file and ranking stay unchanged.
- Relate ordinary preview IDs to `queue[].id` in the private JSON. Base and retirement entries use separate `base:` and `retire:` references; they are not newly invented patch actions. `queue_sha256` hashes the exact queue array serialized as sorted-key compact UTF-8 JSON. Check it and `as_of` before joining outputs. Any downstream planner must also validate its own destination and exact evidence. This preview stores approved labels, provenance and scope. For a disagreement it also includes explicitly mapped tag values; keep it private. Unmapped raw values are never printed.

For remaining unclassified actions, `unclassified_reasons` indicates which evidence is missing or incompatible (including unverified identity, no confirmed OS origin, a different remediation surface, or a separate verified rebuild). `counts.unclassified_by_reason` counts each action once per reason, so reasons can overlap. Mixed cases list `component_fix_kinds` without guessing a route.
