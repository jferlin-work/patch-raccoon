# Resolve multi-platform ECR images offline

Use a digest map when a workload names an image index or a mutable tag and the scan identifies a runnable child manifest. Collect registry and runtime observations in your own environment. The ranking process only reads local files.

```sh
python3 -m patchqueue --findings private/findings.json \
  --workloads private/workloads.json --digest-map private/digest-map.json \
  --output private/queue.json
```

## Build the map

An image entry identifies the **registry account, region and repository** that own the scanned manifest. This also applies to a cross-account pull. Record the immutable index digest and retain the direct OCI or Docker image descriptors. Capture an optional tag together with the instant the deployment resolved the tag. Obtain these fields from a trusted collector. The reader validates the structure and consistency of supplied observations. The operator remains responsible for the registry provenance and the completeness of the index.

The following example uses invented references.

```json
{
  "format": "patch-raccoon/digest-map/v1",
  "images": [{
    "account": "111111111111",
    "region": "us-east-1",
    "repository": "example-image",
    "tag": "example",
    "observed_at": "2026-01-01T12:00:00Z",
    "index_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "manifests": [{
      "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "platform": {"os": "linux", "architecture": "amd64"}
    }, {
      "digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}
    }]
  }]
}
```

Retain platform variants and annotation fields. The reader ignores declared artifacts, Docker attestation descriptors and unknown/unknown descriptors. The platform inference supports Linux OS/architecture and optional variant. Nested indexes and unsupported manifest media types raise an error. Use a directly observed runnable manifest for Windows builds, platform feature requirements or other selectors that need a richer runtime resolver.

## Describe the workload reference

An exact ECR `resource_id` works without a digest map. If a row also supplies `repository`, `tag`, `platform`, `running_digest` or `image_resolved_at`, pass `--digest-map` so the CLI checks the selector before assigning a workload. Conflicting roles for one digest within the same registry scope invalidate the map. On failure the CLI preserves an existing output file.

Keep the normal workload metadata. On an ECR row, choose one of these shapes.

| What the workload can establish | Fields to supply |
|---|---|
| A known child digest | Existing `resource_id` of the form `repository@sha256:…` works directly. |
| An immutable index and its actual child | Supply the index as `resource_id` and the runtime platform manifest digest as `running_digest`. The reader checks membership in the supplied index. |
| An immutable index and observed platform | Supply the index as `resource_id` and a `platform` object from the workload. A unique compatible runnable child receives the workload context. |
| A tag and directly observed child | Supply `repository`, `tag` and `running_digest`. Obtain the digest from a trusted runtime that reports the platform manifest. An image config ID or the tag's current registry value is unsuitable. The observed child takes precedence over a moved tag. |
| A tag and recorded pull-time resolution | Supply `repository`, `tag`, `image_resolved_at` and an observed `platform`. The account, region, repository, tag and resolution timestamp must exactly match the registry entry. Timestamps with different UTC offsets can represent the same instant. The inventory row's own `observed_at` can be later. |

If the workload can only establish the index, the reader lists possible children in private JSON. A child receives owner, exposure or deployment evidence only after the join resolves. Multiple compatible platforms, future tag observations and missing pull evidence cannot promote a child. A stale workload observation continues to be subject to the normal workload freshness policy. Two workloads sharing a child retain their individual owners and contexts.

## Interpret unmatched inputs

Private JSON with `--workloads`, with or without a digest map, includes `inventory_matching.unmatched_workloads` and `inventory_matching.unmatched_finding_assets`. Each entry states why it failed to join. Unmatched workload rows include the UTC observation time and its context state. When a resolved row was observed strictly after `--as-of`, it reports `inventory_observed_after_evaluation_time`. Compare snapshots from the same period rather than moving the evaluation time to make the warning disappear. An unresolved selector retains its more specific failure reason. A resolved row with no ranked finding only means the supplied scan has no eligible finding for its asset; it does not prove an image is unused. A finding asset without a matching workload stays in the queue, and ambiguous children carry `possible_index_child`. A successfully joined future observation remains `future` and cannot confirm a running workload. An evidence row resolved through the map records `image_identity_basis` and `requested_image_reference`.

`diagnostics.workload_inventory_assets_matched` and `workload_inventory_assets_unmatched` count distinct **requested** references within registry scope. A reference counts as matched when any of its workload rows joins a ranked finding. Two references that resolve to the same child count separately. Multiple workload rows for one reference count once, even if an individual row remains in `unmatched_workloads`.

With inventory present, `diagnostics.finding_assets_without_workload_match` counts distinct ranked assets with no confirmed identity join. An empty inventory can produce a nonzero count. These diagnostics do not establish retirement eligibility. Operational identifiers, mappings and workload details belong in local detailed output. The aggregate metrics schema remains unchanged.

[OCI image index](https://github.com/opencontainers/image-spec/blob/main/image-index.md) · [Docker attestation descriptors](https://docs.docker.com/build/metadata/attestations/attestation-storage/)
