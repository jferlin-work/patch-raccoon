# Trace an ECR package finding to a base build

Inspector can name the image layer that supplied a vulnerable package. Many images can reuse that layer. To find repeated work, run against an existing export and inspect `base_layers.layers` in the private JSON. Each row gives the source layer digest, package observations, distinct finding references, and distinct scoped platform images. Search the queue’s evidence rows for the same `source_layer_hash` to see the affected assets and packages. The layer digest alone cannot tell you which build can replace it. [Inspector package fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_VulnerablePackage.html) · [Inspector ECR image fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_AwsEcrContainerImageDetails.html)

If you already have verified build records, use the [offline build-provenance converter](build-provenance.md) to generate the map from the final and base images.

## Investigate a shared layer without a build binding

In private JSON, `base_layers.unbound_shared_layers` highlights matching Inspector source-layer hashes on at least two exact, scoped ECR platform images. Each entry lists the unbound assets and their finding references. Supplied paths that do not identify a file in the scanned artifact are omitted; an absent OS package path does not itself invalidate the image and layer observation. Image/layer pairs already matched to a build binding are excluded even if they have no usable candidate fix. A lone unbound image is not a shared-layer advisory.

Use the exact image identities and hash to look up each image's build provenance. A matching scanned layer does not establish a common base manifest, owner, rebuild, or rollout. The advisory does not create an action, and the ordinary queue and metrics stay unchanged.

## Generate base rebuild proposals

Supply a local map if your build system can substantiate which base supplied a layer to each final platform manifest. Use the registry account, region, repository and platform digest from the scan. For each image, resolve its pinned base manifest from the build’s recorded inputs and verify that the layer was inherited from that base. Set the target to the actual recipe and rollout line your team controls. Update the private owner/target map when ownership or build routing changes.

Preserve Inspector’s exact layer hash in a binding. OCI image configuration lists uncompressed layer DiffIDs while manifest descriptors may identify compressed blobs. Use the pinned platform manifest and its configuration to align these representations by layer position when necessary. If the build records cannot establish the match, omit that binding. [OCI layer identities](https://github.com/opencontainers/image-spec/blob/main/config.md#layer-diffid)

```json
{
  "format": "patch-raccoon/base-lineage/v1",
  "bindings": [{
    "account": "111111111111",
    "region": "us-east-1",
    "repository": "demo/app",
    "platform_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "source_layer_hash": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "base_manifest_digest": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    "base_owner": "sample-build-team",
    "base_target": "demo/base-linux/stable"
  }]
}
```

```sh
umask 077
python3 -m patchqueue --findings private/findings.json \
  --base-lineage private/base-lineage.json --format json --output private/queue.json
```

Each `base_layers.rebuild_recommendations` entry proposes `REBUILD_BASE` for one source layer, pinned base manifest, build target and team. An image joins only through its exact map binding. Each proposed OS component has an undisputed candidate fix version, identified architecture, source finding reference and affected image. Inspector can identify the layer even when its package file path is absent. This attribution does not establish that the package executed. Two independent base builds sharing the same layer remain separate. Conflicting bindings for one image and layer fail the run; an unrelated map row increments `unmatched_bindings`. A fixed version from Inspector is a candidate to validate against the actual base package repository.

The original package actions remain available, including packages with no reported fix and components that still need investigation. Rebuild proposals overlap these ordinary actions, so count them separately. After rebuilding the base, roll out its downstream images and verify with a fresh scan. A rebuild proposal does not establish successful rollout or remediation.

## Read a rebuild in a private handoff

Text and Markdown list each covered image and path under its existing package action. `REBUILD_BASE` gives the base target, its owner and pinned manifest digest. Several actions can point to one build. Rebuild it once, then track each downstream image and rollout separately. Text shows only the actions selected by `--top`.

Use `--format csv-detail` for the structured `base_rebuilds` column. The flat spreadsheet CSV can be joined to that export by action ID. Read it by header name and parse its JSON array. Each entry gives the scoped image, source layer hash, package path and a `rebuild` object. Group verified entries by base owner, target, base manifest digest and source layer hash to recover the recommendations and their associated package action IDs. The row count and all preceding columns are preserved.

A null `rebuild` means the report has no verified recommendation for that particular component. Check its build lineage and package evidence. An empty array means the action has no ECR OS package observation with a reported source layer. Never assign one image’s base target to an uncovered image in the same package action.

## Count and coverage

The diagnostic covers active Inspector ECR OS-package observations before matching to workloads. A single record on an image with multiple workloads counts once. `without_valid_source_layer` counts absent or malformed layer hashes; `with_layer_but_unbound_image` counts the remaining rows with an unverified image identity. The per-layer observations plus these two counts reconcile to `os_package_observations`. Scope or ambiguous identity can limit the result even for images sharing a registry tag. The aggregate metrics stream contains no layer hashes, team labels or build targets.
