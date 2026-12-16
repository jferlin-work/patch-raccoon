# Trace a package to the change

A scanner can name a fixed library version without telling you which line to edit. Match the affected path and installed version first.

| What you have | Next step |
|---|---|
| A Trivy language result | [Trace the parent](#trivy-dependencies). If direct, check the project’s allowed range. For a transitive copy, find the first constraint that prevents a lockfile refresh. |
| A declaration, lockfile or imported SBOM | Check the built artifact. A declaration alone does not identify a shipped copy or a parent chain. |
| Inspector installed-package metadata | [Bind a private graph to the exact copy](#installed-dependencies). An installed path need not exist in the source tree. |
| An executable, such as Helm, with a component finding | Verify the upstream tool release that contains the fix. A reported Go standard-library version is not the version of the tool to install. |
| An OS package | Check the installed release, support channel and any extended support. An end-of-support flag does not identify a destination release. For an inherited copy [trace the layer](#base-layers) or [convert trusted build records](#build-provenance). |
| Multiple fixed versions, or no fix | Check the vendor advisory for this release. Different maintained branches are not interchangeable. [Conflicting reports](outputs.md#conflicting-fix-reports) |

![Container cross-section separating lower inherited OS base strata from upper application dependency introducers](assets/lineage-dependency-strata.webp)

## Trivy dependencies

```sh
patch-raccoon local examples/trivy-dependencies.json
```

Open the printed brief. Trivy reports a candidate update for `lantern-parser` from `1.2.3` to `1.2.4`. In `app/package-lock.json`, `lantern-codec@1.4.0` pulls it in, and `lantern-shell@2.1.0` is the project's direct dependency. The two parent versions describe the scan. The report supplies no compatible upgrade version for either parent.

In an equivalent installed npm checkout, `npm explain lantern-parser@1.2.3` shows the dependency chain. If the existing ranges admit the fixed version, regenerate the lockfile through the normal project workflow. Otherwise find the first blocking constraint before choosing a parent upgrade. Run the project's tests, then inspect or rescan the resulting artifact. [npm explain](https://docs.npmjs.com/cli/v11/commands/npm-explain/)

The second fictional finding illustrates a separate decision: the scanner flags the OS release and supplies no package fix. Confirm coverage before proposing an OS migration.

### What the scan can establish

Native Trivy language results may contain a package graph. Preserve the package list when exporting JSON (Trivy's `--list-all-pkgs` option). Coverage depends on the analyzer and the input files. Patch Raccoon matches the vulnerable package by unique ID, name and observed version in the same result, and checks the package paths when both are supplied. It follows only reported edges, stops at project or workspace boundaries, and reports when the bounded lookup could not finish. An empty parent list supplies no proof that the package is direct. [Trivy package relationships](https://trivy.dev/docs/latest/scanner/vulnerability/#filtering-by-package-relationships) · [Trivy JSON export options](https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_repository/)

Inspector can supply a version, package manager, path and layer, but no native parent graph. Portable and imported SBOM reports also supply no verified parent chain here. Confirm constraints, compatibility and test results separately. [Inspector package fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_VulnerablePackage.html)

## Installed dependencies

Inspector can report that a vulnerable library is installed twice in one image. Your application might control one copy while a bundled tool supplies the other. With a dependency graph captured by your build, the private brief shows the parent only beside the copy that matches. Look up the named direct dependency in the source manifest corresponding to the displayed image path, check the allowed versions, then test and rescan the rebuilt image.

### Try it offline

From the checkout, generate the fictional two-copy example into a new directory. Python 3.11+ is sufficient.

```sh
mkdir -p private
python3 tests/make_package_graph.py private/lantern-example
patch-raccoon local private/lantern-example/findings.json \
  --package-graph private/lantern-example/receipts.json
```

Open the printed brief. Both installations of `lantern-parser` have version `1.2.3`. In `/app`, the captured tree shows that `lantern-shell@2.1.0` depends on it. In `/other`, the parent stays unconfirmed. The example supplies no deployment evidence. The observed shell version is an investigation starting point, and the scanner's proposed update applies to the parser.

### Capture once in your existing build

1. Have your trusted build or promotion workflow verify the **exact final platform image** and its destination ECR repository. Preserve its scoped reference and the original OCI manifest and config bytes. Use the child manifest's SHA-256 from that verified artifact. An index, tag, layer, config digest or matching CPU architecture alone cannot establish this relationship.
2. Capture the **installed graph** inside that same immutable artifact, in the application directory at its final in-image path. For an npm application, run this read-only query with an existing npm installation and direct stdout to a private file outside the image. Disabling lockfile-only mode explicitly prevents a user setting from substituting a virtual tree for the installed one.

   ```sh
   npm query ':root, *' --offline --ignore-scripts --package-lock-only=false --workspaces=false --json
   ```

3. In the protected workflow, convert the saved output. Repeat `--query` for independent projects in the same image. `PROMOTED_CHILD` is the full private ECR reference pinned to its platform digest. The converter reads the saved query. It cannot determine which image ran a command on your behalf.

   ```sh
   patch-raccoon convert npm --image "$PROMOTED_CHILD" \
     --query private/npm-query.json --output private/graph.json
   ```

4. Place the manifest, its config, and the projected graph in a private `sha256/` directory next to your receipt file. Name each blob with the 64 lowercase hex characters of its own SHA-256. Keep the original bytes. The following packaging example uses three already verified local files and writes a new bundle.

   ```sh
   python3 - "$PROMOTED_CHILD" private/manifest.json private/config.json private/graph.json private/bundle <<'PY'
   import hashlib, json, sys
   from pathlib import Path
   image, manifest, config, graph, output = sys.argv[1:]
   target = Path(output)
   target.mkdir(mode=0o700)
   blobs = target / "sha256"
   blobs.mkdir(mode=0o700)
   def store(filename):
       data = Path(filename).read_bytes()
       key = hashlib.sha256(data).hexdigest()
       (blobs / key).write_bytes(data)
       return "sha256:" + key
   if image.rsplit("@", 1)[-1] != store(manifest):
       raise SystemExit("Manifest differs from promoted subject")
   store(config)
   receipt = {"image": image, "graph_digest": store(graph)}
   (target / "receipts.json").write_text(json.dumps({
       "format": "patch-raccoon/package-graph-receipts/v1", "receipts": [receipt]}))
   PY
   ```

5. Pass `--package-graph private/bundle/receipts.json` to `patch-raccoon local`, `patch-raccoon connect` or `patch-raccoon rank`. Python callers can set `diagnose(..., package_graph=...)`. A saved setup reuses that private path. A single graph can support all applicable observations, including paged Inspector captures. Its packages never enter the findings queue independently.

Trust the producer through your existing approval or signing process. Permissions or a verified signature should protect the binding between image and graph. Local checks establish integrity and copy identity. They cannot detect a trusted producer that captured the wrong filesystem and then signed that assertion. [OCI image manifest](https://github.com/opencontainers/image-spec/blob/main/manifest.md) · [npm query](https://docs.npmjs.com/cli/v11/commands/npm-query/)

### Supported inputs and limits

- The reader supports Linux OCI platform manifests and configs accepted by the [build evidence verifier](#build-provenance). A receipt can contain multiple images. Identical receipts replay once. Different graph receipts for the same scoped image withhold attribution for that image. Invalid hashes or unreadable referenced blobs fail the run before replacing an output.
- A protected producer can supply `patch-raccoon/installed-dependencies/v1` JSON with the exact `image` and a `projects` array. Each project gives its `ecosystem` (`npm` or `pypi`), absolute in-image manifest `target` and `packages`. Each node has a unique project-local `ID`, `Name`, `Version` and optional `DependsOn` IDs and `Relationship` (`root`, `workspace`, `direct`, `indirect`). To join an installed copy, its `FilePath` must be the exact absolute in-image metadata file. A Python producer must confirm resolved dependency edges and the installed distribution's own metadata. A requirements declaration alone supplies neither.
- The npm producer keeps reachable physical packages at their observed paths and follows reciprocal edges. It leaves unresolvable workspaces, aliases and linked installations out. Range validity, the actual execution of the package and compatibility after an update require separate evidence.
- The matcher requires Inspector ECR identity, ecosystem, installed evidence, package name, version, and locator to agree. An available architecture must agree as well. It accepts neither a filename-only match nor a path inferred from a lockfile. Ambiguous or unsupported matches supply no parent. Nothing is sent to a provider. Aggregate metrics and outbound ticket plans retain their existing fields.

## Base layers

Inspector can name the image layer that supplied a vulnerable package. Many images can reuse that layer. To find repeated work, run against an existing export and inspect `base_layers.layers` in the private JSON. Each row gives the source layer digest, package observations, distinct finding references, and distinct scoped platform images. Search the queue’s evidence rows for the same `source_layer_hash` to see the affected assets and packages. The layer digest alone cannot tell you which build can replace it. [Inspector package fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_VulnerablePackage.html) · [Inspector ECR image fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_AwsEcrContainerImageDetails.html)

If you already have verified build records, use the [offline build-provenance converter](#build-provenance) to generate the map from the final and base images.

### Investigate a shared layer without a build binding

In private JSON, `base_layers.unbound_shared_layers` highlights matching Inspector source-layer hashes on at least two exact, scoped ECR platform images. Each entry lists the unbound assets and their finding references. Supplied paths that do not identify a file in the scanned artifact are omitted; an absent OS package path does not itself invalidate the image and layer observation. Image/layer pairs already matched to a build binding are excluded even if they have no usable candidate fix. A lone unbound image is not a shared-layer advisory.

Use the exact image identities and hash to look up each image's build provenance. A matching scanned layer does not establish a common base manifest, owner, rebuild, or rollout. The advisory does not create an action, and the ordinary queue and metrics stay unchanged.

### Generate base rebuild proposals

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
patch-raccoon rank --findings private/findings.json \
  --base-lineage private/base-lineage.json --format json --output private/queue.json
```

Each `base_layers.rebuild_recommendations` entry proposes `REBUILD_BASE` for one source layer, pinned base manifest, build target and team. An image joins only through its exact map binding. Each proposed OS component has an undisputed candidate fix version, identified architecture, source finding reference and affected image. Inspector can identify the layer even when its package file path is absent. This attribution does not establish that the package executed. Two independent base builds sharing the same layer remain separate. Conflicting bindings for one image and layer fail the run; an unrelated map row increments `unmatched_bindings`. A fixed version from Inspector is a candidate to validate against the actual base package repository.

The original package actions remain available, including packages with no reported fix and components that still need investigation. Rebuild proposals overlap these ordinary actions, so count them separately. After rebuilding the base, roll out its downstream images and verify with a fresh scan. A rebuild proposal does not establish successful rollout or remediation.

### Read a rebuild in a private handoff

Text and Markdown list each covered image and path under its existing package action. `REBUILD_BASE` gives the base target, its owner and pinned manifest digest. Several actions can point to one build. Rebuild it once, then track each downstream image and rollout separately. Text shows only the actions selected by `--top`.

Use `--format csv-detail` for the structured `base_rebuilds` column. The flat spreadsheet CSV can be joined to that export by action ID. Read it by header name and parse its JSON array. Each entry gives the scoped image, source layer hash, package path and a `rebuild` object. Group verified entries by base owner, target, base manifest digest and source layer hash to recover the recommendations and their associated package action IDs. The row count and all preceding columns are preserved.

A null `rebuild` means the report has no verified recommendation for that particular component. Check its build lineage and package evidence. An empty array means the action has no ECR OS package observation with a reported source layer. Never assign one image’s base target to an uncovered image in the same package action.

### Count and coverage

The diagnostic covers active Inspector ECR OS-package observations before matching to workloads. A single record on an image with multiple workloads counts once. `without_valid_source_layer` counts absent or malformed layer hashes; `with_layer_but_unbound_image` counts the remaining rows with an unverified image identity. The per-layer observations plus these two counts reconcile to `os_package_observations`. Scope or ambiguous identity can limit the result even for images sharing a registry tag. The aggregate metrics stream contains no layer hashes, team labels or build targets.

## Build provenance

Use this when Inspector reports an OS package on an ECR image and your build or promotion system already records the **exact base of the stage that produced that image**. One reviewed build record can account for many inherited layers. The result plugs into the existing queue and saved team setups.

For example, a final image contains a vulnerable system library from its base and a second vulnerable package added by the application. The private brief can now associate the library with the base recipe. The application package keeps its ordinary patch action. The operator still verifies the downstream rollout and fresh scan. [How rebuilds appear in the queue](#base-layers)

### Inputs from your existing pipeline

| Input | Who supplies it | What to preserve |
|---|---|---|
| Protected build receipts | Your verifier and promotion pipeline | Which exact platform image was promoted to which ECR repository, the verified statement's subject name and file hash, and the effective final-stage base URI and platform manifest digest. Capture the base after stage selection, build-argument resolution and platform selection. |
| Approved routes | The team responsible for build routing | Destination image repository, permitted builder and build type, pinned base URI and digest, and the owner and build target that can repair that base. Refresh the route when that base changes. |
| Local metadata blobs | Your artifact export | The verified in-toto statement and the original final and base OCI platform manifests and their configs. Place each file under its SHA-256 hex value in the directory supplied to the converter. Raw layer tarballs are unnecessary. |

**Trust starts upstream.** Verify the artifact and signature with your approved verifier and signer policy before creating a receipt. Only the trusted pipeline should be able to produce or replace receipts or approve routes. A checksum supplied with an arbitrary scan export establishes no signer identity. Preserve the statement returned by successful verification, hash those saved bytes and include that hash in the protected receipt. The converter recomputes those hashes locally. It performs no signature or certificate verification. [SLSA verification](https://slsa.dev/spec/v1.2/verifying-artifacts) · [GitHub's offline verification procedure](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)

A materials list names all kinds of dependencies, including compiler images. A shared layer can come from a common ancestor. Manifest annotations can be user-supplied. Establish the immediate base independently from the build's trusted final-stage record. If the builder cannot provide that record, keep the existing per-package queue for that image. [OCI base annotations](https://github.com/opencontainers/image-spec/blob/main/annotations.md) · [Docker build annotations](https://docs.docker.com/build/metadata/annotations/) · [SLSA provenance](https://slsa.dev/spec/v1.2/build-provenance)

### File formats

The fictional templates use placeholders for immutable digests. Replace each with the corresponding 64 lowercase hexadecimal characters. Exact URI and subject strings come from the verified build records. Save both files privately.

`receipts.json` can hold multiple images. The `image` field is the promoted ECR repository and platform digest. `subject_name` is the exact signed name, which can differ from the registry name. The trusted promotion record supplies that association.

```json
{"format":"patch-raccoon/build-receipts/v1","receipts":[{
  "image":"111111111111.dkr.ecr.us-east-1.amazonaws.com/example/app@sha256:<final>",
  "subject_name":"example/app",
  "statement_digest":"sha256:<verified-statement>",
  "final_base_uri":"pkg:docker/example/base@stable",
  "final_base_digest":"sha256:<base>"
}]}
```

`routes.json` can hold several approved targets. Each route is bound to the final repository, expected builder, build type, base material URI and base digest. If the final manifest carries `org.opencontainers.image.base.name`, the route must also supply the exact expected `base_name` value. A base-digest annotation, if present, must match the reviewed final-stage record.

```json
{"format":"patch-raccoon/build-routes/v1","routes":[{
  "image_repository":"111111111111.dkr.ecr.us-east-1.amazonaws.com/example/app",
  "builder_id":"https://build.example.invalid/worker",
  "build_type":"https://build.example.invalid/container/v1",
  "base_uri":"pkg:docker/example/base@stable",
  "base_digest":"sha256:<base>",
  "base_owner":"example-team",
  "base_target":"base/stable"
}]}
```

### Convert and use

```sh
patch-raccoon convert lineage \
  --receipts private/receipts.json --routes private/routes.json \
  --blobs private/blobs/sha256 --output private/base-lineage.json

patch-raccoon connect --source file --file private/findings.json \
  --base-lineage private/base-lineage.json --destination none --save team
patch-raccoon run team
```

Open the printed private brief to see the base target beside each covered action. The source can also be a saved single-account Inspector setup. Keep your existing destination choices. For an existing configuration, set its optional `base_lineage` path to the generated JSON. The direct queue CLI accepts the same file with `--base-lineage`.

### What the converter checks

- Each receipt identifies exactly one subject in an in-toto Statement v1 with a SLSA provenance v1 predicate. Its digest, name, allowed builder and build type must agree. The independently identified base must occur with its exact URI and unambiguous digest in `resolvedDependencies`. Explicit image digest pins in a subject or base name must agree with the structured digest. Builder and build type identities match exactly, including rejection of padded values. A provenance export with an empty builder ID or an index-only subject needs stronger upstream evidence.
- Both images must be nonempty Linux OCI platform manifests. Their OS, architecture and optional variant must agree. Version 1 supports standard tar, gzip and zstd layer descriptors. OCI indexes, Docker schema 2 manifests, external layer formats and platform-specific OS constraints fall outside this importer.
- Read the original manifest and config bytes. Verify their content hashes and config descriptor sizes. Compare the entire ordered base layer sequence and its uncompressed DiffIDs with the beginning of the final image. A config-only change can legitimately leave the layers identical. The independently recorded base digest distinguishes such variants.
- Inspector supplies a layer hash. Generate a binding for either digest representation only when it occurs entirely within the inherited prefix. A hash that also occurs in application layers is counted as ambiguous and omitted. Other valid bindings remain available. Surplus map entries can appear as unmatched bindings when the scan has no finding on those layers. [Inspector package fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_VulnerablePackage.html) · [OCI DiffIDs](https://github.com/opencontainers/image-spec/blob/main/config.md#layer-diffid)
- A malformed or incomplete receipt, a changed blob, a conflicting route or an empty receipt batch fails conversion and preserves the last output. Keep the last successful run's timestamp with that output. An image omitted from the reviewed batch has no new binding. Only counts go to the terminal. Owners and build targets stay in the private map and detailed queue.

To reproduce the fictional positive case and counterexamples offline, run `python3 -B -S -m unittest discover -s tests -p test_build_lineage.py -v`. These checks exercise conversion and queue decisions. Production coverage depends on which builds publish the required evidence.
