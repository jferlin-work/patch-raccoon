# Turn build evidence into a private rebuild target

Use this when Inspector reports an OS package on an ECR image and your build or promotion system already records the **exact base of the stage that produced that image**. One reviewed build record can account for many inherited layers. The result plugs into the existing queue and saved team setups.

For example, a final image contains a vulnerable system library from its base and a second vulnerable package added by the application. The private brief can now associate the library with the base recipe. The application package keeps its ordinary patch action. The operator still verifies the downstream rollout and fresh scan. [How rebuilds appear in the queue](layers.md)

## Inputs from your existing pipeline

| Input | Who supplies it | What to preserve |
|---|---|---|
| Protected build receipts | Your verifier and promotion pipeline | Which exact platform image was promoted to which ECR repository, the verified statement's subject name and file hash, and the effective final-stage base URI and platform manifest digest. Capture the base after stage selection, build-argument resolution and platform selection. |
| Approved routes | The team responsible for build routing | Destination image repository, permitted builder and build type, pinned base URI and digest, and the owner and build target that can repair that base. Refresh the route when that base changes. |
| Local metadata blobs | Your artifact export | The verified in-toto statement and the original final and base OCI platform manifests and their configs. Place each file under its SHA-256 hex value in the directory supplied to the converter. Raw layer tarballs are unnecessary. |

**Trust starts upstream.** Verify the artifact and signature with your approved verifier and signer policy before creating a receipt. Only the trusted pipeline should be able to produce or replace receipts or approve routes. A checksum supplied with an arbitrary scan export establishes no signer identity. Preserve the statement returned by successful verification, hash those saved bytes and include that hash in the protected receipt. The converter recomputes those hashes locally. It performs no signature or certificate verification. [SLSA verification](https://slsa.dev/spec/v1.2/verifying-artifacts) · [GitHub's offline verification procedure](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)

A materials list names all kinds of dependencies, including compiler images. A shared layer can come from a common ancestor. Manifest annotations can be user-supplied. Establish the immediate base independently from the build's trusted final-stage record. If the builder cannot provide that record, keep the existing per-package queue for that image. [OCI base annotations](https://github.com/opencontainers/image-spec/blob/main/annotations.md) · [Docker build annotations](https://docs.docker.com/build/metadata/annotations/) · [SLSA provenance](https://slsa.dev/spec/v1.2/build-provenance)

## File formats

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

## Convert and use

```sh
python3 -m contrib.build_lineage \
  --receipts private/receipts.json --routes private/routes.json \
  --blobs private/blobs/sha256 --output private/base-lineage.json

python3 start.py connect --source file --file private/findings.json \
  --base-lineage private/base-lineage.json --destination none --save team
python3 start.py run team
```

Open the printed private brief to see the base target beside each covered action. The source can also be a saved single-account Inspector setup. Keep your existing destination choices. For an existing configuration, set its optional `base_lineage` path to the generated JSON. The direct queue CLI accepts the same file with `--base-lineage`.

## What the converter checks

- Each receipt identifies exactly one subject in an in-toto Statement v1 with a SLSA provenance v1 predicate. Its digest, name, allowed builder and build type must agree. The independently identified base must occur with its exact URI and unambiguous digest in `resolvedDependencies`. Explicit image digest pins in a subject or base name must agree with the structured digest. Builder and build type identities match exactly, including rejection of padded values. A provenance export with an empty builder ID or an index-only subject needs stronger upstream evidence.
- Both images must be nonempty Linux OCI platform manifests. Their OS, architecture and optional variant must agree. Version 1 supports standard tar, gzip and zstd layer descriptors. OCI indexes, Docker schema 2 manifests, external layer formats and platform-specific OS constraints fall outside this importer.
- Read the original manifest and config bytes. Verify their content hashes and config descriptor sizes. Compare the entire ordered base layer sequence and its uncompressed DiffIDs with the beginning of the final image. A config-only change can legitimately leave the layers identical. The independently recorded base digest distinguishes such variants.
- Inspector supplies a layer hash. Generate a binding for either digest representation only when it occurs entirely within the inherited prefix. A hash that also occurs in application layers is counted as ambiguous and omitted. Other valid bindings remain available. Surplus map entries can appear as unmatched bindings when the scan has no finding on those layers. [Inspector package fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_VulnerablePackage.html) · [OCI DiffIDs](https://github.com/opencontainers/image-spec/blob/main/config.md#layer-diffid)
- A malformed or incomplete receipt, a changed blob, a conflicting route or an empty receipt batch fails conversion and preserves the last output. Keep the last successful run's timestamp with that output. An image omitted from the reviewed batch has no new binding. Only counts go to the terminal. Owners and build targets stay in the private map and detailed queue.

To reproduce the fictional positive case and counterexamples offline, run `python3 -B -S -m unittest discover -s tests -p test_build_lineage.py -v`. These checks exercise conversion and queue decisions. Production coverage depends on which builds publish the required evidence.
