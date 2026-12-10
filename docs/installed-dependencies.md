# Find the dependency behind an Inspector image finding

Inspector can report that a vulnerable library is installed twice in one image. Your application might control one copy while a bundled tool supplies the other. With a dependency graph captured by your build, the private brief shows the parent only beside the copy that matches. Look up the named direct dependency in the source manifest corresponding to the displayed image path, check the allowed versions, then test and rescan the rebuilt image.

## Try it offline

From the checkout, generate the fictional two-copy example into a new directory. Python 3.11+ is sufficient.

```sh
mkdir -p private
python3 tests/make_package_graph.py private/lantern-example
python3 start.py local private/lantern-example/findings.json \
  --package-graph private/lantern-example/receipts.json
```

Open the printed brief. Both installations of `lantern-parser` have version `1.2.3`. In `/app`, the captured tree shows that `lantern-shell@2.1.0` depends on it. In `/other`, the parent stays unconfirmed. The example supplies no deployment evidence. The observed shell version is an investigation starting point, and the scanner's proposed update applies to the parser.

## Capture once in your existing build

1. Have your trusted build or promotion workflow verify the **exact final platform image** and its destination ECR repository. Preserve its scoped reference and the original OCI manifest and config bytes. Use the child manifest's SHA-256 from that verified artifact. An index, tag, layer, config digest or matching CPU architecture alone cannot establish this relationship.
2. Capture the **installed graph** inside that same immutable artifact, in the application directory at its final in-image path. For an npm application, run this read-only query with an existing npm installation and direct stdout to a private file outside the image. Disabling lockfile-only mode explicitly prevents a user setting from substituting a virtual tree for the installed one.

   ```sh
   npm query ':root, *' --offline --ignore-scripts --package-lock-only=false --workspaces=false --json
   ```

3. In the protected workflow, convert the saved output. Repeat `--query` for independent projects in the same image. `PROMOTED_CHILD` is the full private ECR reference pinned to its platform digest. The converter reads the saved query. It cannot determine which image ran a command on your behalf.

   ```sh
   python3 -m contrib.npm_package_graph --image "$PROMOTED_CHILD" \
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

5. Pass `--package-graph private/bundle/receipts.json` to `start.py local`, `start.py connect` or the native queue CLI. Python callers can set `diagnose(..., package_graph=...)`. A saved setup reuses that private path. A single graph can support all applicable observations, including paged Inspector captures. Its packages never enter the findings queue independently.

Trust the producer through your existing approval or signing process. Permissions or a verified signature should protect the binding between image and graph. Local checks establish integrity and copy identity. They cannot detect a trusted producer that captured the wrong filesystem and then signed that assertion. [OCI image manifest](https://github.com/opencontainers/image-spec/blob/main/manifest.md) · [npm query](https://docs.npmjs.com/cli/v11/commands/npm-query/)

## Supported inputs and limits

- The reader supports Linux OCI platform manifests and configs accepted by the [build evidence verifier](build-provenance.md). A receipt can contain multiple images. Identical receipts replay once. Different graph receipts for the same scoped image withhold attribution for that image. Invalid hashes or unreadable referenced blobs fail the run before replacing an output.
- A protected producer can supply `patch-raccoon/installed-dependencies/v1` JSON with the exact `image` and a `projects` array. Each project gives its `ecosystem` (`npm` or `pypi`), absolute in-image manifest `target` and `packages`. Each node has a unique project-local `ID`, `Name`, `Version` and optional `DependsOn` IDs and `Relationship` (`root`, `workspace`, `direct`, `indirect`). To join an installed copy, its `FilePath` must be the exact absolute in-image metadata file. A Python producer must confirm resolved dependency edges and the installed distribution's own metadata. A requirements declaration alone supplies neither.
- The npm producer keeps reachable physical packages at their observed paths and follows reciprocal edges. It leaves unresolvable workspaces, aliases and linked installations out. Range validity, the actual execution of the package and compatibility after an update require separate evidence.
- The matcher requires Inspector ECR identity, ecosystem, installed evidence, package name, version, and locator to agree. An available architecture must agree as well. It accepts neither a filename-only match nor a path inferred from a lockfile. Ambiguous or unsupported matches supply no parent. Nothing is sent to a provider. Aggregate metrics and outbound ticket plans retain their existing fields.
