# Which dependency or build do I change?

Start with the affected copy, its reported version, and the proposed action. Open the private brief next to your source checkout. A scanner can identify a fixed library release without identifying the line your team should edit.

| What the brief shows | Where to look and how to check |
|---|---|
| Direct dependency in a Trivy result | Find its allowed version range in the project or workspace manifest behind the reported target. If a patch is available, check whether the current range already permits it. Resolve with your usual package manager and verify the resulting version. |
| A dependency pulled in by another package | Start with the package that directly depends on the affected copy. Trace it to the named direct dependency if one is reported. A lockfile refresh may suffice. If a constraint blocks the fixed version, check the release notes and compatibility of the package that owns the constraint. |
| Declaration or lockfile, with no dependency graph | Check the source manifest and dependency tree. Find all affected copies in the built artifact. A lockfile entry alone cannot establish which copy shipped. |
| Installed package or bundled binary | Trace its path back to the dependency declaration, build recipe or upstream distribution. Rebuild through that source and verify the affected copy. A path in an installed image may have no editable counterpart in the application repository. |
| Several possible fixed versions | Compare the reported alternatives with the vendor advisory for the exact installed release, distribution and support channel. For example, `1.2.4, 2.3.1` may describe different maintained branches. The scanner alone cannot tell you to move from 1.x to 2.x. |
| OS package on a release Trivy flags as past support | Verify your vendor, release channel and extended-support coverage. If coverage ended, plan a move to a supported OS or base image. Check the replacement artifact against the advisory. A support flag does not identify a fixed package or destination release. |
| Package inherited from an image base | Use a verified base build when the brief names one. Without lineage, check the final-stage base for the exact image. Verify each consuming workload's replacement digest. |

## Try the fictional three-package example

```sh
python3 start.py local examples/trivy-dependencies.json
```

Open the printed brief. Trivy reports a candidate update for `lantern-parser` from `1.2.3` to `1.2.4`. In `app/package-lock.json`, `lantern-codec@1.4.0` pulls it in, and `lantern-shell@2.1.0` is the project's direct dependency. The two parent versions describe the scan. The report supplies no compatible upgrade version for either parent.

In an equivalent installed npm checkout, `npm explain lantern-parser@1.2.3` shows the dependency chain. If the existing ranges admit the fixed version, regenerate the lockfile through the normal project workflow. Otherwise find the first blocking constraint before choosing a parent upgrade. Run the project's tests, then inspect or rescan the resulting artifact. [npm explain](https://docs.npmjs.com/cli/v11/commands/npm-explain/)

The second fictional finding illustrates a separate decision: the scanner flags the OS release and supplies no package fix. Confirm coverage before proposing an OS migration.

## What the scan can establish

Native Trivy language results may contain a package graph. Preserve the package list when exporting JSON (Trivy's `--list-all-pkgs` option). Coverage depends on the analyzer and the input files. Patch Raccoon matches the vulnerable package by unique ID, name and observed version in the same result, and checks the package paths when both are supplied. It follows only reported edges, stops at project or workspace boundaries, and reports when the bounded lookup could not finish. An empty parent list supplies no proof that the package is direct. [Trivy package relationships](https://trivy.dev/docs/latest/scanner/vulnerability/#filtering-by-package-relationships) · [Trivy JSON export options](https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_repository/)

Inspector's vulnerable package record can supply a candidate version, package manager, file path and image layer. It has no native parent dependency graph. Supply one captured by the image build with `--package-graph` to match an installed copy to its parent. [Inspector build graph setup](installed-dependencies.md) The current portable format and imported SBOM reports also supply no verified parent chain to this feature. Use your source manifest, lockfile and build graph to fill that gap. To recommend a specific framework or runtime upgrade, you also need trusted version constraints, compatible releases and a build/test result. [Inspector package fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_VulnerablePackage.html)
