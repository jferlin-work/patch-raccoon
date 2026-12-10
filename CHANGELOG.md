# Changelog

## Unreleased

- The demo opens with a plain-language brief for each displayed action. It identifies where to act, why and how soon, and what to verify. Private exports can select `--format brief --output PATH`.

- Private ECS inventory and JSON evidence preserve the number of distinct running tasks seen for each service, container and image digest. The converter records its capture scope and exclusions. [#11](https://github.com/jferlin-work/patch-raccoon/issues/11)

- Private text, Markdown and CSV link verified base builds to the package actions and image components they cover. Components without a verified rebuild remain visible.

- Private CSV and Markdown handoffs identify which workload is confirmed for each artifact and what to verify when deployment evidence is missing or out of date.

- Inspector now recognizes Python pins and matching installed metadata reported under `PYTHON`, and module manifests reported under `GO`. Compatible labels can identify one change or one disputed fix. Ambiguous executables and separate install roots stay distinct.

- The collection guide explains how to retry a count mismatch with a fresh, independently verified scope while preserving the last successful capture.

- Conflicting fix reports for the same package copy now route to verification at their original urgency. Private evidence retains each finding’s claim, and disputed versions are withheld from patch and base rebuild recommendations. [#14](https://github.com/jferlin-work/patch-raccoon/issues/14)

- The text summary lists verification steps beneath each displayed package action, so a replacement or rollout check stays with the patch it verifies.

- Urgent findings without a candidate fix now guide reviewers to the installed copy and vendor advisory. Verification steps distinguish an explicitly unavailable fix from an unknown version and explain how to check an approved temporary protection. [#9](https://github.com/jferlin-work/patch-raccoon/issues/9)
