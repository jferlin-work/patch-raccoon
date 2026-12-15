# Contributing to Patch Raccoon

1. Check open issues and pull requests before starting. Use a branch or fork and one focused pull request per change. Never push directly to protected `main`.
2. Use synthetic input and test fixtures. Keep production exports, generated queues, and credentials outside the checkout or under ignored `private/`. Review the staged paths and diff before you push.
3. Run the offline checks from the repository root with Python 3.11 or newer:

   ```sh
   python3 -S -m unittest discover -s tests -v
   python3 -S -m patchqueue --demo --format metrics-jsonl
   git diff --check
   git diff --cached --check
   ```

4. Describe what changed, what you tested, and any limitations in the pull request. Keep user-facing behavior and docs in sync. Before merging, resolve review conversations and verify the required `offline-tests` check passed for the current change against `main`.

CI also runs hash-pinned Ruff and ty in a temporary environment, not as runtime dependencies. To reproduce those checks, set `RUNNER_TEMP` to an empty temporary directory and use the lint step in [the test workflow](.github/workflows/test.yml).

See [repository guidance](AGENTS.md) for engineering and spending rules. Report vulnerabilities privately using the [security policy](SECURITY.md).

## Where changes belong

- `patchqueue/`: local ranking, evidence checks and output formats.
- `start.py` and `contrib/`: checkout workflows, including optional collectors and ticket delivery. The wheel does not include them.
- `tests/`: synthetic offline tests. `examples/`: fictional, runnable inputs.
- `docs/`: one [walkthrough](docs/README.md) plus operator reference. Update an existing guide before adding a new one.

## Review an unpublished candidate offline

Send a screened binary-capable Git patch (for example, `git diff --binary BASE TIP > candidate.patch`) with the exact base commit, candidate tree, changed paths, SHA-256 of the patch, and the bounded test command. Keep the patch outside the checkout and do not include private data. A cited author test is not an independent test.

In a clean disposable checkout at the recorded base, check the patch before running its tests. The lowercase placeholder variables below are the expected values supplied by the author:

```sh
set -e
test -z "$(git status --porcelain)"
test "$(git rev-parse HEAD)" = "$base"
test "$(shasum -a 256 "$patch" | cut -d ' ' -f 1)" = "$patch_sha256"
git apply --check --index "$patch"
git apply --index "$patch"
test "$(git write-tree)" = "$candidate_tree"
git diff --cached --name-only
```

Compare the printed paths with the reviewed list. If any check differs, stop before running tests. Keep the original checkout untouched; record independently reproduced checks and any missing checks separately.
