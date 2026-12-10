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

See [repository guidance](AGENTS.md) for engineering and spending rules. Report vulnerabilities privately using the [security policy](SECURITY.md).
