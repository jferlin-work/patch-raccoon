# Security

The Patch Raccoon ranking engine reads local inputs and writes local outputs. It has no network calls or third-party Python runtime dependencies. It does not apply fixes, file tickets, or publish results.

- **Local file and state boundaries:** Input readers open snapshots with non-blocking descriptors (`O_NONBLOCK`) and verify regular-file status and byte budgets via `fstat` on the open descriptor, refusing FIFOs, devices, and directories. `--output` writes stage owner-only (`0600`) files and refuse pre-existing symlinks or non-regular targets before replacement. Ticket and weekly SQLite state ledgers enforce owner-only `0600` creation and reject symlinked or group/world-accessible state files.
- **Optional [Inspector and tag collectors](docs/collection.md):** Separate from the ranker, the collectors invoke AWS CLI v2 with the operator's authorized session while scrubbing `AWS_ENDPOINT_URL*` variables and setting `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`. Run collection only on an authorized private workstation or runner with a scoped, short-lived reader identity. The ranking engine never uses AWS credentials.
- **Optional [ticket writer](docs/ticket-delivery.md):** Outbound issue writes run only when explicitly requested, persist intent receipts before submission, and fail closed when urgent P0/P1 actions are held or confidentiality checks cannot be confirmed. Jira Cloud, Jira Server/Data Center, and GitLab HTTPS transports disable redirects, verify `2xx` responses, and bypass ambient HTTP proxies (`--noproxy "*"`). Review the outbound preview and the destination project's access policy before enabling delivery.
- **Optional [build-lineage and package-graph converters](docs/installed-dependencies.md#build-provenance):** The offline converters verify content hashes and OCI platform manifest structure against protected receipts from your existing verifier and promotion pipeline. Restrict write access to receipts and approved routes; signature verification and final-stage base attestation belong to that upstream pipeline.

Keep scan exports, generated reports and snapshots private. Detailed JSON, text, Markdown and CSV can contain infrastructure identifiers. Even aggregate counts can reveal security posture. Use only synthetic data in public issues, pull requests and tests.

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/jferlin-work/patch-raccoon/security/advisories/new) for security issues in Patch Raccoon. Include the affected version or revision and enough detail to understand the impact. Use a sanitized or synthetic example; never attach live credentials or production exports. Do not disclose vulnerability details in a public issue.
