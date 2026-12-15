# Security

The Patch Raccoon ranking engine reads local inputs and writes local outputs. It has no network calls or third-party Python runtime dependencies. It does not apply fixes, file tickets, or publish results.

The optional [Inspector collector](docs/collection.md) is separate. It calls the AWS CLI with the operator's AWS credentials. Run it only on an authorized private workstation or runner with a scoped, short-lived identity. The ranking engine does not need AWS credentials.

The optional [ticket writer](docs/ticket-delivery.md) sends a limited action summary only when a run explicitly selects delivery. Each configured destination has its own audience and persistent local issue mapping. Review the outbound preview and the project’s access policy before enabling delivery on a runner.

The [build-lineage converter](docs/installed-dependencies.md#build-provenance) trusts the protected receipts from your existing verifier and promotion pipeline. Restrict write access to receipts and approved routes. The converter checks content hashes and image structure, while signature verification and the final-stage base record belong to that pipeline.

Keep scan exports, generated reports and snapshots private. Detailed JSON, text, Markdown and CSV can contain infrastructure identifiers. Even aggregate counts can reveal security posture. Use only synthetic data in public issues, pull requests and tests.

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/jferlin-work/patch-raccoon/security/advisories/new) for security issues in Patch Raccoon. Include the affected version or revision and enough detail to understand the impact. Use a sanitized or synthetic example; never attach live credentials or production exports. Do not disclose vulnerability details in a public issue.
