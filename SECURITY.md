# Security

Patch Raccoon is a read-only ranking engine with local inputs and outputs. It does not collect credentials, connect to scanners, call external APIs, file tickets, take remediation actions, or publish its output. The optional test workflow uses synthetic fixtures and read-only repository access. The runtime has no third-party Python dependencies.

Run it on files you are authorized to process. Detailed JSON and text may contain infrastructure and other internal identifiers supplied in the files. Keep both private. Aggregate JSONL emits only a fixed set of count fields and an observation timestamp. Counts can still reveal posture.

Report software vulnerabilities through GitHub's private vulnerability reporting if enabled. If it's not enabled, request a private contact route in the repository without including the vulnerability, secrets, or asset details in the public issue. Never submit production exports as examples or test fixtures.
