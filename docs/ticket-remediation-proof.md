# Propose a verified-gone note with reviewed evidence

The optional note is an offline draft, not a write or an issue closure. Inspector may close findings when coverage
expires or the old resource is removed. CLOSED alone and absence remain held. The supported case is one accepted
ECS change on one service/container for one exact installed Python package and one observed old ECR digest.
The successor digest must differ within the same account, region and repository; all listed replicas must already
run it. Hosts, inferred digests, multiple surfaces, manifest-only paths and version guesses are not supported.

Review native ECS DescribeServices, ListTasks and DescribeTasks exports from the same observation window. Confirm
a completed deployment and the actual digest on every named container. Obtain the Inspector PACKAGE coverage row
for the exact successor and confirm ACTIVE/SUCCESSFUL after rollout and before the new count-verified Inspector
findings capture. Both native findings captures must use the same unrestricted regional account scope and explicitly
include ACTIVE, CLOSED and SUPPRESSED via EQUALS. An omitted status filter is not valid proof scope. Each closure must
still reference the exact original image. Any active or suppressed matching advisory with an ambiguous or missing
resource locator blocks the note; legitimate findings on another identified resource do not.

Independently verify installed Python distribution metadata on the exact replacement image and account for
side-by-side or mounted copies. Record this reviewed evidence in an owner-only JSON file. It is an operator
assertion, not a signature or vendor attestation; do not create it from a desired package manifest.

```json
{"schema":"patch-raccoon/installed-distribution-review/v1","method":"python-install-metadata",
 "image":{"account":"111111111111","region":"us-east-1","repository":"example/app","digest":"sha256:<complete digest>"},
 "inspected_at":"2027-01-15T15:20:00Z","distributions":[{"name":"fixture-lib","version":"1.2.4"}]}
```

Place native sources and installation evidence beside the private proof manifest. The proof file has schema
`patch-raccoon/ticket-remediation-proof/v1`, `reviewed_by` (an operator code), `reviewed_at`,
`change_completed_at`, `observed_at`, and exact `image` as above.
Its `package` is `{name, prior_version, fixed_version}`. Its `approval` binds the confirmed group
`issue_id`, `project_id`, `remote`, `delivery`, normalized UTC `accepted_at`,
`prior_plan_sha256`, `previous_queue_sha256`, `current_queue_sha256`,
`previous_manifest_sha256` and `current_manifest_sha256`. Hash JSON plans and queues with
`contrib.ticket_lifecycle.fingerprint` on the parsed value; hash raw native manifests and source files
over their exact bytes. The `artifacts` object contains `service`, `list_tasks`, `coverage`,
`installed` and `describe_tasks`. Each source is `{filename, sha256}`, except `describe_tasks`
is an array of such objects. Source paths are adjacent private basenames. An AWS response that
reports a failed HTTP status is not usable evidence even if its rows look plausible.

Run the [history workflow](ticket-planning.md#compare-verified-captures), adding
`--remediation-proof private/proof/review.json --reviewed-proof-sha256 APPROVED_RAW_PROOF_SHA`.
The approved proof hash must come from the reviewer, not an unchecked calculation just before emission.
The queue evaluation time must be after review and no later than the actual emission clock. The entire
post-change evidence window must be no more than 24 hours old at actual CLI emission, even when replaying
a historical queue. A pending or accepted prior receipt suppresses the same proposal. Grouped apply
refuses plans with closure notes. No command sends or closes the issue.
