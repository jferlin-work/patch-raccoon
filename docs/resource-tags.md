# Capture AWS resource tags for ownership review

This optional source-checkout collector reads a reviewed list of Amazon ECR repositories and EC2 instances in **one AWS account and one region**. It doesn't change a tag, discover an entire account, read image contents or automatically assign owners. The ranker itself does not contact AWS. Keep scope, captured tags and identifiers in private storage.

| Scope kind | Exact ID in the scope | What is read |
|---|---|---|
| `AWS_ECR_REPOSITORY` | Repository name, including any path such as `example/web` | [ECR ListTagsForResource](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListTagsForResource.html), for the exact repository ARN |
| `AWS_EC2_INSTANCE` | Instance ID such as `i-0123456789abcdef0` | [EC2 DescribeInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html), filtered by the exact reviewed instance IDs; checks each returned account and ID |
| `AWS_ECR_CONTAINER_IMAGE` | Repository name and immutable digest, separated by `@` | AWS resource tag collection is **unsupported**. ECR's [DescribeImages](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeImages.html) image tags are image reference labels, not AWS resource tags. Image/OCI labels and Docker tags must not supply owner evidence. No image tag request or image resource row is made. |

A repository tag describes the repository. It does not independently prove who owns a workload, image build or base image. A named owner in a tag also does not prove that person or team is authorized to receive the report.

## Read-only access

Use an existing AWS CLI v2 profile with a short-lived, administrator-approved reader identity in the **same** account. The script uses [STS GetCallerIdentity](https://docs.aws.amazon.com/cli/latest/reference/sts/get-caller-identity.html) to verify the account before any resource read. That STS call needs no separate IAM allow. The collector calls only the operations above. It doesn't create or switch roles, hop across accounts, or write credentials. To cover another account, prepare and verify another explicit scope and profile and run separately.

An administrator can permit `ecr:ListTagsForResource` on the specifically reviewed repository ARNs. `ec2:DescribeInstances` does not support per-instance resource authorization. If needed, allow it on `*` only for the approved account and region. The collector's exact instance filter limits what this tool requests; it is not a permission boundary. Use only the roles your administrator approves for this scope. See the [ECR action reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecr.html) and [EC2 action reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html).

For example, the following is a **fictional** policy for one repository and one EC2 region. Omit either statement if it is not needed; have your administrator supply the real scoped ARN, partition, account, and region. Do not add tag-write permissions.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "ecr:ListTagsForResource",
      "Resource": "arn:aws:ecr:us-east-1:111111111111:repository/example/web"
    },
    {
      "Effect": "Allow",
      "Action": "ec2:DescribeInstances",
      "Resource": "*",
      "Condition": {"StringEquals": {"ec2:Region": "us-east-1"}}
    }
  ]
}
```

## Prepare and collect the scope

In a private directory, save a JSON file with this shape. Record the exact tag keys you reviewed for ownership evidence. Keys are case-sensitive; data for other keys is discarded. Listing an image is optional and records that this surface was requested but is unsupported.

```json
{
  "schema": "patch-raccoon/aws-tag-scope/v1",
  "account": "111111111111",
  "region": "us-east-1",
  "tag_keys": ["Owner", "Team"],
  "resources": [
    {"kind": "AWS_ECR_REPOSITORY", "id": "example/web"},
    {"kind": "AWS_EC2_INSTANCE", "id": "i-0123456789abcdef0"}
  ]
}
```

From a source checkout, only invoke collection against an authorized profile with those reviewed inputs:

```sh
umask 077
mkdir -p private
python3 -m contrib.collect_resource_tags \
  --scope private/tag-scope.json --profile approved-reader \
  --destination private/resource-tags-current
```

Choose a **new** capture directory under an existing private parent. The CLI stages both files and then publishes the directory. POSIX capture directories are mode `0700` and both files are mode `0600`; on Windows use a restricted user-owned parent. The tool doesn't print tag keys, tag values, account IDs, resource identifiers, continuation tokens or filenames. Output files remain sensitive.

The collector accepts up to 1,000 reviewed resources and 50 tag keys. It bounds EC2 pagination, requests, parsed response size and request time (300 seconds by default). Confirm the intended scope and choose a smaller reviewed list or an approved longer budget if a read cannot complete. A duplicate or contradictory identity, malformed page, or repeated continuation discards the capture.

## Read the receipt before trusting coverage

The capture contains exactly these files:

- `manifest.json` (`patch-raccoon/resource-tags-manifest/v1`): account, region, UTC observation time (capture start), exact reviewed tag keys, count of saved records, requested counts, API sources, `resources_sha256` over the exact `resources.json` bytes, and `scope_sha256` over the canonical reviewed input.
- `resources.json` (`patch-raccoon/resource-tags/v1`): `resources` containing `kind`, `id` and `tags` for each verified record. The manifest supplies the common account and region. An empty tag object means no **reviewed keys** were present on that successfully read resource, not that it has no tags. A failed read does not create an empty row.

Coverage is separate for each kind: **complete** means all explicitly listed resources of that kind were read; **partial** means that one or more reads did not finish or resolve; **unsupported** means an explicitly requested kind lacks a resource-tag read; **not_requested** means no resources of that kind were requested. Treat partial kinds as unknown even when a few observed rows remain. This is a local evidence receipt, not a signed provider attestation or proof that tags have not since changed.

**Verify the scope separately.** Resource counts do not detect a swapped repository, instance or image. Compare the receipt's `scope_sha256` with the fingerprint computed offline from the original scope you independently reviewed and retained. The fingerprint includes schema, account, region, sorted exact tag keys and sorted `(kind, id)` resource pairs, including unsupported requested images. It uses compact JSON with sorted object keys, escaped non-ASCII text and a trailing newline, encoded as UTF-8. A changed roster or tag-key selection requires fresh review even when a capture has the same counts.

```sh
python3 - private/tag-scope.json private/resource-tags-current/manifest.json <<'PY'
from pathlib import Path
from sys import argv

from contrib.collect_resource_tags import reviewed_scope_sha256
from patchqueue.inputs import read_json

try:
    expected = reviewed_scope_sha256(read_json(Path(argv[1])))
    actual = read_json(Path(argv[2])).get("scope_sha256")
except (ValueError, OSError):
    raise SystemExit("Could not verify local scope receipt.") from None
if actual != expected:
    raise SystemExit("Scope fingerprint differs from the reviewed original.")
print("Reviewed scope matches the capture receipt.")
PY
```

Exit `0` means the requested coverage is complete. Exit `3` means a capture was saved with partial or unsupported coverage; recheck the private receipt rather than treating missing evidence as missing ownership. Exit `2` means collection was rejected and no new capture was published. The report has no deployment or issue-tracking side effects. No live AWS validation has been run in the public test suite; automated tests use simulated CLI responses.
