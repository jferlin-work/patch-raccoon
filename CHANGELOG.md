# Changelog

## Unreleased

- Compare action membership and observed versus explicitly expected finding drops across compatible verified snapshots. Absent findings do not prove closure or a rollout.
- Add advisory-only unverified shared-source-layer groups and an opt-in, offline known-exploited/critical-live-fix gate. No default pipeline or remediation behavior changes.

- Show Inspector scan gaps and unidentified coverage rows separately from findings, without inferring a fleet coverage percentage.

- The brief shows findings per proposed change and excluded suppression records from the supplied inputs. Aggregate metrics v1 is unchanged.

- Private JSON can show optional offline ECR image age, lifecycle policy receipts, reviewed retention tags and exact-image KEV matches without changing the queue or cleanup gates. [Evidence format](docs/ecr-image-evidence.md)
