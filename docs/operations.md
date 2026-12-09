# Operator runbook

The ranking process is offline. Put optional credentials in the systems that collect inputs or deliver approved outputs, not in Patch Raccoon. The public repo, tests and examples need no secrets or accounts.

## First run and safe scheduling

1. Run `python3 -m patchqueue --demo` from a clean checkout.
2. Use one service or one rollout domain. Put exports and reviewed workload context in a private directory outside the checkout or under ignored `private/`. Record when you verified each workload and use team aliases instead of names or email addresses.
3. Generate detailed JSON for the owner and metrics JSONL for an approved consumer. Check feed freshness, counts, unknown ownership and why the top actions moved. Treat a partial export or missing coverage as a gap.
4. Once the manual run is useful, run the same commands on your runner or scheduler with a low-privilege identity. Keep a fixed working directory, owner-only input/output permissions, and a bounded retention period. For a multi-page Inspector run, use the [optional collector](collection.md) with a scope-matched expected count. It produces dated, verified local snapshots. Publish the finished snapshot as a unit so ranking never sees a half-written input.
5. Record the run's exit status. If it fails or an input is stale, keep the previous last-good queue clearly labeled with its original time and alert privately. Do not publish a fake zero or close Jira issues. Start with review-only scheduling. Measure a few runs before adding any ticket automation.

Example private runner script. Replace the checkout path, keep the script outside the public tree, and run it manually once. No collection job or live schedule is installed.

```sh
#!/bin/sh
set -eu
umask 077
cd /absolute/path/to/patch-raccoon
mkdir -p private/out
exec >private/out/run.log 2>&1
RACCOON_AS_OF="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 -m patchqueue \
  --findings private/findings.json --workloads private/workloads.json \
  --kev private/kev.json --epss private/epss.csv.gz --as-of "$RACCOON_AS_OF" \
  --output private/out/queue.json
python3 -m patchqueue \
  --findings private/findings.json --workloads private/workloads.json \
  --kev private/kev.json --epss private/epss.csv.gz --as-of "$RACCOON_AS_OF" \
  --format metrics-jsonl --output private/out/metrics.jsonl
```

On a workstation with cron, save this script as `private/run-patch-raccoon.sh`, then add a schedule with `crontab -e` if you want one. This example runs at 07:17 on weekdays in the scheduler’s timezone.

```cron
17 7 * * 1-5 /bin/sh /absolute/path/to/patch-raccoon/private/run-patch-raccoon.sh
```

Use the same immutable snapshots for both commands. Watch the private run status or last-good output age. For historical runs, pass the same `--as-of` to both and provide inputs from the matching time. The clock does not rewind a current export or feed.

## Git and Jira

Start with a manual handoff. Pick an action from **private** JSON, confirm the package and fix with the service owner, and map its explicitly configured `change_target` to a repository, code location, and rollout domain. Record the approved Git PR or commit URL in the Jira issue once a developer opens it. Jira gets a short summary of the change, a team owner, current urgency, and a link to an approved evidence location. It does not need a raw scan or account inventory.

If a connector is approved later:

1. Keep the mapping of `change_target` to Git repository, path and Jira project in the organization’s private configuration. Never guess a repository from a scanner field or use it as a shell command.
2. Treat `(Jira project, queue action ID)` as the upsert key. Record the mapping to the Jira issue key and Git link outside the ranking CLI. Use one writer per project or a lock and read after a timeout before retrying. Dry-run and show creates/updates before permitting writes. A new proposed fix or changed scope may be a new issue. When upgrading from queue schema v2, [reconcile existing action IDs](outputs.md#package-evidence) before creating more tickets.
3. Keep Jira open until the owner validates the deployed change and coverage shows a fresh successful scan of the affected assets. A removed finding, invalid input, stale context, or green PR alone is not closure evidence.
4. Use separate identities for the collector and for ticket writes. Existing ChatGPT Git or Jira connections are separate from the CLI and are not credentials the program can or should read.

## Credentials, only if an actual connector is added

- **Start without them.** Read exported scanner files and manually review the output. Don’t put a key in input JSON, command arguments, this repo, chat, fixtures, or environment variables passed to the ranking job.
- **GitHub** — create or use an organization-approved GitHub App, install it on the specific remediation repositories, and request short-lived installation tokens. Begin with content/metadata read access. Enable PR write only in a separately approved connector that must create PRs. Keep the App's signing credential in your managed secrets store. [GitHub’s installation auth guide](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation).
- **Jira Cloud** — use an approved OAuth application or service identity and restrict its Jira project roles. Begin with read access in one pilot project. Add the issue create/edit permissions only when the ticket writer is approved. Store the connector's client secret or token in the managed secrets store. Give the connector runtime access to that named secret only. [Jira’s required permissions and scopes](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/).
- **Collectors or metrics forwarders** — authenticate their own sandboxed identities with short-lived credentials where available. Inject only the specific secret reference into that runner or managed integration according to the target’s instructions. Never echo a token or persist it in logs. Test in a throwaway project first, rotate or revoke any credential that escapes, and never expose integration secrets to public fork pull requests.

## Datadog or another metrics consumer, design only

No integration has been started. The stable, aggregate-only JSONL is the candidate input. Compare letting an existing approved log collector read it with parsing the same file in your warehouse or dashboards. No vendor SDK belongs in the ranking code.

Before building anything, decide who owns the collector, which counts drive a useful alert, how to distinguish a failed run from a healthy zero, and whether counts are appropriate to share at that scope. Validate field mapping, timestamp semantics, retention/cost and duplicate handling using synthetic records. In Datadog, verify reserved log attributes before mapping names or routing. Do not forward detailed queue JSON. [Datadog log collection format notes](https://docs.datadoghq.com/logs/log_collection/).
