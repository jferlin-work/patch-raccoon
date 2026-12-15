# Operator runbook

For Inspector, start with the [guided pilot](guided-pilot.md) for one preview from saved inputs, or the [weekly preview](weekly-run.md) for count verification, run history and missed-run checks. This page covers ranking existing local files. Ticket delivery stays separate.

The ranking process is offline. Put optional credentials in the systems that collect inputs or deliver approved outputs, not in Patch Raccoon. The public repo, tests and examples need no secrets or accounts.

For a saved source, destination and team policy, start with the [connection wizard](connections.md). Schedule `python3 start.py run NAME` from the same private working directory for local inputs. The native CLI below supports additional evidence feeds.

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

For automated handoff, use the [per-destination ticket workflow](ticket-delivery.md). Give the runner a persistent state directory and approved issue credentials for each selected destination. Keep collector and ticket identities separate. Trace a ticket's reference to its action in the local preview. Keep remediation verification and any decision to close the issue with the responsible team.

## Datadog or another metrics consumer, design only

No integration has been started. The stable, aggregate-only JSONL is the candidate input. Compare letting an existing approved log collector read it with parsing the same file in your warehouse or dashboards. No vendor SDK belongs in the ranking code.

Before building anything, decide who owns the collector, which counts drive a useful alert, how to distinguish a failed run from a healthy zero, and whether counts are appropriate to share at that scope. Validate field mapping, timestamp semantics, retention/cost and duplicate handling using synthetic records. In Datadog, verify reserved log attributes before mapping names or routing. Do not forward detailed queue JSON. [Datadog log collection format notes](https://docs.datadoghq.com/logs/log_collection/).
