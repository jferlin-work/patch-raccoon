# Patch Raccoon

Turn scanner findings into a private work queue: what to fix first, which workloads the evidence supports, and what would verify a fix. Ranking runs locally. It does not change cloud resources or send tickets.

## Try it

With Python 3.11 or newer, run the fictional demo from a fresh clone:

```sh
git clone https://github.com/jferlin-work/patch-raccoon.git
cd patch-raccoon
python3 start.py
```

The demo needs no installation or account. On the same fictional workload, one library has a candidate patch. The other has no reported fix, so the next step is to check the installed copy and the vendor’s mitigation guidance.

In the demo, the no-fix finding ranks 24th in the severity-first comparison and second in the work queue. [See why, and what the comparison does not prove](docs/README.md#see-what-changes-your-decision).

Using an installed wheel? Run `patch-raccoon --demo --top 2`. Use a source checkout for `start.py` and the optional `contrib` tools. [Build an offline wheel](docs/api.md#build-and-install-locally).

## Run it on an export

```sh
python3 start.py local examples/portable.json
```

Open the printed `brief.txt` locally. Replace the example with an [Inspector, Trivy or scanner-neutral JSON export](docs/inputs.md). Add `--workloads FILE` if you have current deployment evidence. A missing match does not mean the image is unused; a matching digest does not prove the package ran.

<a id="set-up-once-run-again"></a>

## Pick your next step

| To… | Start here |
|---|---|
| Reuse a source and team policy | Run `python3 start.py connect`, then `python3 start.py run NAME`. [Saved setups](docs/connections.md) |
| Prepare a weekly Inspector preview with inventory, tags and routing | [Guided pilot](docs/guided-pilot.md). This prepares private work and does not contact trackers. |
| Find out what to fix or check | [Read the brief and detailed output](docs/outputs.md) · [Trace a package to the change](docs/package-updates.md) |
| Plan or send reviewed tickets | [Ticket delivery](docs/ticket-delivery.md) · [Grouped planning](docs/ticket-planning.md). Writes are separate and opt-in. |
| Check whether it helps your team | [Private pilot protocol](docs/pilot.md) · [Reproducible demo comparison](docs/verification.md). Production benefit is not established by the demo. |

## Understand a result

A proposed change is not a verified fix. Follow the action’s verification steps. For an image patch, confirm that the intended workload runs the replacement digest. [Read what each priority and evidence label means](docs/outputs.md).

[All guides and references](docs/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
