# Patch Raccoon

Which package should we change, where does it run, and how will we know the fix shipped? Patch Raccoon turns Inspector, Trivy or [portable JSON](docs/inputs.md) into a private review queue. It runs locally with Python 3.11+ and no third-party runtime dependencies.

## Try it

```sh
git clone https://github.com/jferlin-work/patch-raccoon.git
cd patch-raccoon
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
patch-raccoon demo
```

The commands above use a POSIX shell. Want to try it without installing? From the checkout run `python3 start.py`. Look for **Act now (P0)**. The same fictional service needs two different responses: review a library update and investigate a second library with no reported fix. The demo needs no account and makes no cloud or ticket calls. If build tools are not installed, pip may fetch them; see the [offline wheel build](docs/inputs.md#build-and-install-locally).

**[Walkthrough: from a scan to an owner handoff](docs/README.md)** · [Skip to your first export](docs/README.md#use-your-first-export)

<a id="set-up-once-run-again"></a>

## Understand a result

A scanner finding is not a deployment. A deployed image is not proof that a package ran. A missing match is not permission to retire an image.

[Read a result](docs/outputs.md) · [Repeat a private run](docs/weekly-run.md) · [Install the wheel or use Python](docs/inputs.md#build-and-install-locally)

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
