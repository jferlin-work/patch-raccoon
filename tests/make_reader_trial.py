"""Prepare two blinded first-view packets and the facilitator's private scoring materials."""

import argparse
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

from make_demo import ECR, cve, finding, target


ROOT = Path(__file__).resolve().parents[1]
QUESTIONS = """These cases use fictional data. Open one numbered case at a time with the facilitator. For each proposed change:

1. What did the tool find, and where would you act?
2. What would you do first, how soon, and why?
3. What would you check to decide whether it worked? What does this output already establish?

Answer in your own words. You may answer “cannot tell from this view.”
"""
HANDOFF_QUESTIONS = """
For the ranked queue, explain the order of the changes and what each one covers.
For the separate spreadsheet case, use the spreadsheet alone. How many changes are requested?
Where would you act, how soon, and what evidence supports your answer for each workload?
"""
HANDOFF_TARGET = "sample/grove"
LEGACY_REVISION = "03b14edce2c676f3f6d1aa577b83b8a3df5fe9d8"
PROJECT = """\
import json
import sys
from patchqueue import output

if not hasattr(output, "decision_units"):
    sys.exit(3)
report = json.load(sys.stdin)
route_filter = ("change_target", sys.argv[2]) if len(sys.argv) == 3 else None
json.dump(output.decision_units(report, sys.argv[1], route_filter=route_filter), sys.stdout)
"""


def revision(archive_revision, root=ROOT):
    if (root / ".git").exists():
        current = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        changes = subprocess.check_output(["git", "status", "--porcelain"], cwd=root)
        if changes or (archive_revision is not None and archive_revision != current):
            raise ValueError("Use a clean checkout at the intended revision before preparing a trial.")
        return current, "clean checkout"
    if not archive_revision or not re.fullmatch("[0-9a-f]{40}", archive_revision):
        raise ValueError("For an unpacked source archive, supply its independently verified full Git SHA with --archive-revision.")
    return archive_revision, "archive revision supplied by facilitator"


def evidence_case(directory):
    findings, workloads = [], []
    for n, name, digit, advisory, severity, env, exposure in (
        (1, "amber-wheel", "a", 1, "HIGH", "nonprod", "private"),
        (2, "fern-wheel", "b", 21, "MEDIUM", "unknown", "private"),
        (3, "maple-wheel", "c", 20, "HIGH", "prod", "public"),
    ):
        image = f"sample@sha256:{digit * 64}"
        path = ("/app/requirements.txt" if n == 3 else
                f"/app/site-packages/{name.replace('-', '_')}-1.2.3.dist-info/METADATA")
        findings.append(finding(n, image, kind=ECR, package=name, manager="PYTHON", arch=None,
                                path=path, advisory=cve(advisory), severity=severity, image_count=1))
        workloads.append(target(image, f"sample-{n}", kind=ECR, owner="sample-team", env=env, exposure=exposure))
    return case_files(directory, findings, workloads)


def priority_case(directory):
    images = [f"sample@sha256:{digit * 64}" for digit in "def0"]
    findings = [finding(i, image, kind=ECR, package="cedar-lib", path="/lib/cedar-lib")
                for i, image in enumerate(images[:2], 1)]
    workloads = [target(image, service, kind=ECR, env="nonprod", change_target="sample/cedar")
                 for image, service in zip(images[:2], ("lake", "hill"), strict=True)]
    findings.append(finding(3, images[2], kind=ECR, severity="CRITICAL", package="pine-lib", path="/lib/pine-lib"))
    findings.append(finding(4, images[3], kind=ECR, package="spruce-lib", path="/lib/spruce-lib",
                            fixed="NotAvailable", advisory=cve(23)))
    workloads.append(target(images[3], "river", kind=ECR, exposure="public"))
    return case_files(directory, findings, workloads)


def handoff_case(directory):
    # A fresh case prevents the other views from giving away the spreadsheet answers.
    findings, workloads = [], []
    for n, service, env, severity, build in (
        (1, "north", "prod", "CRITICAL", HANDOFF_TARGET),
        (2, "south", "nonprod", "HIGH", HANDOFF_TARGET),
        (3, "west", "nonprod", "HIGH", "sample/other"),
    ):
        image = f"grove@sha256:{str(n) * 64}"
        findings.append(finding(n, image, kind=ECR, severity=severity, package="linden-lib", path="/lib/linden-lib"))
        workloads.append(target(image, service, kind=ECR, env=env, change_target=build))
    return case_files(directory, findings, workloads)


def case_files(directory, findings, workloads):
    directory.mkdir()
    scan, inventory = directory / "scan.json", directory / "inventory.json"
    scan.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    inventory.write_text(json.dumps({"workloads": workloads}), encoding="utf-8")
    return ["--findings", scan, "--workloads", inventory, "--kev", ROOT / "examples/kev.json",
            "--epss", ROOT / "examples/epss.csv", "--as-of", (ROOT / "examples/as-of.txt").read_text().strip()]


def check_handoff(spreadsheet, shown):
    rows = list(csv.DictReader(io.StringIO(spreadsheet.decode("utf-8"))))
    if len(shown) != 1 or len(rows) != 2:
        raise ValueError("Expected one filtered action covering two workloads.")
    action, = shown
    expected = {(action["id"], HANDOFF_TARGET, action["priority"], item["workload"], item["priority"])
                for item in action["evidence"]}
    columns = ("action_id", "change_target", "action_priority", "workload", "scope_priority")
    if {tuple(row.get(key) for key in columns) for row in rows} != expected:
        raise ValueError("The spreadsheet scopes and priorities disagree with the facilitator key.")


def project(run, report, format_, *, handoff=False, legacy=False):
    if legacy:
        # This exact old renderer had no brief grouping or section reordering.
        groups = ([group for group in report["queue"] if group["change_target"] == HANDOFF_TARGET]
                  if handoff else report["queue"][:report["policy"]["top"]])
        return [{"action_ids": [group["id"]], "hidden_sibling_action_ids": []} for group in groups]
    try:
        return json.loads(run("-c", PROJECT, format_, *((HANDOFF_TARGET,) if handoff else ()),
                              input=json.dumps(report).encode("utf-8")))
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 3:
            raise ValueError("This candidate does not expose a reader decision projection. "
                             "Use the generator from that candidate revision to reproduce its packets.") from exc
        raise


def prepare(output, order, archive_revision, *, handoff=False, candidate=None):
    if output.exists() or output.is_symlink():
        raise ValueError("Choose a new output directory.")
    generator, generator_basis = revision(archive_revision)
    if candidate is not None:
        if not (candidate / ".git").exists():
            raise ValueError("The candidate must be a clean Git checkout.")
        commit, basis = revision(None, candidate)
    else:
        commit, basis = generator, generator_basis
    legacy = candidate is not None and commit == LEGACY_REVISION

    def run(*args, input=None):
        return subprocess.check_output([sys.executable, "-E", "-B", "-S", *args], cwd=candidate or ROOT,
                                       input=input, timeout=30)

    # All inputs are bundled fictional fixtures. Only completed ZIPs are published.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp).resolve()
        cases = {"context": evidence_case(work / "context")}
        if handoff:
            cases["priority"] = priority_case(work / "priority")
            cases["handoff"] = handoff_case(work / "handoff")
        labels = ["priority", "context", "handoff"] if order == "priority-first" else list(cases)
        formats = ["brief", "text"]
        if secrets.randbelow(2):
            formats.reverse()
        sheets = {"A": {}, "B": {}}
        keys = {}
        manifest = {"schema": "patch-raccoon.reader-assignment.v2",
                    "revision": commit, "revision_source": basis, "readers": {}, "cases": []}
        manifest["selection_source"] = "known legacy renderer" if legacy else "candidate renderer"
        if handoff or candidate:
            manifest.update(generator_revision=generator, generator_revision_source=generator_basis)
        scores = io.StringIO(newline="")
        writer = csv.writer(scores)
        writer.writerow(["reader", "case", "action_id", "attempted", "first_exposure", "help_received", "elapsed_seconds",
                         "answer", "what", "where", "why", "how_soon", "verification", "first_incorrect_inference"])
        for ix, label in enumerate(labels, 1):
            args = cases[label]
            name = f"case-{ix:02}.csv" if label == "handoff" else f"case-{ix:02}.txt"
            report = json.loads(run("-m", "patchqueue", *args, "--format", "json"))
            actions = {group["id"]: group for group in report["queue"]}
            case = {"file": name, "fixture": label, "as_of": report["policy"]["as_of"]}
            spreadsheet = None
            if label == "handoff":
                case["handoff_target"] = HANDOFF_TARGET
                dest = work / name
                run("-m", "patchqueue", *args, "--format", "csv", "--handoff-target", HANDOFF_TARGET, "--output", dest)
                spreadsheet = dest.read_bytes()
            keys[name] = {}
            manifest["cases"].append(case)
            for reader, fmt in zip(sheets, formats, strict=True):
                view = "csv" if label == "handoff" else fmt
                units = project(run, report, view, handoff=label == "handoff", legacy=legacy)
                shown = [actions[action] for unit in units for action in unit["action_ids"]]
                trial = manifest["readers"].setdefault(reader, {"format": fmt, "decision_units": {}})
                trial["decision_units"][name] = units
                if spreadsheet is not None:
                    check_handoff(spreadsheet, shown)
                    content = spreadsheet
                else:
                    dest = work / "rendered.txt"
                    run("-m", "patchqueue", *args, "--format", fmt, "--output", dest)
                    content = dest.read_bytes()
                sheets[reader][name] = content
                for row in shown:
                    keys[name][row["id"]] = row
                    writer.writerow([reader, name, row["id"], *([""] * 11)])

        for reader, fmt in zip(sheets, formats, strict=True):
            files = sheets[reader]
            manifest["readers"][reader]["sha256"] = {name: sha256(data).hexdigest() for name, data in files.items()}
            with ZipFile(work / f"reader-{reader}.zip", "x", ZIP_DEFLATED) as archive:
                archive.writestr("instructions.txt", QUESTIONS + (HANDOFF_QUESTIONS if handoff else ""))
                for name, data in files.items():
                    archive.writestr(name, data)

        onboarding = run("start.py")
        manifest["onboarding"] = {"file": "optional-onboarding.txt", "scored": False,
                                  "sha256": sha256(onboarding).hexdigest()}
        with ZipFile(work / "facilitator.zip", "x", ZIP_DEFLATED) as archive:
            archive.write(ROOT / "docs/reader-trial.md", "protocol.md")
            archive.writestr("assignment.json", json.dumps(manifest, indent=2))
            archive.writestr("displayed-actions.json", json.dumps({name: list(actions.values())
                                                                   for name, actions in keys.items()}, indent=2))
            archive.writestr("scores.csv", scores.getvalue())
            archive.writestr("optional-onboarding.txt", onboarding)
        if candidate is not None:
            revision(commit, candidate)
        # Reserve a new destination only after all three archives are complete.
        output.mkdir(mode=0o700)
        published = []
        try:
            for path in work.glob("*.zip"):
                path.chmod(0o600)
                published.append(path.replace(output / path.name))
        except OSError:
            for path in published:
                path.unlink()
            output.rmdir()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory under an existing private location")
    parser.add_argument("--order", choices=("context-first", "priority-first", "quick-start-first"),
                        default="context-first", help="order held-out text cases; priority-first requires --handoff")
    parser.add_argument("--archive-revision", help="independently verified commit for an unpacked archive")
    parser.add_argument("--handoff", action="store_true", help="add queue-order and filtered spreadsheet exercises")
    parser.add_argument("--candidate", type=Path, help="run the CLI from a trusted clean Git checkout")
    args = parser.parse_args()
    if args.order == "priority-first" and not args.handoff:
        parser.error("--order priority-first requires --handoff")
    try:
        prepare(args.output, args.order, args.archive_revision, handoff=args.handoff, candidate=args.candidate)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"Could not prepare reader packets. {exc}\n")
    print("Two reader packets and a separate facilitator packet are ready. Give each reader only their assigned ZIP.")


if __name__ == "__main__":
    main()
