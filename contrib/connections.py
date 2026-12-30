"""Configure a findings source and the team’s chosen issue destinations. Setup stays offline."""

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
from urllib.parse import quote

from patchqueue.inputs import (
    AWS_REGION,
    GCP_IMAGE_PATTERN,
    read_json,
    regular_file,
    single_account_inspector_filters,
)
from .private_files import private_directory, save_new, staged_run

FORMAT = "patch-raccoon/connections/v1"
SOURCES = {"file": ("file",), "aws": ("profile", "region", "account"), "gcp": ("image",)}
DESTINATIONS = {"none": (), "github": ("repo",), "gitlab": ("repo",), "jira": ("site", "key")}
SEGMENT = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
PATTERNS = {
    "file": r"(?:/|[A-Za-z0-9_.])[A-Za-z0-9_./ -]*\.json",
    "epss_file": r"(?:/|[A-Za-z0-9_.])[A-Za-z0-9_./ -]*\.csv(?:\.gz)?",
    "profile": r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",
    "region": AWS_REGION.pattern,
    "account": r"[0-9]{12}",
    "image": GCP_IMAGE_PATTERN,
    "repo": rf"{SEGMENT}(?:/{SEGMENT})+",
    "site": r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.atlassian\.net",
    "key": r"[A-Z][A-Z0-9]{1,9}",
    "name": r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}",
}
PROMPTS = {
    "file": "Local findings JSON path", "profile": "Existing AWS CLI v2 SSO role profile",
    "region": "Inspector region", "account": "Target AWS account (12 digits)",
    "image": "Artifact Registry image (LOCATION-docker.pkg.dev/PROJECT/REPOSITORY/IMAGE@sha256:DIGEST)",
    "repo": "Issue repository (owner/repo or GitLab group/subgroup/project)",
    "site": "Jira Cloud site (example.atlassian.net)", "key": "Jira project key (e.g. DEMO)",
}
# Scope names have no reason to contain a recognizable credential. Reject rather than redact and save it.
TOKEN = re.compile(r"(?:github_pat_|gh[pousr]_|glpat-|ATATT|AIza|(?:AKIA|ASIA)[A-Z0-9]{16})", re.I)


class SetupError(ValueError):
    """A static diagnostic that can be printed without disclosing rejected input."""


class ScopeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error can repeat arbitrary rejected values, including secrets.
        self.exit(2, f"Invalid arguments for {self.prog}. Use --help for supported options.\n")


def field(key, value):
    if (not isinstance(value, str) or len(value) > 512 or TOKEN.search(value)
            or not re.fullmatch(PATTERNS[key], value)
            or (key in {"file", "epss_file"} and value.startswith("//"))):
        raise SetupError(f"Invalid {key}. See connect --help for the expected scope.")
    return value


def endpoint(data, kinds):
    if not isinstance(data, dict) or not isinstance(data.get("type"), str) or data["type"] not in kinds:
        raise SetupError("Unknown source or destination. Choose from the listed providers.")
    kind = data["type"]
    optional = set()
    if kind in {"github", "gitlab", "jira"}:
        optional.update(("visibility", "detail"))
        visibility, detail = data.get("visibility", "confidential"), data.get("detail", "reference-only")
        from .tickets.privacy import DETAILS, VISIBILITIES
        if (not isinstance(visibility, str) or visibility not in VISIBILITIES
                or not isinstance(detail, str) or detail not in DETAILS):
            raise SetupError("Choose a supported ticket visibility and evidence level.")
        if visibility == "public" and detail != "reference-only":
            raise SetupError("Public destinations allow reference-only ticket evidence.")
    if kind == "jira":
        optional.update(("issue_type_id", "edition", "security_level_id"))
        for key in ("issue_type_id", "security_level_id"):
            if key in data and (not isinstance(data[key], str) or not re.fullmatch(r"[1-9][0-9]{0,17}", data[key])):
                raise SetupError("Supply numeric Jira issue type and security level IDs.")
        if data.get("edition", "cloud") not in ("cloud", "self-managed"):
            raise SetupError("Choose Jira Cloud or Jira Server/Data Center explicitly.")
        if "security_level_id" in data and visibility == "public":
            raise SetupError("A public Jira opt-out cannot declare a confidential issue level.")
    if kind == "gitlab":
        optional.add("host")
        if "host" in data and data["host"] == "gitlab.com":
            raise SetupError("Use the existing GitLab.com target syntax, without an explicit host.")
    if set(data) - optional != {"type", *kinds[kind]}:
        raise SetupError("Missing or unexpected fields for the selected provider. See connect --help.")
    for key in kinds[kind]:
        value = data[key]
        if kind == "jira" and key == "site" and data.get("edition") == "self-managed":
            if isinstance(value, str) and value.endswith(".atlassian.net"):
                raise SetupError("Use the Jira Cloud target for an Atlassian Cloud site.")
            issue_host(value)
        else:
            field(key, value)
    if kind == "gitlab" and "host" in data:
        issue_host(data["host"])
    if kind == "github" and data["repo"].count("/") != 1:
        raise SetupError("GitHub requires exactly owner/repository.")
    return data


def issue_host(value):
    from .tickets.providers.transport import HOST
    if not isinstance(value, str) or len(value) > 253 or not HOST.fullmatch(value) or TOKEN.search(value):
        raise SetupError("Supply a lowercase HTTPS destination hostname without protocol, ports or paths.")
    return value


def target_name(dest):
    if dest["type"] == "jira":
        provider = "jira-server" if dest.get("edition") == "self-managed" else "jira"
        return f"{provider}:{dest['site']}/{dest['key']}"
    if dest["type"] == "gitlab" and "host" in dest:
        return f"gitlab-host:{dest['host']}/{dest['repo']}"
    return f"{dest['type']}:{dest['repo']}"


def target_spec(dest):
    base = target_name(dest) + ("/" + dest["issue_type_id"] if "issue_type_id" in dest else "")
    return base + "".join(f";{key}={dest[key]}" for key in ("visibility", "detail", "security_level_id") if key in dest)


def parse_target(spec):
    spec, *options = spec.split(";")
    extras = {}
    for option in options:
        key, sep, value = option.partition("=")
        if not sep or not value or key in extras or key not in {"visibility", "detail", "security_level_id"}:
            raise SetupError("Unexpected destination option. See the ticket delivery guide.")
        extras[key] = value
    kind, _, value = spec.partition(":")
    if kind in {"jira", "jira-server"}:
        parts = value.split("/")
        if len(parts) not in {2, 3}:
            raise SetupError("Use jira:SITE/KEY or jira:SITE/KEY/TYPE_ID.")
        data = dict(zip(("site", "key", "issue_type_id"), parts))
        if kind == "jira-server":
            kind = "jira"
            data["edition"] = "self-managed"
    elif kind == "gitlab-host":
        host, _, repo = value.partition("/")
        kind, data = "gitlab", {"host": host, "repo": repo}
    elif kind in {"github", "gitlab"}:
        data = {"repo": value}
    else:
        raise SetupError("Use a supported --target scope. See connect --help.")
    return endpoint({"type": kind, **data, **extras}, DESTINATIONS)


def targets(config):
    if ("destination" in config) == ("destinations" in config):
        raise SetupError("Choose either a destination or a list of destinations.")
    if "destination" in config:
        dest = endpoint(config["destination"], DESTINATIONS)
        return [] if dest["type"] == "none" else [dest]
    entries = config["destinations"]
    if not isinstance(entries, list):
        raise SetupError("destinations must be an array.")
    found = set()
    for entry in entries:
        endpoint(entry, DESTINATIONS)
        if entry["type"] == "none" or target_name(entry).casefold() in found:
            raise SetupError("List each destination once. Use an empty list for local-only work.")
        found.add(target_name(entry).casefold())
    return entries


def validate(config):
    if (not isinstance(config, dict) or config.get("format") != FORMAT
            or set(config) - {"format", "source", "destination", "destinations", "workloads", "digest_map",
                              "kev", "epss", "coverage", "base_lineage", "package_graph", "routing_policy",
                              "policy", "guided"}):
        raise SetupError("Unknown configuration version or fields.")
    endpoint(config.get("source"), SOURCES)
    targets(config)
    for name in ("workloads", "digest_map", "kev", "base_lineage", "package_graph", "routing_policy"):
        if name in config:
            field("file", config[name])
    if "digest_map" in config and not ({"workloads", "guided"} & config.keys()):
        raise SetupError("--digest-map requires --workloads.")
    if "epss" in config:
        field("epss_file", config["epss"])
    if "coverage" in config:
        entries = config["coverage"]
        if not isinstance(entries, list) or not entries:
            raise SetupError("coverage must be a nonempty array of local JSON paths.")
        for item in entries:
            field("file", item)
    if "policy" in config:
        make_policy(config)
    return config


def make_policy(config):
    from patchqueue import Policy

    settings = config.get("policy", {})
    if not isinstance(settings, dict) or set(settings) - {
        "sla_days", "top", "high_epss", "max_context_age_hours", "max_runtime_age_hours", "max_epss_age_days"
    }:
        raise SetupError("Unrecognized policy settings. See docs/setup.md.")
    try:
        return Policy(as_of=datetime.now(UTC), **settings)
    except ValueError:
        raise SetupError("Invalid policy values. Use supported severities and nonnegative elapsed days.") from None


def load_config(name):
    path = private_directory(create=False) / (field("name", name) + ".json")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or
            (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o022))):
        raise SetupError("Choose a regular configuration owned and writable only by you.")
    regular_file(path, 8192)
    return validate(read_json(path))


def configure(args):
    interactive = args.source is None and args.destination is None and not args.target and not args.config
    values = {k: getattr(args, k) for k in PROMPTS if getattr(args, k) is not None}
    if args.config is not None:
        overrides = (args.source, args.destination, args.workloads, args.digest_map, args.kev, args.epss,
                     args.base_lineage, args.package_graph, args.routing_policy, args.sla, args.policy, args.issue_type_id)
        if args.target or args.coverage or values or any(v is not None for v in overrides):
            raise SetupError("Use the saved configuration on its own. To change scope, save a new configuration.")
        return load_config(args.config)
    if interactive:
        print("Enter scope names only. Credentials stay with your approved client.")
        args.source = input("Findings source [file/aws/gcp] (file): ").strip() or "file"
        choices = input("Issue destinations (github,gitlab,jira in any combination; Return for none): ").strip()
        selected = [kind.strip() for kind in choices.split(",")] if choices else ["none"]
    else:
        selected = [args.destination] if args.destination else []
    if args.target and selected:
        raise SetupError("Use repeated --target scopes or the single --destination form.")
    config = {"format": FORMAT}
    entries = [parse_target(spec) for spec in args.target or []]
    if not selected and not entries:
        raise SetupError("Supply --target or select --destination none.")
    for label, kind, kinds in [("source", args.source, SOURCES), *(("destination", k, DESTINATIONS) for k in selected)]:
        if kind not in kinds:
            raise SetupError("Choose both --source file|aws|gcp and --destination none|github|gitlab|jira.")
        data = {"type": kind}
        for key in kinds[kind]:
            if key in values:
                data[key] = values.pop(key)
            elif interactive:
                data[key] = input(PROMPTS[key] + ": ").strip()
        if kind == "jira":
            issue_type = args.issue_type_id
            if interactive:
                issue_type = input("Jira issue type ID for ticket writes (Return for previews only): ").strip()
            if issue_type:
                data["issue_type_id"] = issue_type
        if label == "source":
            config[label] = endpoint(data, kinds)
        elif len(selected) == 1:
            config[label] = endpoint(data, kinds)
        else:
            entries.append(endpoint(data, kinds))
    if args.issue_type_id and selected != ["jira"]:
        raise SetupError("--issue-type-id applies only to the single Jira destination.")
    if entries:
        config["destinations"] = entries
    if values:
        raise SetupError("Remove scope fields that do not belong to the selected providers.")
    for name in ("workloads", "digest_map", "kev", "epss", "package_graph", "base_lineage", "routing_policy"):
        if getattr(args, name) is not None:
            config[name] = getattr(args, name)
    if args.coverage:
        config["coverage"] = list(args.coverage)
    if interactive and args.sla is None and args.policy is None:
        args.sla = input("Optional SLA (severity=days, comma-separated; Return for none): ").strip() or None
    if args.sla is not None:
        try:
            from patchqueue.age import parse_sla
            config["policy"] = {"sla_days": parse_sla(args.sla)}
        except ValueError:
            raise SetupError("Use severity=days pairs with a whole, nonnegative day limit per severity.") from None
    if args.policy is not None:
        path = Path(field("file", args.policy))
        regular_file(path, 4096)
        config["policy"] = read_json(path)
    if interactive and not (args.save or args.check or args.preview):
        args.save = input("Save as private/NAME.json? Enter a new name or press Return for a plan only: ").strip() or None
    return validate(config)


def destination_command(dest):
    if dest["type"] == "github":
        return ["gh", "api", "--hostname", "github.com", "--method", "GET", "--silent",
                f"repos/{dest['repo']}/issues?per_page=1"]
    if dest["type"] == "gitlab":
        return ["glab", "api", "--hostname", "gitlab.com", "--method", "GET", "--silent",
                f"projects/{quote(dest['repo'], safe='')}/issues?per_page=1"]
    return None


def reuse_command(config, name, policy_path, command):
    argv = [*command, "connect"]
    if name:
        return shlex.join(argv + ["--config", name])
    for label in ("source", "destination"):
        if label not in config:
            continue
        data = config[label]
        if label == "destination" and data["type"] != "none" and any(k in data for k in (
                "host", "edition", "visibility", "detail", "security_level_id")):
            argv.extend(["--target", target_spec(data)])
            continue
        argv.extend(["--" + label, data["type"]])
        for key in (SOURCES if label == "source" else DESTINATIONS)[data["type"]]:
            argv.extend(["--" + key, data[key]])
    if "destinations" in config:
        for dest in targets(config):
            argv.extend(["--target", target_spec(dest)])
        if not targets(config):
            argv.extend(["--destination", "none"])
    elif "--target" not in argv and "issue_type_id" in config["destination"]:
        argv.extend(["--issue-type-id", config["destination"]["issue_type_id"]])
    for flag, key in (("--workloads", "workloads"), ("--digest-map", "digest_map"), ("--kev", "kev"),
                      ("--epss", "epss"), ("--package-graph", "package_graph"), ("--base-lineage", "base_lineage"),
                      ("--routing-policy", "routing_policy")):
        if key in config:
            argv.extend([flag, config[key]])
    for path in config.get("coverage", ()):
        argv.extend(["--coverage", path])
    if policy_path:
        argv.extend(["--policy", policy_path])
    elif "sla_days" in config.get("policy", {}):
        argv.extend(["--sla", ",".join(f"{key.lower()}={days}" for key, days in config["policy"]["sla_days"].items())])
    return shlex.join(argv)


def plan(config, name, policy_path, command):
    source = config["source"]
    reuse = reuse_command(config, name, policy_path, command)
    workloads = ["--workloads", config["workloads"]] if "workloads" in config else []
    print(f"Source: Configured ({source['type']}).")
    capture = ""
    if source["type"] == "aws":
        print("Use a read-only AWS CLI v2 SSO profile with inspector2:ListFindings. Independently count all "
              "ACTIVE package findings in this account and region. Set EXPECTED_TOTAL to that count before running:")
        cmd = [*command, "aws", "--profile", source["profile"], "--region", source["region"],
               "--account", source["account"], *workloads, "--run"]
        extra_evidence = any(k in config for k in ("base_lineage", "package_graph", "digest_map", "kev", "epss", "coverage"))
        if name or extra_evidence:
            if not name:
                print("Save this setup as pilot before collecting with the supplied build or threat evidence.")
            cmd = [*command, "run", name or "pilot", "--collect"]
        print(shlex.join(cmd) + ' --expect-total "${EXPECTED_TOTAL:?supply independent count}"')
        capture = ' --capture "${CAPTURE:?path to the verified capture directory}"'
    elif source["type"] == "file":
        if name:
            print("Prepare local work: " + shlex.join([*command, "run", name]))
        else:
            print("Save this setup to run it with your selected settings.")
    else:
        image = source["image"]
        project = image.split("/")[1]
        print("GCP export only. In a private shell with an approved gcloud session, list existing occurrences "
              "for this digest. The identity needs permission to list occurrences in the project. Use a new private directory:")
        print('(umask 077 && d=$(mktemp -d) && ' + shlex.join(
            ["gcloud", "artifacts", "vulnerabilities", "list", image, "--project=" + project,
             "--format=json"]) + ' </dev/null > "$d/occurrences.partial" && '
              'mv "$d/occurrences.partial" "$d/occurrences.json" && echo "$d/occurrences.json")')
        print("Set EXPORT_JSON to the path printed by the export command. Convert locally (no GCP calls):")
        converter = "patch-raccoon convert gcp" if command == ("patch-raccoon",) else "python3 -m contrib.gcp_occurrences"
        print(converter + ' "${EXPORT_JSON:?path to exported JSON}" --image '
              + shlex.quote(image))
        print("The converter requires full v1 package details. See docs/setup.md for formats and IAM.")
        file_config = {**config, "source": {"type": "file", "file": "private/gcp-portable.json"}}
        if name and config.get("policy"):
            print("For the converted input, copy your saved setup to a new name and replace only its source "
                  "with the file source. Keep your destination and policy.")
        else:
            print("After conversion: " + reuse_command(file_config, None, policy_path, command))
    if source["type"] != "gcp":
        print("Check local evidence: " + reuse + " --check source" + capture)
    if not targets(config):
        print("Destination: Not connected (none selected).")
    for dest in targets(config):
        kind = dest["type"]
        print(f"Destination: Configured ({kind}).")
        if kind == "jira":
            edition = dest.get("edition", "cloud")
            print(f"In your approved Jira {'Cloud' if edition == 'cloud' else 'Server/Data Center'} browser session, "
                  "open this read-only project endpoint. "
                  "Confirm the returned key and site. You need Browse Projects:")
            print(f"https://{dest['site']}/rest/api/{3 if edition == 'cloud' else 2}/project/{dest['key']}")
            print("A browser session does not authenticate the explicit destination check or ticket writer.")
        elif "host" in dest:
            print("Use a host-specific GitLab token with read_api for the explicit project check. "
                  "See docs/ticket-delivery.md for credential setup.")
        else:
            print("Use the existing " + ("gh session for github.com with Issues read access."
                  if kind == "github" else "glab session for gitlab.com with read_api and visibility to project issues."))
            client, hostname = ("gh", "github.com") if kind == "github" else ("glab", "gitlab.com")
            print(f"Inspect the chosen host session privately: {client} auth status --hostname {hostname}")
            print("Exact read: " + shlex.join(destination_command(dest)))
    if targets(config) and source["type"] != "gcp":
        print("Write a private ticket draft: " + reuse + " --preview draft" + capture)
    if targets(config):
        print("Check issue visibility: " + reuse + " --check destination")
    if name and targets(config) and source["type"] != "gcp":
        print("To enable delivery on the run command, add --sync-tickets for all destinations or repeat "
              "--sync-to PROVIDER:SCOPE for selected destinations.")
    if not name:
        print("Save this setup: " + reuse + " --save pilot")
    else:
        print("Reuse this setup: " + reuse)


def local_report(config, capture):
    from patchqueue import Capture, diagnose

    source = config["source"]
    if source["type"] == "gcp":
        raise SetupError("GCP is export-only. Convert the scoped occurrences, then select the local file source.")
    if source["type"] == "aws" and not capture:
        raise SetupError("Supply --capture from the scoped AWS starter run. This check reads local evidence only.")
    report = diagnose(Capture(Path(capture)) if capture else source["file"], workloads=config.get("workloads"),
                      digest_map=config.get("digest_map"), kev=config.get("kev"), epss=config.get("epss"),
                      coverage=config.get("coverage", ()), base_lineage=config.get("base_lineage"),
                      package_graph=config.get("package_graph"), policy=make_policy(config))
    if capture:
        scope = report["finding_snapshot"]
        if (scope["expected_total"] is None or scope["region"] != source["region"]
                or scope["filter_criteria"] != single_account_inspector_filters(source["account"])):
            raise SetupError("Capture does not match the configured account, region, filters and count requirement.")
    return report


def ticket_draft(report, configured, out):
    from patchqueue.output import render

    print("# Private ticket preview\n", file=out)
    for dest in configured:
        print("Destination: " + target_name(dest), file=out)
    print("\nDetailed local evidence. The separate ticket writer sends only its allowlisted summary.\n", file=out)
    policy_summary(report, out)
    render(report, "markdown", out)


def policy_summary(report, out):
    sla = report["finding_age"].get("sla")
    if sla is not None:
        print(f"Team SLA: {sla['overdue_findings']} overdue of {sla['applicable_findings']} applicable findings. "
              f"First-observed age unknown for {sla['unknown_age_findings']} applicable findings.\n", file=out)


def run_saved(argv, *, prog="python3 start.py run"):
    parser = ScopeParser(prog=prog, description="Prepare work from a saved setup.",
                         allow_abbrev=False)
    parser.add_argument("name", help="setup name under private/")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--collect", action="store_true", help="read the configured Inspector scope using its SSO profile")
    mode.add_argument("--capture", help="replay an existing verified capture offline")
    parser.add_argument("--expect-total", type=int, help="independent count for this collection only")
    delivery = parser.add_mutually_exclusive_group()
    delivery.add_argument("--sync-tickets", action="store_true", help="opt in to delivery to all configured trackers")
    delivery.add_argument("--sync-to", action="append", metavar="TARGET", help="opt in only for named targets; repeatable")
    args = parser.parse_args(argv)
    from .collect_inspector import CollectionError, collect_selected
    try:
        config = load_config(args.name)
        if "guided" in config:
            raise SetupError("Use patch-raccoon weekly run with --guided-inputs for this saved setup.")
        source = config["source"]
        configured = targets(config)
        from .tickets.observations import choose_targets, make_plan, sync
        deliver = choose_targets(configured, args.sync_to) if args.sync_tickets or args.sync_to else []
        if args.collect != (args.expect_total is not None) or (args.collect and args.expect_total < 0):
            raise SetupError("--collect requires an independent --expect-total of zero or more for this run.")
        if source["type"] == "aws" and not (args.collect or args.capture):
            raise SetupError("Select --capture for offline replay or --collect with an independent --expect-total.")
        if source["type"] != "aws" and (args.capture is not None or args.collect):
            raise SetupError("--capture and --collect require an AWS source.")
        if source["type"] == "gcp":
            raise SetupError("GCP is export-only. Reopen this setup with connect --config for your export command.")
        from patchqueue.output import render
        with staged_run() as (run, destination):
            capture = args.capture
            if args.collect:
                capture = run / "capture"
                collect_selected(capture, source["profile"], source["region"], source["account"], args.expect_total)
            report = local_report(config, capture)
            with (run / "brief.txt").open("w", encoding="utf-8") as out:
                policy_summary(report, out)
                render(report, "brief", out)
            with (run / "queue.json").open("w", encoding="utf-8") as out:
                render(report, "json", out)
            if "routing_policy" in config:
                from patchqueue.routing import preview as routing_preview
                routing_doc = routing_preview(report, Path(config["routing_policy"]))
                with (run / "routing.json").open("w", encoding="utf-8") as out:
                    json.dump(routing_doc, out, indent=2)
            if configured:
                with (run / "draft.md").open("w", encoding="utf-8") as out:
                    ticket_draft(report, configured, out)
                plan_data = make_plan(configured, report)
                with (run / "tickets.json").open("w", encoding="utf-8") as out:
                    json.dump(plan_data, out, indent=2)
        print(f"Read {destination / 'brief.txt'}. Detailed evidence is in queue.json alongside it.")
        if "routing_policy" in config:
            print("Routing preview saved in routing.json.")
        if configured:
            print("Private draft and outbound plan prepared in draft.md and tickets.json.")
        if deliver:
            return sync(plan_data, deliver)
    except (SetupError, CollectionError) as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Run failed. Check local inputs, inventory, configuration and private storage.", file=sys.stderr)
        return 2
    return 0


def check_destination(dest):
    if dest["type"] == "jira" or "host" in dest:
        from .tickets.providers.api import DeliveryError, IssueAPI
        try:
            api = IssueAPI(dest)
            api.check_configured()
        except DeliveryError as exc:
            raise SetupError(str(exc)) from None
        print(f"Verified: {dest['type']} configured project GET succeeded. Read access only.")
        return
    cmd = destination_command(dest)
    if cmd is None:
        raise SetupError("No executable destination check. Select an issue repository.")
    env = {**os.environ, "GH_PROMPT_DISABLED": "1", "GIT_TERMINAL_PROMPT": "0", "DO_NOT_TRACK": "1",
           "GH_TELEMETRY": "false", "GH_NO_UPDATE_NOTIFIER": "1", "GLAB_SEND_TELEMETRY": "false",
           "GITLAB_API_HOST": "gitlab.com", "GLAB_API_PROTOCOL": "https"}
    try:
        child = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=20, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired):
        raise SetupError("Issue check failed. Check the installed CLI, connection and existing approved session.") from None
    if child.returncode:
        raise SetupError("Issue check failed. Check host, project scope, issue visibility and the approved session.")
    print(f"Verified: {dest['type']} issue-list GET succeeded for {dest['repo']} in this run. Read access only.")


def discover_destination(dest):
    from .tickets.providers.api import DeliveryError, IssueAPI
    try:
        info = IssueAPI(dest).discover_ids()
    except DeliveryError as exc:
        raise SetupError(str(exc)) from None
    label = target_name(dest)
    if dest["type"] == "jira":
        types_str = ",".join(info["issue_type_ids"]) or "none"
        levels_str = ",".join(info["security_level_ids"]) or "none"
        print(f"Discovered {label}: project_id={info['project_id']} issue_type_ids={types_str} security_level_ids={levels_str}")
    else:
        print(f"Discovered {label}: project_id={info['project_id']}")


def _starter_routing_policy(default_dest):
    return {
        "schema": "patch-raccoon/routing-policy/v1",
        "default_owner": "triage",
        "owner_assignees": {},
        "rules": [
            {
                "id": "app-dependency",
                "fix_kind": "app_dependency",
                "owner": "app-team",
                "labels": [],
                "issue_type": "Task",
                "destination": default_dest,
            },
            {
                "id": "host-patch",
                "fix_kind": "host_patch",
                "owner": "platform",
                "labels": [],
                "issue_type": "Task",
                "destination": default_dest,
            },
            {
                "id": "base-image-review",
                "fix_kind": "likely_base_image",
                "owner": "image-team",
                "labels": [],
                "issue_type": "Task",
                "destination": default_dest,
            },
            {
                "id": "no-fix-mitigation",
                "fix_kind": "no_fix",
                "owner": "security-team",
                "labels": [],
                "issue_type": "Task",
                "destination": default_dest,
            },
        ],
    }


def main(argv, *, command=("python3", "start.py")):
    parser = ScopeParser(prog=shlex.join([*command, "connect"]), description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", help="file, aws or gcp")
    parser.add_argument("--destination", help="single destination: none, github, gitlab or jira")
    parser.add_argument("--target", action="append", help="repeat for github:OWNER/REPO, gitlab:GROUP/PROJECT, "
                        "gitlab-host:HOST/GROUP/PROJECT, jira:SITE/KEY[/TYPE_ID] or jira-server:HOST/KEY[/TYPE_ID]")
    parser.add_argument("--issue-type-id", help="Jira project-specific issue type ID for ticket writes")
    for key, prompt in PROMPTS.items():
        parser.add_argument("--" + key, help=prompt)
    parser.add_argument("--workloads", help="optional local workload inventory JSON")
    parser.add_argument("--digest-map", help="optional local ECR index/tag to child manifest map JSON")
    parser.add_argument("--kev", help="optional local CISA KEV catalog JSON")
    parser.add_argument("--epss", help="optional local FIRST daily EPSS CSV or CSV.GZ")
    parser.add_argument("--coverage", action="append", help="optional complete Inspector list-coverage JSON; repeatable")
    parser.add_argument("--package-graph", help="optional local image dependency graph receipts")
    parser.add_argument("--base-lineage", help="optional local ECR base-lineage map JSON")
    parser.add_argument("--routing-policy", help="optional local routing policy JSON for owner/assignee mapping")
    parser.add_argument("--init-routing", metavar="NAME", help="write a starter private/NAME.json routing policy template")
    policy = parser.add_mutually_exclusive_group()
    policy.add_argument("--sla", metavar="SEVERITY=DAYS,...", help="your first-observed age limits; omitted by default")
    policy.add_argument("--policy", metavar="FILE", help="local JSON with your SLA and optional ranking settings")
    parser.add_argument("--config", metavar="NAME", help="reuse private/NAME.json from this directory")
    parser.add_argument("--capture", help="verified local AWS capture for a source check or preview")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--save", metavar="NAME", help="create a new private/NAME.json configuration")
    actions.add_argument("--preview", metavar="NAME", help="create a new private/NAME.md ticket draft")
    actions.add_argument("--check", help="explicitly check source (local evidence) or destination (read-only GETs)")
    actions.add_argument("--discover", action="store_true",
                         help="query read-only numeric project, issue-type and security-level IDs")
    args, unknown = parser.parse_known_args(argv)
    try:
        if unknown:
            raise SetupError("Unrecognized connection option. Use --help. Supply scope names only.")
        if args.init_routing is not None:
            field("name", args.init_routing)
            if (args.config is not None or args.check is not None or args.preview is not None
                    or args.discover or args.routing_policy is not None):
                raise SetupError("--init-routing cannot be combined with --config, --check, --preview, --discover or --routing-policy.")
            if args.save is not None:
                field("name", args.save)
                if args.init_routing == args.save:
                    raise SetupError("Use distinct names for --init-routing and --save.")
                if args.source is None:
                    raise SetupError("Supply --source when combining --init-routing with --save.")
            if args.save is None and args.source is None:
                ignored = (
                    *(getattr(args, key) for keys in SOURCES.values() for key in keys),
                    args.workloads, args.digest_map, args.kev, args.epss, args.coverage,
                    args.package_graph, args.base_lineage, args.sla, args.policy,
                    args.issue_type_id, args.capture,
                )
                if any(value is not None for value in ignored):
                    raise SetupError(
                        "Standalone --init-routing writes a routing template only; "
                        "supply --source (and optionally --save) to use source, evidence, policy, "
                        "--issue-type-id or --capture flags."
                    )
                if args.target and args.destination:
                    raise SetupError("Use repeated --target scopes or the single --destination form.")
                if args.target:
                    allowed_dest = ()
                elif args.destination and args.destination != "none":
                    if args.destination not in DESTINATIONS:
                        raise SetupError("Choose --destination github|gitlab|jira.")
                    allowed_dest = DESTINATIONS[args.destination]
                else:
                    allowed_dest = ()
                if any(
                    getattr(args, key) is not None
                    for keys in DESTINATIONS.values()
                    for key in keys
                    if key not in allowed_dest
                ):
                    raise SetupError(
                        "Standalone --init-routing rejected destination flags that do not belong "
                        "to the selected destination."
                    )
                if args.target:
                    default_dest = target_name(parse_target(args.target[0]))
                elif allowed_dest:
                    data = {"type": args.destination}
                    for key in allowed_dest:
                        val = getattr(args, key, None)
                        if val is None:
                            raise SetupError(f"Supply --{key} or omit --destination for a sample template.")
                        data[key] = val
                    default_dest = target_name(endpoint(data, DESTINATIONS))
                else:
                    default_dest = "github:sample-org/review"
                routing_path = save_new(args.init_routing + ".json",
                                        lambda out: json.dump(_starter_routing_policy(default_dest), out, indent=2))
                print(f"Saved starter routing policy to {routing_path}.")
                return 0
        config = configure(args)
        for name in (args.preview, args.save):
            if name is not None:
                field("name", name)
        if args.capture is not None and (config["source"]["type"] != "aws" or not (args.preview or args.check == "source")):
            raise SetupError("--capture is only for an AWS source check or private preview.")
        if args.check is not None and args.check not in {"source", "destination"}:
            raise SetupError("Choose --check source or --check destination.")
        if args.init_routing is not None:
            if (args.save and (Path("private").exists() or Path("private").is_symlink())
                    and (private_directory(create=False) / (args.save + ".json")).exists()):
                raise SetupError("Saved configuration already exists. Choose an unused --save name.")
            configured = targets(config)
            default_dest = target_name(configured[0]) if configured else "github:sample-org/review"
            starter = _starter_routing_policy(default_dest)
            routing_path = save_new(args.init_routing + ".json", lambda out: json.dump(starter, out, indent=2))
            if args.save:
                config["routing_policy"] = routing_path.as_posix()
                validate(config)
            print(f"Saved starter routing policy to {routing_path}.")
        if args.save:
            path = save_new(args.save + ".json", lambda out: json.dump(config, out, indent=2))
            print(f"Saved scope configuration to {path}.")
        if args.discover:
            failed = False
            if not targets(config):
                raise SetupError("No issue destination is configured.")
            for dest in targets(config):
                try:
                    discover_destination(dest)
                except SetupError as exc:
                    print(f"{target_name(dest)}: {exc}", file=sys.stderr)
                    failed = True
            return 2 if failed else 0
        if args.check == "destination":
            failed = False
            if not targets(config):
                raise SetupError("No issue destination is configured.")
            for dest in targets(config):
                try:
                    check_destination(dest)
                except SetupError as exc:
                    print(f"{target_name(dest)}: {exc}", file=sys.stderr)
                    failed = True
            return 2 if failed else 0
        elif args.check == "source":
            local_report(config, args.capture)
            print("Verified: local findings parsed for this run. Deployment and live provider access are unconfirmed.")
        elif args.preview:
            configured = targets(config)
            if not configured:
                raise SetupError("Select an issue destination to preview a ticket draft.")
            report = local_report(config, args.capture)
            path = save_new(args.preview + ".md", lambda out: ticket_draft(report, configured, out))
            print(f"Private preview saved to {path}. No ticket was sent.")
        else:
            plan(config, args.save or args.config, args.policy, command)
    except SetupError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        print("Setup cancelled. Use --source and --destination for a noninteractive plan.", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("Could not read the selected inputs or create a new private file. Check paths, formats, permissions "
              "and unused output names. See docs/setup.md.", file=sys.stderr)
        return 2
    return 0
