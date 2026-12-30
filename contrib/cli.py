"""One installed command. Load a collector or issue client only on its own path."""

from importlib import import_module
import sys


HELP = """usage: patch-raccoon COMMAND [options]

Start here:
  demo                See two fictional changes; no accounts or files needed
  local FILE          Turn a local scanner export into a private brief
  rank                Rank local files or a capture; choose a report or gate

Repeat a run:
  connect             Configure a source and optional destinations
  run NAME            Use that setup (preview unless explicitly asked to sync)
  observe             Record exact finding observations into a private local age ledger
  weekly run|check    Prepare a private preview or verify its receipt

Prepare an owner handoff:
  route               Write a private routing preview from findings and a policy
  plan                Draft grouped tickets from a saved setup and queue, offline
  deliver             Prepare approvals, apply, reconcile or export receipts

More tools:
  aws                 Preview an Inspector collection; --run reads AWS
  collect [tags]      Read Inspector findings or resource tags with the AWS CLI
  convert             Convert local inventory, package, build or GCP exports
  fleet               Verify an index or roll up verified account captures
  tickets             Preview per-action tickets; --apply sends them

Use patch-raccoon COMMAND --help for details. Try patch-raccoon demo first.
"""

# Only these literal module names can be imported. Never treat operator input as code.
GROUPS = {
    "convert": {"ecs": "ecs_inventory", "kubernetes": "kube_inventory", "gcp": "gcp_occurrences",
                "npm": "npm_package_graph", "lineage": "build_lineage"},
    "fleet": {"index": "capture_index", "rollup": "fleet_rollup"},
}
GROUP_HELP = {
    "convert": """usage: patch-raccoon convert {ecs|kubernetes|gcp|npm|lineage} [options]

Offline evidence converters (no cloud or registry network calls):
  ecs                 Convert ECS ListTasks/DescribeTasks JSON into digest workload inventory
  kubernetes          Convert single-namespace Pod list JSON into digest workload inventory
  gcp                 Convert GCP Artifact Analysis v1 occurrences into portable v1 JSON
  npm                 Convert installed npm query JSON into a verified package graph
  lineage             Convert SLSA / OCI build provenance into a verified base-lineage map

Use patch-raccoon convert SUBCOMMAND --help for options.
""",
    "fleet": """usage: patch-raccoon fleet {index|rollup} [options]

Offline multi-account Inspector capture tools:
  index               Verify a local multi-account capture index and member digests
  rollup              Roll up verified account captures into a private fleet summary

Use patch-raccoon fleet SUBCOMMAND --help for options.
""",
}
COMMANDS = {"collect": "collect_inspector", "weekly": "weekly", "plan": "tickets.plan",
            "deliver": "tickets.apply", "tickets": "tickets.observations"}


# Unambiguous allow_abbrev=True prefixes from patchqueue.__main__.rank_parser().
_DEMO_TOP_FLAGS = frozenset({"--t", "--to", "--top"})
_DEMO_FORMAT_FLAGS = frozenset({"--fo", "--for", "--form", "--forma", "--format"})


def _demo_args(rest):
    has_top = False
    selected_format = None
    index = 0
    while index < len(rest):
        arg = rest[index]
        if arg == "--":
            break
        option, has_value, value = arg.partition("=")
        if option in _DEMO_TOP_FLAGS:
            has_top = True
            if not has_value and index + 1 < len(rest):
                index += 1
        elif option in _DEMO_FORMAT_FLAGS:
            if has_value:
                selected_format = value
            elif index + 1 < len(rest):
                selected_format = rest[index + 1]
                index += 1
        index += 1
    prefix = ["--demo"] if has_top or selected_format not in (None, "brief") else ["--demo", "--top", "2"]
    return [*prefix, *rest]


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(HELP, end="", file=sys.stdout if args else sys.stderr)
        return 0 if args else 2
    if args in (["--version"], ["-V"], ["version"]):
        from patchqueue import __version__
        print(__version__)
        return 0
    command, rest = args[0], args[1:]
    if command.startswith("-") or command in ("demo", "rank", "route"):
        from patchqueue.__main__ import main as rank
        if command.startswith("-"):  # Keep the original flag-only command for one release.
            return rank(args)
        if command == "demo":
            rest = _demo_args(rest)
        return rank(rest, prog=f"patch-raccoon {command}", routing=command == "route")
    if command in ("local", "aws"):
        from .starter import main as start
        return start(args, prog="patch-raccoon")
    if command == "connect":
        from .connections import main as connect
        return connect(rest, command=("patch-raccoon",))
    if command == "run":
        from .connections import run_saved
        return run_saved(rest, prog="patch-raccoon run")
    if command == "observe":
        from patchqueue.observation_history import main as observe
        return observe(rest, prog="patch-raccoon observe")
    prog = f"patch-raccoon {command}"
    if command in GROUPS:
        group = GROUPS[command]
        if not rest or rest[0] not in group:
            help_requested = rest[:1] in (["--help"], ["-h"])
            text = GROUP_HELP.get(command) if help_requested else None
            if text:
                print(text, end="", file=sys.stdout)
            else:
                print(f"usage: {prog} {{{'|'.join(group)}}} [options]",
                      file=sys.stdout if help_requested else sys.stderr)
            return 0 if help_requested else 2
        module, prog, rest = group[rest[0]], f"{prog} {rest[0]}", rest[1:]
    elif command == "collect" and rest[:1] == ["tags"]:
        module, prog, rest = "collect_resource_tags", "patch-raccoon collect tags", rest[1:]
    elif command in COMMANDS:
        module = COMMANDS[command]
    else:
        print("Unknown command. Use patch-raccoon --help.", file=sys.stderr)
        return 2
    handler = import_module("." + module, __package__).main
    return handler(rest, prog=prog)


if __name__ == "__main__":
    raise SystemExit(main())
