"""Verify an explicit local Inspector capture index without cloud access."""

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

from patchqueue.capture_index import verify_index
from patchqueue.inputs import InputError, time


def save_report(path, report):
    if os.path.lexists(path) or not path.parent.is_dir():
        raise InputError("output path already exists or its parent directory is missing")
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write("\n")
        os.link(temporary, path)  # Refuse replacement even if another writer races this one.
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None, *, prog=None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, allow_abbrev=False)
    parser.add_argument("--index", required=True, type=Path, help="private capture index JSON")
    parser.add_argument("--output", required=True, type=Path, help="new private report file")
    parser.add_argument("--as-of", help="evaluation time in ISO format with offset (default: current UTC)")
    parser.add_argument("--max-age-hours", type=int, default=48, help="capture/count freshness window (default: 48)")
    args = parser.parse_args(argv)
    try:
        if os.path.lexists(args.output) or not args.output.parent.is_dir():
            raise InputError("output already exists or parent directory is missing")
        report = verify_index(args.index, as_of=time(args.as_of, "--as-of") if args.as_of else datetime.now(UTC),
                              max_age_hours=args.max_age_hours)
        save_report(args.output, report)
    except (InputError, OSError):
        print("Could not verify the private capture index. Check its format, time options and new output path.",
              file=sys.stderr)
        return 2
    if not report["all_requested_scopes_complete"]:
        print("Not all requested scopes verified. Keep the report private and check its scope status.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
