"""Execute the operator's actual copy-paste example without provider credentials."""

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("sh"), "POSIX shell is required for the documented command")
class UrgentRoutingDemoTests(unittest.TestCase):
    def test_exact_documented_demo(self):
        doc = (ROOT / "docs/ticket-planning.md").read_text()
        match = re.search(r"<!-- urgent-routing-demo-start -->\n```sh\n(.*?)\n```\n"
                          r"<!-- urgent-routing-demo-end -->", doc, re.S)
        self.assertIsNotNone(match)
        with TemporaryDirectory() as home, TemporaryDirectory() as tools:
            # Dispatch the documented command through the same entry point without a build dependency.
            entrypoint = Path(tools, "patch-raccoon")
            entrypoint.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -B -S -m contrib.cli \"$@\"\n")
            entrypoint.chmod(0o700)
            env = {
                "HOME": home, "TMPDIR": home, "PYTHONPATH": str(ROOT),
                "PYTHONDONTWRITEBYTECODE": "1", # Keep interpreter caches out of HOME
                "PATH": os.pathsep.join((tools, str(Path(sys.executable).parent), os.defpath)),
            }
            run = subprocess.run([shutil.which("sh")], input=match[1], text=True, cwd=ROOT,
                                 env=env, capture_output=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertRegex(run.stderr, r"(?m)^[0-9a-f]{20}: route_not_resolved$")
            self.assertIn("no delivery plan was saved", run.stderr)
            self.assertIn("Urgent actions held: 1", run.stdout)
            self.assertIn("Confirmed: P1_NEXT likely_base_image review_required image-team", run.stdout)
            self.assertIn("Opt-in: one verification-only plan", run.stdout)
            self.assertEqual(list(Path(home).iterdir()), [])
