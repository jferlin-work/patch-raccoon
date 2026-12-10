"""Keep unaided reader packets separate from answers and facilitator evidence."""

import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


class ReaderTrialTests(unittest.TestCase):
    def test_two_blinded_packets_match_real_outputs_without_answers_or_prescored_trials(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Exercise an unpacked source checkout without relying on a Git executable.
            checkout = root / "source"
            for directory in ("patchqueue", "examples", "contrib", "tests", "docs"):
                shutil.copytree(ROOT / directory, checkout / directory, ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copy(ROOT / "start.py", checkout)
            def cli(*args, status=0):
                result = subprocess.run([sys.executable, "-B", "-S", *args], cwd=checkout, capture_output=True,
                                        env={"PATH": "", "HOME": str(root)}, timeout=20)
                self.assertEqual(result.returncode, status, result.stderr)
                return result.stdout
            out = root / "pair"
            command = ["tests/make_reader_trial.py", out]
            cli(*command, status=2)
            self.assertFalse(out.exists())
            for order in ("context-first", "quick-start-first"):
                cli(*command, "--archive-revision", "a" * 40, "--order", order)
                with ZipFile(out / "facilitator.zip") as key:
                    info = json.loads(key.read("assignment.json"))
                    rows = list(csv.DictReader(io.StringIO(key.read("scores.csv").decode())))
                    self.assertEqual(len(rows), 10)
                    self.assertTrue(all(not v for r in rows for k, v in r.items() if k not in {"reader", "case", "action_id"}))
                    self.assertEqual(info["revision_source"], "archive revision supplied by facilitator")
                    cases = json.loads(key.read("displayed-actions.json"))
                self.assertEqual({arm["format"] for arm in info["readers"].values()}, {"brief", "text"})
                self.assertEqual(info["cases"][0]["fixture"], order.removesuffix("-first"))
                for reader, arm in info["readers"].items():
                    with ZipFile(out / f"reader-{reader}.zip") as packet:
                        self.assertEqual(set(packet.namelist()), {"case-01.txt", "case-02.txt", "instructions.txt"})
                        for case in info["cases"]:
                            name = case["file"]
                            data = packet.read(name)
                            self.assertEqual(hashlib.sha256(data).hexdigest(), arm["sha256"][name])
                            self.assertEqual([r["action_id"] for r in rows if (r["reader"], r["case"]) == (reader, name)],
                                             [g["id"] for g in cases[name]])
                            for action in cases[name]:
                                self.assertIn(action["id"].encode(), data)
                            if case["fixture"] == "quick-start":
                                native = (["start.py"] if arm["format"] == "brief" else
                                          ["-m", "patchqueue", "--demo", "--top", "2", "--format", "text"])
                                self.assertEqual(data, cli(*native))
                snapshot = {p.name: p.read_bytes() for p in out.iterdir()}
                cli(*command, "--archive-revision", "a" * 40, status=2)
                self.assertEqual(snapshot, {p.name: p.read_bytes() for p in out.iterdir()})
                shutil.rmtree(out)
