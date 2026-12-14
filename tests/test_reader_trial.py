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
from unittest.mock import patch
from zipfile import ZipFile

from make_demo import ECR, WEB, cve, finding, target
from make_reader_trial import case_files, check_handoff, prepare

ROOT = Path(__file__).resolve().parents[1]


class ReaderTrialTests(unittest.TestCase):
    def unpack(self, root):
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
        return cli

    def test_two_blinded_packets_match_real_outputs_without_answers_or_prescored_trials(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = self.unpack(root)
            out = root / "pair"
            command = ["tests/make_reader_trial.py", out]
            cli(*command, status=2)
            self.assertFalse(out.exists())
            for order in ("context-first", "quick-start-first"):
                cli(*command, "--archive-revision", "a" * 40, "--order", order)
                with ZipFile(out / "facilitator.zip") as key:
                    info = json.loads(key.read("assignment.json"))
                    rows = list(csv.DictReader(io.StringIO(key.read("scores.csv").decode())))
                    self.assertEqual(len(rows), 6)
                    self.assertTrue(all(not v for r in rows for k, v in r.items() if k not in {"reader", "case", "action_id"}))
                    self.assertEqual(info["revision_source"], "archive revision supplied by facilitator")
                    cases = json.loads(key.read("displayed-actions.json"))
                    self.assertEqual(info["schema"], "patch-raccoon.reader-assignment.v2")
                    onboarding = key.read(info["onboarding"]["file"])
                    self.assertEqual(onboarding, cli("start.py"))
                    self.assertEqual(info["onboarding"]["sha256"], hashlib.sha256(onboarding).hexdigest())
                    self.assertFalse(info["onboarding"]["scored"])
                self.assertEqual({arm["format"] for arm in info["readers"].values()}, {"brief", "text"})
                self.assertEqual([case["fixture"] for case in info["cases"]], ["context"])
                for reader, arm in info["readers"].items():
                    with ZipFile(out / f"reader-{reader}.zip") as packet:
                        self.assertEqual(set(packet.namelist()), {"case-01.txt", "instructions.txt"})
                        for case in info["cases"]:
                            name = case["file"]
                            data = packet.read(name)
                            self.assertEqual(hashlib.sha256(data).hexdigest(), arm["sha256"][name])
                            self.assertEqual([r["action_id"] for r in rows if (r["reader"], r["case"]) == (reader, name)],
                                             [g["id"] for g in cases[name]])
                            for action in cases[name]:
                                self.assertIn(action["id"].encode(), data)
                snapshot = {p.name: p.read_bytes() for p in out.iterdir()}
                cli(*command, "--archive-revision", "a" * 40, status=2)
                self.assertEqual(snapshot, {p.name: p.read_bytes() for p in out.iterdir()})
                shutil.rmtree(out)

    def test_handoff_adds_independent_priority_and_filtered_csv_cases(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = self.unpack(root)
            out = root / "expanded"
            command = ["tests/make_reader_trial.py", out, "--archive-revision", "a" * 40, "--handoff"]
            cli(*command, "--candidate", root / "source", status=2)
            self.assertFalse(out.exists())
            cli(*command, "--order", "priority-first")
            with ZipFile(out / "facilitator.zip") as key:
                info = json.loads(key.read("assignment.json"))
                actions = json.loads(key.read("displayed-actions.json"))
                scores = list(csv.DictReader(io.StringIO(key.read("scores.csv").decode())))
                self.assertIn("linden-lib", key.read("protocol.md").decode())
            self.assertEqual(info["revision"], "a" * 40)
            self.assertEqual(info["generator_revision"], info["revision"])
            self.assertEqual([case["fixture"] for case in info["cases"]], ["priority", "context", "handoff"])
            self.assertEqual(len(scores), 14)
            self.assertTrue(all(not any(list(row.values())[3:]) for row in scores))
            first, shared, missing = actions["case-01.txt"]
            self.assertEqual((first["priority"], first["action"]), ("P0_NOW", "MITIGATE"))
            self.assertEqual((shared["priority"], shared["findings"], shared["assets"]), ("P2_VERIFY", 2, 2))
            self.assertTrue(all(row["workload_live_confirmed"] for row in shared["evidence"]))
            self.assertEqual(missing["priority"], shared["priority"])
            self.assertIsNone(missing["evidence"][0]["workload"])
            selected, = actions["case-03.csv"]
            self.assertEqual(selected["change_target"], "sample/grove")
            self.assertEqual(selected["priority"], "P1_NEXT")
            for reader, arm in info["readers"].items():
                with ZipFile(out / f"reader-{reader}.zip") as packet:
                    self.assertEqual(set(packet.namelist()), {"instructions.txt", "case-01.txt", "case-02.txt",
                                                             "case-03.csv"})
                    self.assertNotIn(b"linden-lib", packet.read("instructions.txt"))
                    ranked = packet.read("case-01.txt")
                    self.assertNotIn(b"linden-lib", ranked)
                    offsets = [ranked.index(row["id"].encode()) for row in (first, shared, missing)]
                    self.assertEqual(offsets, sorted(offsets))
                    data = packet.read("case-03.csv")
                    self.assertEqual(hashlib.sha256(data).hexdigest(), arm["sha256"]["case-03.csv"])
                    rows = list(csv.DictReader(io.StringIO(data.decode())))
                    self.assertEqual(len(rows), 2)
                    self.assertEqual({row["action_id"] for row in rows}, {selected["id"]})
                    self.assertEqual({row["action_priority"] for row in rows}, {"P1_NEXT"})
                    self.assertEqual({row["workload"]: row["scope_priority"] for row in rows},
                                     {"north": "P1_NEXT", "south": "P2_VERIFY"})
                    self.assertEqual([row["action_id"] for row in scores if row["case"] == "case-03.csv"
                                      and row["reader"] == reader], [selected["id"]])
            with self.assertRaisesRegex(ValueError, "disagree"):
                check_handoff(data.replace(b"P2_VERIFY", b"P1_NEXT"), [selected])
            self.assertEqual(info["readers"]["A"]["sha256"]["case-03.csv"],
                             info["readers"]["B"]["sha256"]["case-03.csv"])

    def score_fixture(self, case):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "counterexample"
            with (patch("make_reader_trial.evidence_case", side_effect=case),
                  patch("make_reader_trial.revision", return_value=("a" * 40, "verified fixture checkout")),
                  patch("make_reader_trial.secrets.randbelow", return_value=0)):
                prepare(out, "context-first", None)
            with ZipFile(out / "facilitator.zip") as key:
                info = json.loads(key.read("assignment.json"))
                actions = json.loads(key.read("displayed-actions.json"))["case-01.txt"]
                scores = list(csv.DictReader(io.StringIO(key.read("scores.csv").decode())))
            with ZipFile(out / "reader-A.zip") as packet:
                brief = packet.read("case-01.txt").decode()
        units = {reader: arm["decision_units"]["case-01.txt"] for reader, arm in info["readers"].items()}
        for reader, reader_units in units.items():
            self.assertEqual([row["action_id"] for row in scores if row["reader"] == reader],
                             [action for unit in reader_units for action in unit["action_ids"]])
        return units["A"], units["B"], {action["id"]: action["package"] for action in actions}, brief

    def test_collapsed_brief_scores_each_displayed_candidate_and_not_hidden_siblings(self):
        def case(path):
            findings = [finding(i, f"sample@sha256:{digit * 64}", kind=ECR)
                        for i, digit in enumerate("abcdef012", 1)]
            findings.append(finding(10, WEB, kind=ECR, package="other"))
            return [*case_files(path, findings, []), "--top", "2"]

        brief, text, packages, rendered = self.score_fixture(case)
        pooled, other = brief
        self.assertEqual(len(pooled["action_ids"]), 8)
        hidden, = pooled["hidden_sibling_action_ids"]
        self.assertNotIn(hidden, packages)
        self.assertNotIn(hidden, rendered)
        self.assertEqual({packages[action] for action in pooled["action_ids"]}, {"demo-lib"})
        self.assertEqual([packages[action] for action in other["action_ids"]], ["other"])
        self.assertEqual([packages[action] for unit in text for action in unit["action_ids"]],
                         ["demo-lib", "demo-lib"])

    def test_header_reference_to_urgent_overflow_is_not_a_decision(self):
        def case(path):
            findings = [finding(1, WEB, kind=ECR, advisory=cve(20), package="first"),
                        finding(2, WEB, kind=ECR, advisory=cve(23), package="overflow")]
            return [*case_files(path, findings, [target(WEB, "fictional-web", kind=ECR, exposure="public")]),
                    "--top", "1"]

        brief, text, packages, rendered = self.score_fixture(case)
        self.assertEqual(brief, text)
        self.assertEqual(len(brief), 1)
        self.assertEqual(len(brief[0]["action_ids"]), 1)
        line, = [line for line in rendered.splitlines() if line.startswith("Urgent changes beyond the card limit:")]
        overflow = line.split("private JSON: ", 1)[1].rstrip(".")
        self.assertNotIn(overflow, packages)
        self.assertNotIn(" | overflow ", rendered)
