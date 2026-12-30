"""Contracts for local Python callers and parity with the installed CLI."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
import gzip
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from patchqueue import Capture, InputError, Policy, diagnose
from patchqueue.__main__ import main


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class PublicApiTests(unittest.TestCase):
    def test_demo_cli_and_library_agree(self):
        as_of = datetime.fromisoformat((EXAMPLES / "as-of.txt").read_text().strip())
        report = diagnose(
            (str(EXAMPLES / "inspector.json"), EXAMPLES / "portable.json"),
            policy=Policy(as_of, sla_days={"CRITICAL": 15}),
            workloads=EXAMPLES / "workloads.json", coverage=EXAMPLES / "coverage.json",
            kev=EXAMPLES / "kev.json", epss=EXAMPLES / "epss.csv", max_finding_age_hours=72,
        )
        stream = StringIO()
        with redirect_stdout(stream):
            self.assertEqual(main(["--demo", "--sla", "critical=15", "--max-finding-age-hours", "72",
                                   "--format", "json"]), 0)
        self.assertEqual(json.loads(json.dumps(report)), json.loads(stream.getvalue()))

    def test_single_file_and_count_check(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.json"
            path.write_text('{"findings": []}', encoding="utf-8")
            self.assertEqual(diagnose(str(path), expect_total=0)["queue"], [])
            with self.assertRaisesRegex(InputError, "distinct finding count"):
                diagnose(path, expect_total=1)
            with self.assertRaises(InputError):
                diagnose(EXAMPLES / "portable.json", expect_total=1)

    def test_reject_invalid_sources_and_option_combinations(self):
        valid = EXAMPLES / "inspector.json"
        for source, options in (
            ([], {}), ([1], {}), ({}, {}), ("missing.json", {}), (None, {}),
            (valid, {"expect_total": True}), (valid, {"max_finding_age_hours": -1}),
            (valid, {"policy": {}}), (valid, {"digest_map": "map.json"}),
            (valid, {"retirement_scope": "scope.json"}), (valid, {"previous": "old.json"}),
            (valid, {"coverage": [None]}),
            (Capture("local", 2), {"expect_total": 1}),
        ):
            with self.subTest(source=source, options=options), self.assertRaises(InputError):
                diagnose(source, **options)
        for directory, count in ((None, 0), ("local", False), ("local", -1)):
            with self.subTest(directory=directory, count=count), self.assertRaises(InputError):
                Capture(directory, count)

    def test_policy_checks_input_at_construction(self):
        now = datetime.now(UTC)
        for options in ({"as_of": datetime.now()}, {"high_epss": float("nan")}, {"high_epss": True},
                        {"high_epss": "0.1"}, {"top": False}, {"max_context_age_hours": 0},
                        {"max_runtime_age_hours": -1}, {"max_epss_age_days": 10**100}):
            with self.subTest(options=options), self.assertRaises(InputError):
                Policy(**{"as_of": now, **options})
        thresholds = {"HIGH": 30}
        policy = Policy(now, sla_days=thresholds)
        thresholds["HIGH"] = 0
        self.assertEqual(policy.sla_days, {"HIGH": 30})

    def test_epss_invalid_score_date_and_uppercase_gz_suffix(self):
        policy = Policy(datetime(2026, 12, 15, 12, 0, tzinfo=UTC))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            findings = root / "empty.json"
            findings.write_text('{"findings": []}', encoding="utf-8")

            for bad_date in ("2026-02-30", "0000-01-01"):
                with self.subTest(score_date=bad_date):
                    bad_epss = root / f"epss-{bad_date}.csv"
                    bad_epss.write_text(
                        f"#model_version:v1,score_date:{bad_date}\ncve,epss\nCVE-2099-0001,0.5\n",
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(InputError, "invalid EPSS score_date"):
                        diagnose(findings, epss=bad_epss, policy=policy)

            upper_gz = root / "epss.csv.GZ"
            with gzip.open(upper_gz, "wt", encoding="utf-8") as stream:
                stream.write("#model_version:v1,score_date:2026-12-15\ncve,epss\nCVE-2099-0001,0.45\n")
            report = diagnose(findings, epss=upper_gz, policy=policy)
            self.assertEqual(report["sources"]["epss"], {
                "state": "fresh",
                "score_date": "2026-12-15",
                "entries": 1,
            })

            # Also verify uppercase .GZ rejects an invalid calendar score_date with InputError.
            bad_gz = root / "bad.csv.GZ"
            with gzip.open(bad_gz, "wt", encoding="utf-8") as stream:
                stream.write("#model_version:v1,score_date:2026-02-30\ncve,epss\nCVE-2099-0001,0.5\n")
            with self.assertRaisesRegex(InputError, "invalid EPSS score_date"):
                diagnose(findings, epss=bad_gz, policy=policy)

    def test_epss_corrupt_gzip_stream_raises_input_error(self):
        policy = Policy(datetime(2026, 12, 15, 12, 0, tzinfo=UTC))
        valid_gz = gzip.compress(
            b"#model_version:v2025.03.14,score_date:2026-12-15T00:00:00+0000\ncve,epss\nCVE-2099-0001,0.5\n",
            mtime=0,
        )
        mutations = (
            ("byte10", valid_gz[:10] + bytes([valid_gz[10] ^ 0xFF]) + valid_gz[11:], "invalid gzip stream"),
            ("bytes12_17", valid_gz[:12] + b"\xff\xff\xff\xff\xff" + valid_gz[17:], None),
        )
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            findings = root / "empty.json"
            findings.write_text('{"findings": []}', encoding="utf-8")
            for suffix in (".csv.gz", ".csv.GZ"):
                for name, payload, expected in mutations:
                    with self.subTest(suffix=suffix, mutation=name):
                        corrupt = root / f"epss-{name}{suffix}"
                        corrupt.write_bytes(payload)
                        if expected is not None:
                            with self.assertRaisesRegex(InputError, expected):
                                diagnose(findings, epss=corrupt, policy=policy)
                        else:
                            with self.assertRaises(InputError):
                                diagnose(findings, epss=corrupt, policy=policy)
                        stderr = StringIO()
                        with redirect_stderr(stderr), self.assertRaises(SystemExit) as exited:
                            main([
                                "--findings", str(findings),
                                "--epss", str(corrupt),
                                "--as-of", "2026-12-15T12:00:00+00:00",
                                "--format", "text",
                            ])
                        self.assertEqual(exited.exception.code, 2)
                        self.assertTrue(stderr.getvalue().strip())
                        if expected is not None:
                            self.assertIn(expected, stderr.getvalue())
                        self.assertNotIn("Traceback", stderr.getvalue())
