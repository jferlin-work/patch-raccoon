"""Synthetic AWS CLI responses exercise collection and strict offline verification."""

from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from contrib import collect_inspector as collector


def finding(n):
    return {"findingArn": f"arn:aws:inspector2:us-east-1:111111111111:finding/{n:032x}"}


class CollectorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root / "snapshot"
        self.filters = self.root / "filters.json"
        self.filters.write_text('{"findingStatus":[{"comparison":"EQUALS","value":"ACTIVE"}]}')
        self.requests = []

    def invoke(self, pages, expected, *extra):
        self.stderr = io.StringIO()
        responses = iter(pages)

        def fake_cli(command, *, stdout, stderr, stdin, check, timeout, env):
            self.assertGreater(timeout, 0)
            self.assertEqual(command[:3], ["aws", "inspector2", "list-findings"])
            self.assertIn("--no-paginate", command)
            self.assertIn("--no-cli-pager", command)
            self.assertIs(stderr, subprocess.DEVNULL)
            self.assertIs(stdin, subprocess.DEVNULL)
            self.assertTrue(check)
            self.assertEqual(env.get("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"), "true")
            path = Path(command[command.index("--cli-input-json") + 1].removeprefix("file://"))
            self.assertNotIn("synthetic-token", " ".join(command))
            self.requests.append(json.loads(path.read_text()))
            page = next(responses)
            if callable(page):
                page = page()
            if isinstance(page, Exception):
                raise page
            stdout.write(json.dumps(page).encode("utf-8"))

        with patch.object(collector.subprocess, "run", side_effect=fake_cli), redirect_stderr(self.stderr):
            return collector.main(["--destination", str(self.dest), "--region", "us-east-1",
                                   "--filters", str(self.filters), "--expect-total", str(expected), *extra])

    def test_paginates_with_private_request_files_and_publishes_validated_capture(self):
        token = "synthetic-token"
        rc = self.invoke([{"findings": [finding(1)], "nextToken": token},
                          {"findings": [finding(2)]}], expected=2)
        self.assertEqual(rc, 0, self.stderr.getvalue())
        self.assertEqual(self.stderr.getvalue(), "")
        self.assertNotIn("nextToken", self.requests[0])
        self.assertEqual(self.requests[1]["nextToken"], token)
        self.assertEqual(self.requests[0]["filterCriteria"], self.requests[1]["filterCriteria"])
        manifest = json.loads((self.dest / "manifest.json").read_text())
        self.assertLessEqual(manifest["startedAt"], manifest["completedAt"])
        self.assertEqual(manifest["expectedTotal"], 2)
        self.assertEqual(manifest["pages"][1]["requestTokenSha256"], hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn(token, json.dumps(manifest))
        self.assertEqual({p.name for p in self.dest.iterdir()}, {"manifest.json", "page-000001.json", "page-000002.json"})
        if os.name == "posix":
            for path in [self.dest, *self.dest.iterdir()]:
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_valid_empty_capture_and_existing_destination_preserved(self):
        self.assertEqual(self.invoke([{"findings": []}], expected=0), 0)
        before = (self.dest / "manifest.json").read_bytes()
        self.assertEqual(self.invoke([], expected=0), 2)
        self.assertEqual((self.dest / "manifest.json").read_bytes(), before)

    def test_deleted_repo_count_gap_preserves_previous_capture_until_scoped_retry(self):
        # Independently supplied counts for two fictional scopes.
        broad_total, retained_repo_total = 2, 1
        retained, removed = finding(1), finding(2)
        for row, repo in ((retained, "example-retained"), (removed, "example-removed")):
            row["resources"] = [{"type": "AWS_ECR_CONTAINER_IMAGE",
                                 "details": {"awsEcrContainerImage": {"repositoryName": repo}}}]
        self.assertEqual(self.invoke([{"findings": [retained, removed]}], expected=broad_total), 0)
        previous = self.dest
        original = {p: p.read_bytes() for p in previous.iterdir()}

        self.dest = self.root / "incomplete"
        self.assertEqual(self.invoke([{"findings": [retained]}], expected=broad_total), 2)
        self.assertFalse(self.dest.exists())

        filters = json.loads(self.filters.read_text())
        filters["ecrImageRepositoryName"] = [{"comparison": "EQUALS", "value": "example-retained"}]
        self.filters.write_text(json.dumps(filters))
        self.dest = self.root / "retained-only"
        self.assertEqual(self.invoke([{"findings": [retained]}], expected=retained_repo_total), 0)
        manifest = json.loads((self.dest / "manifest.json").read_text())
        self.assertNotIn("nextToken", self.requests[-1])
        self.assertEqual(self.requests[-1]["filterCriteria"], filters)
        self.assertEqual(manifest["filterCriteria"], filters)
        self.assertEqual(manifest["expectedTotal"], retained_repo_total)
        self.assertEqual({p: p.read_bytes() for p in previous.iterdir()}, original)

    def test_bound_service_calls_with_fresh_continuations_and_no_progress(self):
        pages = ({"findings": [], "nextToken": f"synthetic-{i}"} for i in range(100))
        self.assertEqual(self.invoke(pages, 0, "--max-pages", "3"), 2)
        self.assertEqual(len(self.requests), 3)
        self.assertEqual(list(self.root.iterdir()), [self.filters])
        self.assertNotIn("synthetic-", self.stderr.getvalue())

    def test_deadline_bounds_one_call_and_multiple_successful_calls(self):
        with patch.object(collector.time, "monotonic", side_effect=[100, 100, 106]):
            self.assertEqual(self.invoke([{"findings": [], "nextToken": "opaque"}], 0,
                                         "--timeout-seconds", "5"), 2)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.invoke([subprocess.TimeoutExpired("synthetic-private-detail", 1)],
                                     0, "--timeout-seconds", "1"), 2)
        self.assertNotIn("synthetic-private-detail", self.stderr.getvalue())
        self.assertFalse(self.dest.exists())

    def test_concurrent_destination_is_preserved(self):
        def concurrent_write():
            self.dest.mkdir()
            return {"findings": []}
        self.assertEqual(self.invoke([concurrent_write], 0), 2)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_wrong_scope_overshoot_stops_without_following_token(self):
        self.assertEqual(self.invoke([{"findings": [finding(1)], "nextToken": "opaque"}], 0), 2)
        self.assertEqual(len(self.requests), 1)
        self.assertFalse(self.dest.exists())

    def test_failing_captures_publish_nothing_and_hide_provider_data(self):
        scenarios = [
            ([{"findings": [finding(1)]}], 2),
            ([{"findings": [finding(1)], "nextToken": "synthetic-token"},
              {"findings": [finding(1)]}], 1),
            ([{"findings": [], "nextToken": "synthetic-token"},
              {"findings": [], "nextToken": "synthetic-token"}], 0),
            ([{"findings": [], "nextToken": "synthetic-token"},
              subprocess.CalledProcessError(1, "aws", stderr=b"synthetic-sensitive-detail")], 1),
        ]
        for pages, expected in scenarios:
            with self.subTest(expected=expected, page_count=len(pages)):
                self.assertEqual(self.invoke(pages, expected), 2)
                self.assertEqual(list(self.root.iterdir()), [self.filters])
                self.assertNotIn("synthetic-", self.stderr.getvalue())
                self.assertNotIn("arn:", self.stderr.getvalue())
                self.assertNotIn(str(self.root), self.stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
