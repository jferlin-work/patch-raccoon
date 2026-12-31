"""Tests for the opt-in, exact-identity local observation history aging clock."""

from datetime import UTC, datetime
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from contrib.cli import main as cli_main
from contrib.gcp_occurrences import convert as gcp_convert
from make_demo import HOST_1, finding
from patchqueue import InputError, Policy, diagnose
from patchqueue.observation_history import OBSERVATION_HISTORY_SCHEMA, record_observations
from patchqueue.output import render

ROOT = Path(__file__).resolve().parents[1]
IMG_A = "sample/web@sha256:" + "a" * 64
IMG_B = "sample/web@sha256:" + "b" * 64
IMG_C = "sample/web@sha256:" + "c" * 64
GCP_PREFIX = "us-docker.pkg.dev/sample-project/"
CPE = "cpe:/o:example:linux:1"


def trivy_doc(img, vulns, arch="amd64", created_at="2025-01-01T00:00:00Z", artifact_type="container_image", digests=None):
    metadata = {"ImageConfig": {"architecture": arch, "created": created_at}}
    if digests is not None:
        metadata["RepoDigests"] = digests
    elif artifact_type == "container_image":
        metadata["RepoDigests"] = [img]
    return {
        "SchemaVersion": 2,
        "ArtifactName": img,
        "ArtifactType": artifact_type,
        "Metadata": metadata,
        "Results": [{"Target": f"{img} (debian 12)", "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": vulns}],
    }


def tv(cve, pkg="alpha-os", ver="1.0.0", fixed="1.0.1", sev="HIGH", path="/lib/alpha-os"):
    return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": ver,
            "FixedVersion": fixed, "Severity": sev, "PkgPath": path}


def gcp_doc(img_suffix, occ_id, cve, pkg="beta-os", ver="1.0.0", fixed="1.0.1", sev="HIGH",
            path="/lib/beta-os", arch="X64", create_time="2025-01-01T00:00:00Z"):
    full_img = GCP_PREFIX + img_suffix
    rows = [{
        "kind": "VULNERABILITY",
        "name": f"projects/sample-project/occurrences/{occ_id}",
        "resourceUri": "https://" + full_img,
        "noteName": f"projects/example/notes/{cve}",
        "createTime": create_time,
        "vulnerability": {"severity": sev, "packageIssue": [{
            "affectedPackage": pkg, "affectedVersion": {"name": ver},
            "fixedVersion": {"name": fixed}, "packageType": "OS", "effectiveSeverity": sev,
            "affectedCpeUri": CPE, "fixedCpeUri": CPE, "fixedPackage": pkg,
            "fileLocation": [{"filePath": path}],
        }]},
    }]
    if arch is not None:
        rows.append({
            "kind": "PACKAGE",
            "name": f"projects/sample-project/occurrences/pkg-{occ_id}",
            "resourceUri": "https://" + full_img,
            "package": {
                "name": pkg, "packageType": "OS", "cpeUri": CPE,
                "version": {"name": ver}, "architecture": arch,
                "location": [{"path": path}],
            },
        })
    converted, _ = gcp_convert(rows, full_img)
    return converted


class ObservationHistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.history = self.root / "history.json"
        self.scope = "prod-containers"
        self.t1 = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
        self.t2 = datetime(2026, 10, 20, 12, 0, tzinfo=UTC)
        self.t3 = datetime(2026, 11, 5, 12, 0, tzinfo=UTC)  # 35 days after t1 (> HIGH=30)

    def write(self, name, doc):
        path = self.root / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_repeat_partial_reappear_identity_reset_and_idempotency(self):
        t_a = self.write("trivy-a.json", trivy_doc(IMG_A, [tv("CVE-2099-0001")]))
        t_b = self.write("trivy-b.json", trivy_doc(IMG_B, [tv("CVE-2099-0002", pkg="reappear-os")]))
        g_a = self.write("gcp-a.json", gcp_doc(IMG_A, "occ-1", "CVE-2099-0003"))
        unbound = self.write("trivy-tag.json", trivy_doc("sample/web:latest", [tv("CVE-2099-0009", pkg="tag-lib")], digests=[]))

        # t1: record initial observations (unbound tag report must be skipped).
        r1 = record_observations([t_a, t_b, g_a, unbound], history_path=self.history, scope=self.scope, recorded_at=self.t1)
        self.assertEqual((r1["schema"], r1["capture_count"], r1["new_entries"], r1["ineligible_findings_skipped"]),
                         (OBSERVATION_HISTORY_SCHEMA, 1, 3, 1))
        if os.name == "posix":
            self.assertEqual(self.history.stat().st_mode & 0o777, 0o600)

        # Idempotent replay at exact same t1 keeps capture_count=1 and original timestamps.
        r1_dup = record_observations([t_a, t_b, g_a, unbound], history_path=self.history, scope=self.scope, recorded_at=self.t1)
        self.assertEqual((r1_dup["capture_count"], r1_dup["new_entries"], r1_dup["retained_entries"]), (1, 0, 3))

        # t2: partial scan omitting t_b — t_b must stay in ledger without inferring closure.
        r2 = record_observations([t_a, g_a], history_path=self.history, scope=self.scope, recorded_at=self.t2)
        self.assertEqual((r2["capture_count"], r2["new_entries"], r2["retained_entries"], r2["unseen_retained_entries"]),
                         (2, 0, 2, 1))

        # t3: t_b reappears, plus new finding and mutated version and path.
        t_new = self.write("trivy-new.json", trivy_doc(IMG_C, [tv("CVE-2099-0004", pkg="new-os")]))
        t_mut = self.write("trivy-mut.json", trivy_doc(IMG_A, [
            tv("CVE-2099-0001", ver="1.0.0", path="/lib/alpha-os"),
            tv("CVE-2099-0001", ver="1.0.1", path="/lib/alpha-os"),      # version changed -> reset
            tv("CVE-2099-0001", ver="1.0.0", path="/opt/alt/alpha-os"),  # path changed -> reset
        ]))
        r3 = record_observations([t_mut, t_b, g_a, t_new], history_path=self.history, scope=self.scope, recorded_at=self.t3)
        self.assertEqual((r3["capture_count"], r3["retained_entries"], r3["new_entries"]), (3, 3, 3))

        # Read-only guarantee: diagnose() must not modify history bytes or mtime.
        before_bytes = self.history.read_bytes()
        before_mtime = self.history.stat().st_mtime_ns
        policy = Policy(self.t3, sla_days={"HIGH": 30})
        report = diagnose([t_mut, t_b, g_a, t_new, unbound], policy=policy,
                          observation_history=self.history, observation_scope=self.scope)
        self.assertEqual(self.history.read_bytes(), before_bytes)
        self.assertEqual(self.history.stat().st_mtime_ns, before_mtime)

        # Verify GCP createTime (2025-01-01) and Trivy created_at were ignored; retained items are 35d overdue.
        rows = {(r["scanner"], r["package"], r["reported_version"], r["path"], r["arch"]): r
                for g in report["queue"] for r in g["evidence"]}
        for key in (
            ("trivy", "alpha-os", "1.0.0", "/lib/alpha-os", "amd64"),
            ("trivy", "reappear-os", "1.0.0", "/lib/alpha-os", "amd64"),
            ("google-artifact-analysis", "beta-os", "1.0.0", "/lib/beta-os", "X64"),
        ):
            row = rows[key]
            self.assertIsNone(row["first_observed_at"])
            self.assertEqual(row["local_first_observed_at"], self.t1.isoformat())
            self.assertEqual(row["age_source"], "local_history")
            self.assertEqual(row["age_days"], 35)
            self.assertIs(row["sla_overdue"], True)

        # New and identity-mutated findings start at 0 days (not overdue).
        for key in (
            ("trivy", "new-os", "1.0.0", "/lib/alpha-os", "amd64"),
            ("trivy", "alpha-os", "1.0.1", "/lib/alpha-os", "amd64"),
            ("trivy", "alpha-os", "1.0.0", "/opt/alt/alpha-os", "amd64"),
        ):
            row = rows[key]
            self.assertEqual((row["age_source"], row["age_days"], row["sla_overdue"]), ("local_history", 0, False))

        # Changing only architecture on the same digest/advisory/package/version/path resets identity.
        t_arch = self.write("trivy-arm.json", trivy_doc(IMG_A, [tv("CVE-2099-0001")], arch="arm64"))
        record_observations([t_arch], history_path=self.history, scope=self.scope, recorded_at=self.t3)
        arch_rep = diagnose([t_arch], policy=policy, observation_history=self.history, observation_scope=self.scope)
        arch_row = arch_rep["queue"][0]["evidence"][0]
        self.assertEqual((arch_row["age_source"], arch_row["age_days"], arch_row["sla_overdue"]),
                         ("local_history", 0, False))

        # Unbound tag-only report remains unknown.
        tag_row = rows[("trivy", "tag-lib", "1.0.0", "/lib/alpha-os", "amd64")]
        self.assertIsNone(tag_row["age_source"])
        self.assertIsNone(tag_row["age_days"])
        self.assertIsNone(tag_row["sla_overdue"])

        # Future ledger relative to an earlier --as-of returns unknown rather than negative age.
        past_rep = diagnose([t_a], policy=Policy(datetime(2026, 9, 1, 0, 0, tzinfo=UTC), sla_days={"HIGH": 30}),
                            observation_history=self.history, observation_scope=self.scope)
        past_row = past_rep["queue"][0]["evidence"][0]
        self.assertIsNone(past_row["age_source"])
        self.assertIsNone(past_row["age_days"])
        self.assertIsNone(past_row["sla_overdue"])

        # Byte-for-byte identical metrics-jsonl with and without observation_history.
        without_hist = diagnose([t_mut, t_b, g_a, t_new, unbound], policy=policy)
        m1, m2 = io.StringIO(), io.StringIO()
        render(without_hist, "metrics-jsonl", m1)
        render(report, "metrics-jsonl", m2)
        self.assertEqual(m1.getvalue(), m2.getvalue())
        for secret in (self.scope, "alpha-os", "beta-os", "reappear-os", IMG_A):
            self.assertNotIn(secret, m2.getvalue())

    def test_inspector_precedence_denominators_labels_and_cli_parity(self):
        # Inspector finding with native firstObservedAt (40d ago -> overdue) and future firstObservedAt (stays unknown).
        insp_old = finding(1, HOST_1, severity="HIGH", updated="2026-11-05T11:00:00Z")
        insp_old["firstObservedAt"] = "2026-09-26T12:00:00Z"  # 40d before t3
        insp_future = finding(2, HOST_1, severity="HIGH", updated="2026-11-05T11:00:00Z")
        insp_future["firstObservedAt"] = "2026-12-01T12:00:00Z"  # future relative to t3
        insp_path = self.write("inspector.json", {"findings": [insp_old, insp_future]})
        trivy_path = self.write("trivy.json", trivy_doc(IMG_A, [tv("CVE-2099-0001")]))
        gcp_path = self.write("gcp.json", gcp_doc(IMG_A, "occ-1", "CVE-2099-0003"))

        cli_hist = self.root / "cli-history.json"
        rc = cli_main([
            "observe", "--findings", str(insp_path), "--findings", str(trivy_path), "--findings", str(gcp_path),
            "--history", str(cli_hist), "--scope", self.scope, "--as-of", self.t1.isoformat(),
        ])
        self.assertEqual(rc, 0)
        # Re-observe at t3 to match Python API test.
        record_observations([insp_path, trivy_path, gcp_path], history_path=self.history,
                            scope=self.scope, recorded_at=self.t1)

        policy = Policy(self.t3, sla_days={"HIGH": 30})
        api_rep = diagnose([insp_path, trivy_path, gcp_path], policy=policy,
                           observation_history=self.history, observation_scope=self.scope)
        self.assertEqual(api_rep["finding_age"]["by_source"], {
            "scanner": {"known_age_findings": 1, "oldest_age_days": 40, "applicable_findings": 1, "overdue_findings": 1},
            "local_history": {"known_age_findings": 2, "oldest_age_days": 35, "applicable_findings": 2, "overdue_findings": 2},
        })
        self.assertEqual(api_rep["finding_age"]["sla"], {
            "applicable_findings": 4, "unknown_age_findings": 1, "overdue_findings": 3,
        })
        by_ref = {r["finding_ref"]: r for g in api_rep["queue"] for r in g["evidence"]}
        self.assertEqual((by_ref[insp_old["findingArn"]]["age_source"], by_ref[insp_old["findingArn"]]["age_days"]),
                         ("scanner", 40))
        # Future scanner clock is NEVER masked by local history recorded at t1.
        self.assertIsNone(by_ref[insp_future["findingArn"]]["age_source"])
        self.assertIsNone(by_ref[insp_future["findingArn"]]["age_days"])
        self.assertEqual(by_ref[insp_future["findingArn"]]["local_first_observed_at"], self.t1.isoformat())

        # CLI parity on JSON + distinct wording in brief, markdown, and text.
        cli_json = subprocess.check_output(
            [sys.executable, "-S", "-m", "patchqueue", "--findings", str(insp_path),
             "--findings", str(trivy_path), "--findings", str(gcp_path),
             "--as-of", self.t3.isoformat(), "--sla", "HIGH=30",
             "--observation-history", str(cli_hist), "--observation-scope", self.scope, "--format", "json"],
            cwd=ROOT, text=True,
        )
        self.assertEqual(json.loads(cli_json), json.loads(json.dumps(api_rep)))

        brief_buf, md_buf, txt_buf = io.StringIO(), io.StringIO(), io.StringIO()
        render(api_rep, "brief", brief_buf)
        render(api_rep, "markdown", md_buf)
        render(api_rep, "text", txt_buf)
        self.assertIn("(local observation history, not scanner first-observed): 1", brief_buf.getvalue())
        self.assertIn("Neither scanner first-observed time nor prior local history applies.", brief_buf.getvalue())
        self.assertIn("(local observation history, not scanner first-observed): 1", md_buf.getvalue())
        self.assertIn(
            "SLA sources: scanner first-observed=1/1 overdue; local observation history=2/2 overdue (not scanner first-observed).",
            txt_buf.getvalue(),
        )

        # Without observation_history, legacy output omits age_source and by_source completely.
        legacy = diagnose([insp_path, trivy_path, gcp_path], policy=policy)
        self.assertNotIn("by_source", legacy["finding_age"])
        self.assertNotIn("observation_history", legacy["sources"])
        self.assertTrue(all("age_source" not in r for g in legacy["queue"] for r in g["evidence"]))

    def test_validation_and_safety_guards_fail_closed(self):
        t_a = self.write("trivy-a.json", trivy_doc(IMG_A, [tv("CVE-2099-0001")]))
        record_observations([t_a], history_path=self.history, scope=self.scope, recorded_at=self.t2)
        policy = Policy(self.t3, sla_days={"HIGH": 30})

        # Out-of-order backdating fails closed.
        with self.assertRaisesRegex(InputError, "backdating"):
            record_observations([t_a], history_path=self.history, scope=self.scope, recorded_at=self.t1)

        # Wrong scope fails closed for both load and record.
        with self.assertRaisesRegex(InputError, "scope"):
            diagnose([t_a], policy=policy, observation_history=self.history, observation_scope="other-scope")
        with self.assertRaisesRegex(InputError, "scope"):
            record_observations([t_a], history_path=self.history, scope="other-scope", recorded_at=self.t3)

        # Missing companion flag fails closed in Python API and CLI.
        with self.assertRaises(InputError):
            diagnose([t_a], policy=policy, observation_history=self.history)
        with self.assertRaises(InputError):
            diagnose([t_a], policy=policy, observation_scope=self.scope)
        cli_missing = subprocess.run(
            [sys.executable, "-S", "-m", "patchqueue", "--findings", str(t_a),
             "--observation-history", str(self.history)],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(cli_missing.returncode, 2)

        # --output matching --observation-history fails closed.
        cli_overwrite = subprocess.run(
            [sys.executable, "-S", "-m", "patchqueue", "--findings", str(t_a),
             "--observation-history", str(self.history), "--observation-scope", self.scope,
             "--output", str(self.history)],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(cli_overwrite.returncode, 2)

        # Symlink and group-writable history files fail closed on POSIX.
        link = self.root / "link-history.json"
        link.symlink_to(self.history)
        with self.assertRaisesRegex(InputError, "symbolic link"):
            diagnose([t_a], policy=policy, observation_history=link, observation_scope=self.scope)
        with self.assertRaisesRegex(InputError, "symbolic link"):
            record_observations([t_a], history_path=link, scope=self.scope, recorded_at=self.t3)

        if os.name == "posix":
            for bad_mode in (0o644, 0o660):
                os.chmod(self.history, bad_mode)
                with self.subTest(bad_mode=oct(bad_mode)), self.assertRaisesRegex(InputError, "owner-only"):
                    diagnose([t_a], policy=policy, observation_history=self.history, observation_scope=self.scope)
            os.chmod(self.history, 0o600)

        # Corrupted observation_count > capture_count fails closed.
        tampered = json.loads(self.history.read_text(encoding="utf-8"))
        only_entry = next(iter(tampered["entries"].values()))
        only_entry["observation_count"] = tampered["capture_count"] + 5
        bad_count_path = self.write("bad-count.json", tampered)
        if os.name == "posix":
            os.chmod(bad_count_path, 0o600)
        with self.assertRaisesRegex(InputError, "observation_count"):
            diagnose([t_a], policy=policy, observation_history=bad_count_path, observation_scope=self.scope)

        # Empty findings run still emits zeroed finding_age.by_source.
        empty_path = self.write("empty.json", {"findings": []})
        empty_rep = diagnose([empty_path], policy=policy, observation_history=self.history, observation_scope=self.scope)
        self.assertEqual(empty_rep["finding_age"]["by_source"], {
            "scanner": {"known_age_findings": 0, "oldest_age_days": None, "applicable_findings": 0, "overdue_findings": 0},
            "local_history": {"known_age_findings": 0, "oldest_age_days": None, "applicable_findings": 0, "overdue_findings": 0},
        })

        # Multi-package Inspector ARN without firstObservedAt withholds local age if siblings disagree.
        multi_p1 = finding(77, HOST_1, severity="HIGH", updated="2026-10-01T11:00:00Z")
        multi_p1.pop("firstObservedAt", None)
        p_t1 = self.write("multi-t1.json", {"findings": [multi_p1]})
        multi_hist = self.root / "multi-hist.json"
        record_observations([p_t1], history_path=multi_hist, scope=self.scope, recorded_at=self.t1)
        multi_both = json.loads(p_t1.read_text(encoding="utf-8"))
        pkg0 = multi_both["findings"][0]["packageVulnerabilityDetails"]["vulnerablePackages"][0]
        multi_both["findings"][0]["packageVulnerabilityDetails"]["vulnerablePackages"].append({**pkg0, "name": "newer-pkg"})
        p_t3 = self.write("multi-t3.json", multi_both)
        record_observations([p_t3], history_path=multi_hist, scope=self.scope, recorded_at=self.t3)
        multi_rep = diagnose([p_t3], policy=policy, observation_history=multi_hist, observation_scope=self.scope)
        for group in multi_rep["queue"]:
            row = group["evidence"][0]
            self.assertIsNone(row["age_source"])
            self.assertIsNone(row["age_days"])
            self.assertIsNone(row["sla_overdue"])

        # observe CLI sanitizes control characters in argparse errors.
        cli_bad = subprocess.run(
            [sys.executable, "-S", "-m", "contrib.cli", "observe",
             "--findings", str(t_a), "--history", str(self.history),
             "--scope", self.scope, "--as-of", self.t3.isoformat(), "--bad\x1b[31mflag"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(cli_bad.returncode, 2)
        self.assertNotIn("\x1b", cli_bad.stderr)
        self.assertIn("\\u001b", cli_bad.stderr)

    @unittest.skipUnless(os.name == "posix", "POSIX links")
    def test_history_rejects_linked_ancestor_before_locking(self):
        real = self.root / "real"
        (real / "child").mkdir(parents=True)
        (self.root / "alias").symlink_to(real, target_is_directory=True)
        source = self.write("input.json", {"findings": [finding(1, HOST_1)]})
        with self.assertRaisesRegex(InputError, "symbolic links"):
            record_observations([source], history_path=self.root / "alias" / "child" / "history.json",
                                scope=self.scope, recorded_at=self.t1)
        self.assertEqual(list((real / "child").iterdir()), [])

    def test_invalid_target_or_input_leaves_no_lock_file(self):
        valid = self.write("valid-trivy.json", trivy_doc(IMG_A, [tv("CVE-2099-0001")]))

        # Existing directory target must fail without leaving a lock file.
        dir_target = self.root / "history-dir"
        dir_target.mkdir()
        with self.assertRaisesRegex(InputError, "regular file"):
            record_observations([valid], history_path=dir_target, scope=self.scope, recorded_at=self.t1)
        self.assertFalse((self.root / f".{dir_target.name}.lock").exists())

        # Existing FIFO target (POSIX) must fail without blocking or leaving a lock file.
        if hasattr(os, "mkfifo"):
            fifo_target = self.root / "history-fifo"
            os.mkfifo(fifo_target)
            with self.assertRaisesRegex(InputError, "regular file"):
                record_observations([valid], history_path=fifo_target, scope=self.scope, recorded_at=self.t1)
            self.assertFalse((self.root / f".{fifo_target.name}.lock").exists())

        # Symlink target must fail without leaving a lock file.
        link_target = self.root / "history-link.json"
        link_target.symlink_to(self.root / "nonexistent-real.json")
        with self.assertRaisesRegex(InputError, "symbolic link"):
            record_observations([valid], history_path=link_target, scope=self.scope, recorded_at=self.t1)
        self.assertFalse((self.root / f".{link_target.name}.lock").exists())

        # Existing regular file with loose permissions (0o644) must fail before creating a lock file.
        if os.name == "posix":
            bad_mode_target = self.root / "history-bad-mode.json"
            bad_mode_target.write_text("{}", encoding="utf-8")
            os.chmod(bad_mode_target, 0o644)
            with self.assertRaisesRegex(InputError, "owner-only"):
                record_observations([valid], history_path=bad_mode_target, scope=self.scope, recorded_at=self.t1)
            self.assertFalse((self.root / f".{bad_mode_target.name}.lock").exists())

        # Missing input and malformed input must fail before creating a lock file.
        missing_input = self.root / "does-not-exist.json"
        missing_hist = self.root / "missing-input-history.json"
        with self.assertRaises(InputError):
            record_observations([missing_input], history_path=missing_hist, scope=self.scope, recorded_at=self.t1)
        self.assertFalse(missing_hist.exists())
        self.assertFalse((self.root / f".{missing_hist.name}.lock").exists())

        bad_input = self.root / "malformed.json"
        bad_input.write_text("{not-json", encoding="utf-8")
        bad_hist = self.root / "bad-input-history.json"
        with self.assertRaises(InputError):
            record_observations([bad_input], history_path=bad_hist, scope=self.scope, recorded_at=self.t1)
        self.assertFalse(bad_hist.exists())
        self.assertFalse((self.root / f".{bad_hist.name}.lock").exists())

        # Observe CLI path also leaves no lock file on invalid inputs.
        cli_hist = self.root / "cli-invalid-history.json"
        cli_res = subprocess.run(
            [sys.executable, "-S", "-m", "contrib.cli", "observe",
             "--findings", str(missing_input), "--history", str(cli_hist),
             "--scope", self.scope, "--as-of", self.t1.isoformat()],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(cli_res.returncode, 2)
        self.assertFalse((self.root / f".{cli_hist.name}.lock").exists())
