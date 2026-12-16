"""Synthetic counterexamples for Trivy OS grouping, sovereign partitions, brief prose and saved feeds."""

import gzip
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch

from contrib import collect_inspector as collector
from contrib.connections import PATTERNS, SetupError, field
from contrib.ecs_inventory import convert as convert_ecs
from contrib.gcp_occurrences import IMAGE_PATTERN, convert as convert_gcp
from contrib.kube_inventory import convert as convert_kube
from make_demo import ACCOUNT, AS_OF, EC2, ECR, STALE, T, cve
from patchqueue import InputError, Policy, diagnose
from patchqueue.__main__ import main as cli_main
from patchqueue.output import metrics, render

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def eusc_finding(index, resource, *, kind, advisory, region="eusc-de-east-1"):
    arn = f"arn:aws-eusc:inspector2:{region}:{ACCOUNT}:finding/{index:032x}"
    res = {"id": resource, "region": region, "type": kind}
    if kind == ECR:
        repo, _, digest = resource.partition("@")
        res["id"] = f"arn:aws-eusc:ecr:{region}:{ACCOUNT}:repository/{repo}/{digest}"
        res["details"] = {"awsEcrContainerImage": {
            "repositoryName": repo, "imageHash": digest, "registry": ACCOUNT,
            "inUseCount": 1, "lastInUseAt": T,
        }}
    return {
        "awsAccountId": ACCOUNT, "findingArn": arn, "status": "ACTIVE",
        "type": "PACKAGE_VULNERABILITY", "severity": "MEDIUM", "updatedAt": T,
        "lastObservedAt": T, "resources": [res], "fixAvailable": "YES",
        "packageVulnerabilityDetails": {
            "vulnerabilityId": advisory,
            "vulnerablePackages": [{
                "name": "demo-openssl", "version": "3.0.1", "fixedInVersion": "3.0.2",
                "packageManager": "OS", "arch": "X86_64", "filePath": "/var/lib/dpkg/status",
            }],
        },
    }


class AccuracyAndConsistencyTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write_json(self, name, payload):
        path = self.root / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_trivy_os_banners_do_not_drop_change_target_or_block_shared_grouping(self):
        img_a = "ghcr.io/example/checkout@sha256:" + "a" * 64
        img_b = "ghcr.io/example/worker@sha256:" + "b" * 64

        def trivy_doc(image, banner, *, arch="amd64", manager="alpine"):
            meta = {"RepoDigests": [image]}
            if arch is not None:
                meta["ImageConfig"] = {"architecture": arch}
            return {
                "SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": image,
                "Metadata": meta,
                "Results": [
                    {
                        "Class": "os-pkgs", "Target": banner, "Type": manager,
                        "Vulnerabilities": [{
                            "VulnerabilityID": cve(1), "Severity": "HIGH",
                            "PkgName": "libcrypto3", "InstalledVersion": "3.1.4-r1", "FixedVersion": "3.1.4-r5",
                        }],
                    },
                    {
                        "Class": "lang-pkgs", "Target": f"{banner.split(':')[0]}/requirements.txt", "Type": "pip",
                        "Vulnerabilities": [{
                            "VulnerabilityID": cve(2), "Severity": "HIGH",
                            "PkgName": "sample-http", "InstalledVersion": "1.0.0", "FixedVersion": "1.0.1",
                        }],
                    },
                ],
            }

        scan_a = self.write_json("trivy-a.json", trivy_doc(img_a, "checkout:1.4 (alpine 3.19.1)"))
        scan_b = self.write_json("trivy-b.json", trivy_doc(img_b, "worker:1.4 (alpine 3.19.1)"))
        workloads = self.write_json("workloads.json", {"workloads": [
            {"resource_type": "CONTAINER_IMAGE", "resource_id": image, "workload": name,
             "owner": "platform", "change_target": "platform/alpine-base", "observed_at": T,
             "deployed": True, "environment": "prod", "exposure": "private",
             "criticality": "standard", "privileged": False}
            for image, name in ((img_a, "checkout"), (img_b, "worker"))
        ]})
        report = diagnose((scan_a, scan_b), workloads=workloads, policy=Policy(AS_OF))
        os_groups = [g for g in report["queue"] if g["package"] == "libcrypto3"]
        lang_groups = [g for g in report["queue"] if g["package"] == "sample-http"]
        self.assertEqual(len(os_groups), 1)
        self.assertEqual((os_groups[0]["change_target"], os_groups[0]["assets"], os_groups[0]["findings"]),
                         ("platform/alpine-base", 2, 2))
        self.assertTrue(all(row["path"] is None for row in os_groups[0]["evidence"]))
        # Distinct language manifest paths still produce independent changes.
        self.assertEqual(len(lang_groups), 2)

        handoff = self.root / "handoff.md"
        brief_out = self.root / "brief.txt"
        self.assertEqual(cli_main([
            "--findings", str(scan_a), "--findings", str(scan_b), "--workloads", str(workloads),
            "--as-of", AS_OF.isoformat(), "--format", "markdown",
            "--handoff-target", "platform/alpine-base", "--output", str(handoff),
        ]), 0)
        self.assertIn("libcrypto3", handoff.read_text(encoding="utf-8"))
        self.assertEqual(cli_main([
            "--findings", str(scan_a), "--findings", str(scan_b), "--workloads", str(workloads),
            "--as-of", AS_OF.isoformat(), "--format", "brief", "--output", str(brief_out),
        ]), 0)
        brief_text = brief_out.read_text(encoding="utf-8")
        self.assertNotIn("alpine 3.19.1", brief_text)
        self.assertIn("checkout/requirements.txt", brief_text)

        # A shared placeholder is no stronger than a missing value.
        for arch, manager in ((None, "alpine"), ("UNKNOWN", "alpine"), ("n/a", "alpine"),
                              ("amd64", "unknown"), ("amd64", "NotAvailable")):
            with self.subTest(arch=arch, manager=manager):
                scans = [self.write_json(f"scan-{i}.json", trivy_doc(image, f"banner-{i}", arch=arch, manager=manager))
                         for i, image in enumerate((img_a, img_b))]
                report = diagnose(scans, workloads=workloads, policy=Policy(AS_OF))
                groups = [g for g in report["queue"] if g["package"] == "libcrypto3"]
                self.assertEqual(len(groups), 2)
                for group in groups:
                    row, = group["evidence"]
                    self.assertEqual((group["action"], group["change_target"], group["owner"]),
                                     ("PATCH", None, "platform"))
                    self.assertEqual((row["arch"], row["manager"]), (arch, manager))

    def test_trivy_paths_do_not_collapse_distinct_copies_in_one_image(self):
        """A path with a trailing space is a different file, even under the same advisory."""
        scan = json.loads((EXAMPLES / "trivy.json").read_text(encoding="utf-8"))
        vuln, = scan["Results"][0]["Vulnerabilities"]
        path = "app/requirements.txt"
        for field in ("Target", "PkgPath"):
            with self.subTest(field=field):
                scan["Results"] = []
                for location in (path, path + " "):
                    target = location if field == "Target" else "python packages"
                    package = vuln if field == "Target" else dict(vuln, PkgPath=location)
                    scan["Results"].append({"Class": "lang-pkgs", "Type": "pip", "Target": target,
                                            "Vulnerabilities": [package]})
                source = self.write_json("paths.json", scan)
                report = diagnose(source, policy=Policy(AS_OF))
                rows = [row for group in report["queue"] for row in group["evidence"]]
                self.assertEqual(len(report["queue"]), 2)
                self.assertEqual(len({row["finding_ref"] for row in rows}), 2)
                self.assertEqual({row["path"]: row["evidence_kind"] for row in rows},
                                 {path: "declared_manifest", path + " ": "unknown"})
                output = self.root / "queue.json"
                self.assertEqual(cli_main(["--findings", str(source), "--as-of", AS_OF.isoformat(),
                                           "--output", str(output)]), 0)
                self.assertEqual(json.loads(output.read_text(encoding="utf-8")), json.loads(json.dumps(report)))

    def test_trivy_invalid_path_does_not_silently_select_a_different_location(self):
        scan = json.loads((EXAMPLES / "trivy.json").read_text(encoding="utf-8"))
        result, = scan["Results"]
        result.update({"Class": "lang-pkgs", "Type": "pip", "Target": "app/requirements.txt"})
        vuln, = result["Vulnerabilities"]
        vuln["PkgPath"] = ""
        group, = diagnose(self.write_json("paths.json", scan), policy=Policy(AS_OF))["queue"]
        self.assertEqual(group["evidence"][0]["path"], result["Target"])
        for obj, field in ((vuln, "PkgPath"), (result, "Target")):
            for value in (" ", False, [], 0):
                with self.subTest(field=field, value=value), self.assertRaisesRegex(InputError, field):
                    obj[field] = value
                    diagnose(self.write_json("paths.json", scan), policy=Policy(AS_OF))
            del obj[field]

    def test_sovereign_aws_eusc_region_works_end_to_end_across_ecr_ec2_and_sidecars(self):
        region = "eusc-de-east-1"
        digest = "sha256:" + "c" * 64
        live_image = f"payments/api@{digest}"
        unmatched_image = "payments/unmatched@sha256:" + "d" * 64
        host_id = "i-0123456789abcdef0"
        advisory = cve(77)

        pods = self.write_json("pods.json", {
            "apiVersion": "v1", "kind": "PodList", "metadata": {},
            "items": [{
                "metadata": {"namespace": "prod", "name": "api-1", "uid": "uid-1"},
                "spec": {"containers": [{
                    "name": "app",
                    "image": f"{ACCOUNT}.dkr.ecr.{region}.amazonaws.eu/payments/api:v1",
                }]},
                "status": {"phase": "Running", "containerStatuses": [{
                    "name": "app",
                    "imageID": f"docker-pullable://{ACCOUNT}.dkr.ecr.{region}.amazonaws.eu/{live_image}",
                    "state": {"running": {}},
                }]},
            }],
        })
        kube_inv, kube_counts = convert_kube(pods, T, "eusc-cluster")
        self.assertEqual(kube_counts["workload_rows"], 1)
        self.assertEqual(kube_inv["workloads"][0]["region"], region)

        ecs_resp = self.write_json("ecs.json", {"failures": [], "tasks": [{
            "taskArn": f"arn:aws-eusc:ecs:{region}:{ACCOUNT}:task/prod/task1",
            "clusterArn": f"arn:aws-eusc:ecs:{region}:{ACCOUNT}:cluster/prod",
            "group": "service:api",
            "lastStatus": "RUNNING",
            "containers": [{
                "name": "app", "lastStatus": "RUNNING",
                "image": f"{ACCOUNT}.dkr-ecr.{region}.on.amazonwebservices.eu/payments/api:v1",
                "imageDigest": digest,
            }],
        }]})
        ecs_inv, ecs_counts = convert_ecs([ecs_resp], T)
        self.assertEqual(ecs_counts["workload_rows"], 1)

        findings = self.write_json("findings.json", {"findings": [
            eusc_finding(1, live_image, kind=ECR, advisory=advisory, region=region),
            eusc_finding(2, host_id, kind=EC2, advisory=advisory, region=region),
            eusc_finding(3, unmatched_image, kind=ECR, advisory=advisory, region=region),
        ]})
        workloads = self.write_json("workloads.json", {"workloads": [
            {**ecs_inv["workloads"][0], "exposure": "public", "owner": "payments"},
            {"account": ACCOUNT, "region": region, "resource_type": EC2, "resource_id": host_id,
             "workload": "stale-ec2", "owner": "payments", "observed_at": STALE,
             "deployed": True, "exposure": "public", "environment": "prod",
             "criticality": "crown_jewel", "privileged": False},
        ]})
        kev = self.write_json("kev.json", {"dateReleased": T, "vulnerabilities": [{"cveID": advisory}]})
        coverage = self.write_json("coverage.json", {"coveredResources": [{
            "accountId": ACCOUNT, "providerRegion": region, "resourceType": EC2,
            "resourceId": host_id, "scanType": "PACKAGE", "lastScannedAt": T,
            "scanStatus": {"statusCode": "ACTIVE", "reason": "SUCCESSFUL"},
        }]})
        ecr_evidence = self.write_json("ecr-evidence.json", {
            "schema": "patch-raccoon/ecr-image-evidence/v1",
            "observed_at": T,
            "reviewed_protected_tag_patterns": ["release-*"],
            "images": [{
                "account": ACCOUNT, "region": region, "repository": "payments/api",
                "digest": digest, "pushed_at": T, "tags": ["release-1"],
            }],
        })

        api_report = diagnose(
            findings, workloads=workloads, kev=kev, coverage=coverage,
            ecr_image_evidence=ecr_evidence, policy=Policy(AS_OF),
        )
        cli_out = self.root / "cli-report.json"
        self.assertEqual(cli_main([
            "--findings", str(findings), "--workloads", str(workloads), "--kev", str(kev),
            "--coverage", str(coverage), "--ecr-image-evidence", str(ecr_evidence),
            "--as-of", AS_OF.isoformat(), "--output", str(cli_out),
        ]), 0)
        self.assertEqual(json.loads(json.dumps(api_report)), json.loads(cli_out.read_text(encoding="utf-8")))

        by_asset = {g["evidence"][0]["asset"]["id"]: g for g in api_report["queue"]}
        self.assertEqual(by_asset[live_image]["priority"], "P0_NOW")
        # Stale EC2 and missing-inventory ECR observations stay at P1_NEXT rather than escalating to P0_NOW.
        self.assertEqual(by_asset[host_id]["priority"], "P1_NEXT")
        self.assertEqual(by_asset[unmatched_image]["priority"], "P1_NEXT")
        self.assertEqual(api_report["sources"]["coverage"]["scan_scope_counts"]["fresh_active"], 1)
        self.assertEqual(
            api_report["sources"]["coverage"]["scan_scope_evidence"][0]["identity"]["partition"],
            "aws-eusc",
        )
        self.assertEqual(len(api_report["ecr_image_evidence"]["diagnostics"]), 1)
        serialized_metrics = json.dumps(metrics(api_report))
        for token in (region, ACCOUNT, "payments", advisory):
            self.assertNotIn(token, serialized_metrics)

    def test_collector_validates_region_and_profile_before_subprocess(self):
        filters = self.write_json("filters.json", {})
        with patch.object(collector.subprocess, "run") as mocked:
            for bad_args in (
                ["--region=-injected-flag"],
                ["--region", "x-1-1"],
                ["--region", "us-east-1", "--profile=--bad-profile"],
            ):
                with self.subTest(bad_args=bad_args), io.StringIO() as err:
                    with patch("sys.stderr", err):
                        rc = collector.main([
                            "--destination", str(self.root / "snap"), "--filters", str(filters),
                            "--expect-total", "0", *bad_args,
                        ])
                    self.assertEqual(rc, 2)
            mocked.assert_not_called()

        captured_cmd = []

        def fake_aws(command, *, stdout, **_kwargs):
            captured_cmd.append(command)
            stdout.write(b'{"findings": []}')

        with patch.object(collector.subprocess, "run", side_effect=fake_aws):
            rc = collector.main([
                "--destination", str(self.root / "snap-ok"), "--region", "eusc-de-east-1",
                "--profile", "sovereign-reader", "--filters", str(filters), "--expect-total", "0",
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(captured_cmd[0][captured_cmd[0].index("--profile") + 1], "sovereign-reader")

    def test_gcp_image_pattern_agrees_between_connect_and_converter(self):
        valid = "us-central1-docker.pkg.dev/sample-project/2026-images/team/web@sha256:" + "a" * 64
        self.assertEqual(field("image", valid), valid)
        self.assertEqual(convert_gcp({"occurrences": []}, valid)[1]["package_records"], 0)

        for invalid in (
            "us-docker.pkg.dev/sample-project/repo-/web@sha256:" + "a" * 64,
            "-docker.pkg.dev/sample-project/example/web@sha256:" + "a" * 64,
            "us-docker.pkg.dev/ab-/example/web@sha256:" + "a" * 64,
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(SetupError):
                    field("image", invalid)
                with self.assertRaises(InputError):
                    convert_gcp({"occurrences": []}, invalid)
        self.assertEqual(PATTERNS["image"], IMAGE_PATTERN)
        self.assertEqual(PATTERNS["region"], collector.AWS_REGION.pattern)

    def test_brief_eliminates_double_spaces_duplicate_gap_lines_and_singular_plural_mismatch(self):
        doc = self.write_json("portable.json", {
            "format": "patch-raccoon/v1", "source": "sample",
            "findings": [{
                "id": "1",
                "asset": {"resource_type": "APPLICATION", "resource_id": "app-1"},
                "advisory": "GHSA-0000-0000-0000",
                "severity": "HIGH",
                "package": {"name": "pkg", "reported_version": "1.0", "fixed_version": "1.1",
                            "manager": "pypi", "arch": "amd64", "path": "requirements.txt",
                            "evidence_kind": "declared_manifest"},
            }],
        })
        cases = (
            ("missing", None, "No matching workload inventory."),
            ("inactive", {"deployed": False, "observed_at": T}, "Inventory reports the workload inactive."),
            ("stale", {"deployed": True, "observed_at": STALE}, "The workload observation is stale."),
            ("future", {"deployed": True, "observed_at": "2026-12-10T19:00:00Z"},
             "The workload observation is after the analysis time."),
            ("unknown", {"deployed": None, "observed_at": T}, "Inventory does not establish deployment."),
        )
        for label, override, expected_check in cases:
            with self.subTest(case=label):
                workloads = None
                if override is not None:
                    workloads = self.write_json(f"w-{label}.json", {"workloads": [{
                        "resource_type": "APPLICATION", "resource_id": "app-1", "workload": "svc",
                        "owner": "team", "environment": "nonprod", "exposure": "private",
                        "criticality": "standard", "privileged": False, **override,
                    }]})
                report = diagnose(doc, workloads=workloads, policy=Policy(AS_OF))
                brief_buf, text_buf = io.StringIO(), io.StringIO()
                render(report, "brief", brief_buf)
                render(report, "text", text_buf)
                brief_body = brief_buf.getvalue()
                self.assertIn("Showing 1 of 1 proposed change.", brief_body)
                self.assertIn("Full queue: 1 distinct ranked finding / 1 proposed change.", brief_body)
                for line in brief_body.splitlines():
                    self.assertNotIn("  ", line.strip(), f"Double space in line: {line!r}")
                self.assertEqual(brief_body.count(expected_check), 1)
                self.assertIn("workload=unconfirmed", text_buf.getvalue())

    def test_saved_setup_supports_kev_epss_digest_map_coverage_and_start_leaves_clean_tree(self):
        checkout = self.root / "fresh-checkout"
        for name in ("patchqueue", "contrib", "examples"):
            shutil.copytree(ROOT / name, checkout / name, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copyfile(ROOT / "start.py", checkout / "start.py")

        before = set(checkout.rglob("*"))
        for args in ((), ("aws",)):
            proc = subprocess.run([sys.executable, "-S", str(checkout / "start.py"), *args],
                                  cwd=checkout, capture_output=True, text=True, timeout=15, check=True)
            self.assertEqual(proc.returncode, 0)
        self.assertEqual(before, set(checkout.rglob("*")))

        work = self.root / "workspace"
        work.mkdir()
        index_digest = "sha256:" + "e" * 64
        child_digest = "sha256:" + "f" * 64
        now_iso = subprocess.check_output(
            [sys.executable, "-S", "-c", "from datetime import UTC, datetime; print(datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ'))"],
            text=True,
        ).strip()
        today_iso = now_iso[:10]

        (work / "findings.json").write_text(json.dumps({"findings": [{
            "awsAccountId": ACCOUNT,
            "findingArn": f"arn:aws:inspector2:us-east-1:{ACCOUNT}:finding/{'1' * 32}",
            "status": "ACTIVE", "type": "PACKAGE_VULNERABILITY", "severity": "MEDIUM",
            "updatedAt": now_iso, "lastObservedAt": now_iso, "fixAvailable": "YES",
            "resources": [{
                "id": child_digest, "region": "us-east-1", "type": ECR,
                "details": {"awsEcrContainerImage": {"repositoryName": "web", "imageHash": child_digest}},
            }],
            "packageVulnerabilityDetails": {
                "vulnerabilityId": cve(91),
                "vulnerablePackages": [{
                    "name": "lib-saved", "version": "1.0", "fixedInVersion": "1.1",
                    "packageManager": "OS", "arch": "AMD64", "filePath": "/lib/apk/db/installed",
                }],
            },
        }]}), encoding="utf-8")
        (work / "workloads.json").write_text(json.dumps({"workloads": [{
            "account": ACCOUNT, "region": "us-east-1", "resource_type": ECR,
            "resource_id": f"web@{index_digest}", "running_digest": child_digest,
            "workload": "web-live", "owner": "web", "change_target": "web/prod",
            "observed_at": now_iso, "deployed": True, "exposure": "public",
            "environment": "prod", "criticality": "standard", "privileged": False,
        }]}), encoding="utf-8")
        (work / "digest-map.json").write_text(json.dumps({
            "format": "patch-raccoon/digest-map/v1",
            "images": [{
                "account": ACCOUNT, "region": "us-east-1", "repository": "web",
                "index_digest": index_digest, "observed_at": now_iso,
                "manifests": [{
                    "digest": child_digest,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "platform": {"os": "linux", "architecture": "amd64"},
                }],
            }],
        }), encoding="utf-8")
        (work / "kev.json").write_text(json.dumps({
            "dateReleased": now_iso, "vulnerabilities": [{"cveID": cve(99)}],
        }), encoding="utf-8")
        with gzip.open(work / "epss.csv.gz", "wt", encoding="utf-8") as stream:
            stream.write(f"#model_version:v2026,score_date:{today_iso}\ncve,epss\n{cve(91)},0.45\n")
        (work / "coverage.json").write_text(json.dumps({"coveredResources": [{
            "accountId": ACCOUNT, "providerRegion": "us-east-1", "resourceType": EC2,
            "resourceId": "i-0123456789abcdef0", "scanType": "PACKAGE",
            "scanStatus": {"statusCode": "INACTIVE", "reason": "UNSUPPORTED_OS"},
        }]}), encoding="utf-8")
        (work / "policy.json").write_text(json.dumps({"max_epss_age_days": 3, "high_epss": 0.20}), encoding="utf-8")

        def run_start(*args, rc=0):
            res = subprocess.run([sys.executable, "-S", str(checkout / "start.py"), *args],
                                 cwd=work, capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, rc, res.stderr)
            return res.stdout + res.stderr

        # Reject --digest-map without --workloads and non-CSV --epss paths before saving.
        run_start("connect", "--source", "file", "--file", "findings.json", "--destination", "none",
                  "--digest-map", "digest-map.json", "--save", "bad", rc=2)
        run_start("connect", "--source", "file", "--file", "findings.json", "--destination", "none",
                  "--epss", "findings.json", "--save", "bad", rc=2)

        run_start("connect", "--source", "file", "--file", "findings.json", "--destination", "none",
                  "--workloads", "workloads.json", "--digest-map", "digest-map.json",
                  "--kev", "kev.json", "--epss", "epss.csv.gz", "--coverage", "coverage.json",
                  "--policy", "policy.json", "--save", "team")
        self.assertIn("Verified:", run_start("connect", "--config", "team", "--check", "source"))
        run_start("run", "team")
        run_dir, = (work / "private").glob("run-*")
        queued = json.loads((run_dir / "queue.json").read_text(encoding="utf-8"))
        self.assertEqual(queued["queue"][0]["priority"], "P1_NEXT")
        self.assertEqual(queued["sources"]["epss"]["state"], "fresh")
        self.assertEqual(queued["sources"]["coverage"]["scan_scope_counts"]["not_scanned_reported"], 1)
        self.assertIn("1 of 1 identified scan scopes need review", (run_dir / "brief.txt").read_text(encoding="utf-8"))
        self.assertEqual(before, set(checkout.rglob("*")))

    def test_pyproject_packages_all_top_level_bundled_examples(self):
        with (ROOT / "pyproject.toml").open("rb") as handle:
            patterns = tomllib.load(handle)["tool"]["setuptools"]["package-data"]["patchqueue.examples"]
        packaged = {p.relative_to(EXAMPLES).as_posix()
                    for pattern in patterns for p in EXAMPLES.glob(pattern) if p.is_file()}
        bundled_examples = {p.relative_to(EXAMPLES).as_posix() for p in EXAMPLES.rglob("*") if p.is_file()}
        self.assertEqual(packaged, bundled_examples)
        with self.assertRaisesRegex(InputError, "^expect_total requires Inspector findings only$"):
            diagnose(EXAMPLES / "portable.json", expect_total=1)


if __name__ == "__main__":
    unittest.main()
