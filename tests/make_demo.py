"""Generate public, synthetic fixtures; no identifiers refer to real workloads."""

from datetime import UTC, datetime, timedelta
import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "examples"
# Freeze one clock so fixture observations and the offline replay agree.
AS_OF = datetime(2026, 12, 9, 20, tzinfo=UTC)
T = (AS_OF - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
STALE = (AS_OF - timedelta(days=8, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
ACCOUNT = "111111111111"
REGION = "us-east-1"
ECR = "AWS_ECR_CONTAINER_IMAGE"
EC2 = "AWS_EC2_INSTANCE"
WEB = "web@sha256:" + "a" * 64
ARCHIVE = "archive@sha256:" + "b" * 64
IDLE = "i-00000000000000003"
HOST_1 = "i-00000000000000001"
HOST_2 = "i-00000000000000002"


def cve(i):
    return f"CVE-2099-{9000000 + i}"


def arn(i):
    return f"arn:aws:inspector2:{REGION}:{ACCOUNT}:finding/{i:032x}"


def finding(i, resource, *, kind=EC2, advisory=None, severity="HIGH", version="1.2.3",
            fixed="1.2.4", package="demo-lib", reachable="UNKNOWN", reason=None,
            image_count=None, inspector_score=None, status="ACTIVE", updated=T,
            manager="OS", arch="X86_64", path="/usr/lib/demo-lib"):
    vuln = {"name": package, "version": version}
    for key, value in (("packageManager", manager), ("arch", arch), ("filePath", path)):
        if value is not None:
            vuln[key] = value
    vuln["runtimeReachability"] = reachable
    if fixed:
        vuln["fixedInVersion"] = fixed
    if reason:
        vuln["runtimeReachabilityReason"] = reason
    res = {"id": resource, "region": REGION, "type": kind}
    if kind == ECR:
        repository, _, digest = resource.partition("@")
        res["id"] = digest
        res["details"] = {"awsEcrContainerImage": {
            "repositoryName": repository, "imageHash": digest,
            "inUseCount": image_count, "lastInUseAt": T if image_count else STALE,
        }}
    return {
        "awsAccountId": ACCOUNT, "findingArn": arn(i), "status": status,
        "type": "PACKAGE_VULNERABILITY", "severity": severity, "updatedAt": updated,
        "lastObservedAt": T, "resources": [res], "inspectorScore": inspector_score,
        "fixAvailable": "YES" if fixed else "NO", "exploitAvailable": "NO",
        "packageVulnerabilityDetails": {"vulnerabilityId": advisory or cve(i),
                                        "vulnerablePackages": [vuln]},
    }


def target(resource, name, *, kind=EC2, owner="platform", exposure="private",
           env="prod", criticality="standard", deployed=True, observed_at=T, change_target=None):
    return {
        "account": ACCOUNT, "region": REGION, "resource_type": kind, "resource_id": resource,
        "workload": name, "owner": owner, "change_target": change_target, "observed_at": observed_at,
        "deployed": deployed, "exposure": exposure, "environment": env,
        "criticality": criticality, "privileged": False,
    }


def scenario():
    # Nineteen loud CRITICALs on old images, three lower-severity decisions near the top.
    findings = [finding(i, ARCHIVE, kind=ECR, severity="CRITICAL", package=f"old-lib-{i}",
                        image_count=0, inspector_score=9.9) for i in range(1, 20)]
    # Include an expired 15-day SLA, one recent finding, and missing first observations.
    findings[0]["firstObservedAt"] = (AS_OF - timedelta(days=16)).isoformat()
    findings[1]["firstObservedAt"] = T
    findings += [
        finding(20, WEB, kind=ECR, severity="HIGH", image_count=4, inspector_score=8.7,
                reachable="NOT_REACHABLE", reason="PACKAGE_NOT_IN_DOCKERFILE_WORKLOAD_PATH"),
        finding(21, HOST_1, severity="HIGH", advisory=cve(21), inspector_score=7.5,
                reachable="REACHABLE", reason="PROCESS_OBSERVED_IN_EC2_RUNTIME"),
        finding(22, HOST_2, severity="MEDIUM", advisory=cve(22), inspector_score=5.4),
        finding(23, WEB, kind=ECR, severity="MEDIUM", package="no-patch-lib", image_count=4,
                fixed=None, inspector_score=5.1, path="/usr/lib/no-patch-lib"),
        finding(24, IDLE, severity="HIGH", inspector_score=7.6),
        finding(25, HOST_1, status="ACTIVE", updated=STALE),
        finding(25, HOST_1, status="CLOSED"),
    ]
    workloads = [
        target(WEB, "web-prod", kind=ECR, owner="web", exposure="public"),
        target(WEB, "public-dr-inactive", kind=ECR, owner="recovery", exposure="public", deployed=False),
        target(ARCHIVE, "old-test-images", kind=ECR, owner="qa", env="nonprod", deployed=False),
        target(HOST_1, "api-host-a", change_target="linux-prod/baseline"),
        target(HOST_2, "api-host-b", change_target="linux-prod/baseline"),
        target(IDLE, "older-db", criticality="crown_jewel", observed_at=STALE),
    ]
    # Two worker images share a root manifest. Only the second includes the plugin.
    for i, (worker, digest) in enumerate((("batch", "c"), ("events", "e")), start=26):
        image = f"workers@sha256:{digest * 64}"
        row = finding(i, image, kind=ECR, severity="MEDIUM", advisory=cve(26),
                      package="sample-parser", manager="PIP", arch=None,
                      path="/app/requirements.txt")
        if worker == "events":
            packages = row["packageVulnerabilityDetails"]["vulnerablePackages"]
            packages.append({**packages[0], "filePath": "/plugins/requirements.txt"})
        findings.append(row)
        workloads.append(target(image, worker, kind=ECR, owner="workers",
                                change_target="workers/shared-build", env="nonprod"))
    kev = {"catalogVersion": "synthetic", "dateReleased": T, "vulnerabilities": [
        {"cveID": cve(20)}, {"cveID": cve(23)},
    ]}
    coverage = {"coveredResources": [
        {"resourceId": HOST_1, "lastScannedAt": T, "scanStatus": {"statusCode": "ACTIVE"}},
        {"resourceId": HOST_2, "lastScannedAt": STALE, "scanStatus": {"statusCode": "ACTIVE"}},
        {"resourceId": IDLE, "scanStatus": {"statusCode": "INACTIVE"}},
    ]}
    return findings, workloads, kev, coverage


def write_demo(out=OUT):
    findings, workloads, kev, coverage = scenario()
    digest = "ghcr.io/example/checkout@sha256:" + "d" * 64
    asset = {"resource_type": "CONTAINER_IMAGE", "resource_id": digest}
    workloads.append({
        **asset, "workload": "example-checkout", "owner": "shop",
        "change_target": "checkout/container", "observed_at": T, "deployed": True,
        "exposure": "public", "environment": "prod", "criticality": "standard", "privileged": False,
    })
    portable = {"format": "patch-raccoon/v1", "source": "sample-adapter", "findings": [{
        "id": "example-alpine-lib", "asset": asset, "advisory": cve(20), "severity": "MEDIUM",
        "package": {"name": "example-lib", "reported_version": "1.2.3", "fixed_version": "1.2.4",
                    "evidence_kind": "os_database", "path": "/lib/apk/db/installed",
                    "manager": "alpine", "arch": "amd64"},
    }]}
    trivy = {
        "SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": digest,
        "Metadata": {"RepoDigests": [digest], "ImageConfig": {"architecture": "amd64"}},
        "Results": [{"Target": "alpine packages", "Type": "alpine", "Vulnerabilities": [{
            "VulnerabilityID": cve(20), "Severity": "MEDIUM", "PkgName": "example-lib",
            "InstalledVersion": "1.2.3", "FixedVersion": "1.2.4",
        }]}],
    }
    outputs = {
        "inspector.json": {"findings": findings}, "workloads.json": {"workloads": workloads},
        "kev.json": kev, "coverage.json": coverage, "portable.json": portable, "trivy.json": trivy,
    }
    for label, data in outputs.items():
        (out / label).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (out / "as-of.txt").write_text(AS_OF.strftime("%Y-%m-%dT%H:%M:%SZ\n"), encoding="ascii")
    (out / "epss.csv").write_text(
        f"#model_version:synthetic,score_date:{AS_OF:%Y-%m-%d}T00:00:00+0000\ncve,epss,percentile\n"
        + "".join(f"{cve(i)},{0.20 if i in (21, 22) else 0.01},0.50\n" for i in range(1, 27)),
        encoding="utf-8",
    )


if __name__ == "__main__":
    write_demo()
