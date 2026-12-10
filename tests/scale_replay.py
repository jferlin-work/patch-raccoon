"""Generate and replay a paged synthetic export. Run manually from the checkout."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from make_demo import ACCOUNT, ECR, REGION, T, cve, finding


def write_capture(root, count):
    pages = []
    previous_token = None
    total_bytes = 0
    for start in range(0, count, 100):
        batch = []
        for i in range(start, min(start + 100, count)):
            image = f"example/app@sha256:{i % 40:064x}"
            row = finding(i, image, kind=ECR, severity=("CRITICAL", "HIGH", "MEDIUM", "LOW")[i % 4],
                          package=f"demo-lib-{i % 37}", advisory=cve(i % 311), path="/var/lib/dpkg/status")
            row["description"] = "x" * 8000
            batch.append(row)
        document = {"findings": batch}
        if start + len(batch) < count:
            document["nextToken"] = f"synthetic-page-{start + len(batch)}"
        raw = json.dumps(document, separators=(",", ":")).encode("utf-8")
        name = f"page-{len(pages) + 1:06d}.json"
        (root / name).write_bytes(raw)
        total_bytes += len(raw)
        pages.append({"file": name, "sha256": sha256(raw).hexdigest(), "requestTokenSha256": previous_token})
        token = document.get("nextToken")
        previous_token = sha256(token.encode()).hexdigest() if token else None
    manifest = {"format": "patch-raccoon/inspector-pages/v1", "region": REGION,
                "filterCriteria": {"awsAccountId": [{"comparison": "EQUALS", "value": ACCOUNT}]},
                "startedAt": T, "completedAt": T, "expectedTotal": count, "pages": pages}
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return len(pages), total_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--findings", type=int, default=8200)
    args = parser.parse_args()
    if args.findings < 1:
        parser.error("--findings must be positive")
    with TemporaryDirectory() as directory:
        pages, size = write_capture(Path(directory), args.findings)
        start = monotonic()
        result = subprocess.run([sys.executable, "-S", "-m", "patchqueue", "--findings-dir", directory,
                                 "--as-of", T, "--expect-total", str(args.findings), "--format", "metrics-jsonl"],
                                cwd=Path(__file__).resolve().parents[1], capture_output=True, check=True, text=True)
        elapsed = monotonic() - start
        metrics = json.loads(result.stdout)
        if metrics["findings_ranked"] != args.findings:
            raise ValueError("synthetic capture lost findings")
    result = {"pages": pages, "input_bytes": size, "findings_ranked": metrics["findings_ranked"],
              "package_actions": metrics["actions_total"], "replay_seconds": round(elapsed, 2)}
    if sys.platform in {"linux", "darwin"}:
        import resource
        peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        result["replay_peak_rss_mib"] = round(peak / (1024 if sys.platform == "linux" else 1024 ** 2), 1)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
