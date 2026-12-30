"""Verify Markdown link/anchor integrity, offline visual walkthrough assets, and bundled example sidecars."""

from contextlib import redirect_stdout
from datetime import datetime
import io
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest

from contrib.cli import main as cli_main
from patchqueue import Policy, diagnose

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*$", re.M)
ANCHOR_TAG_RE = re.compile(r'<a\s+id="([^"]+)"\s*>', re.I)


def github_slug(heading):
    text = re.sub(r"`([^`]*)`", r"\1", heading)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\s-]", "", text)
    return re.sub(r"\s+", "-", text)


def strip_fenced_code(markdown):
    return re.sub(r"^```.*?^```", "", markdown, flags=re.M | re.S)


def anchors_for(path):
    raw = path.read_text(encoding="utf-8")
    prose = strip_fenced_code(raw)
    slugs = set(ANCHOR_TAG_RE.findall(prose))
    seen = {}
    for match in HEADING_RE.finditer(prose):
        base = github_slug(match.group(1))
        count = seen.get(base, 0)
        slugs.add(base if count == 0 else f"{base}-{count}")
        seen[base] = count + 1
    return slugs


class DocsAndExamplesTests(unittest.TestCase):
    def test_all_markdown_links_anchors_and_assets_resolve(self):
        md_files = [
            ROOT / "README.md",
            ROOT / "CONTRIBUTING.md",
            ROOT / "SECURITY.md",
            ROOT / "CHANGELOG.md",
            ROOT / "AGENTS.md",
            *sorted((ROOT / "docs").glob("*.md")),
        ]
        anchor_cache = {}
        for md_file in md_files:
            prose = strip_fenced_code(md_file.read_text(encoding="utf-8"))
            for raw_target in LINK_RE.findall(prose):
                target = raw_target.strip().split()[0]
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                rel_part, _, fragment = target.partition("#")
                resolved = (md_file.parent / rel_part).resolve() if rel_part else md_file.resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"{md_file.relative_to(ROOT)} references missing path {target!r}",
                )
                if resolved.suffix in {".webp", ".png", ".svg"}:
                    self.assertGreater(resolved.stat().st_size, 1024)
                if fragment and resolved.suffix == ".md":
                    if resolved not in anchor_cache:
                        anchor_cache[resolved] = anchors_for(resolved)
                    self.assertIn(
                        fragment,
                        anchor_cache[resolved],
                        f"{md_file.relative_to(ROOT)} references missing anchor #{fragment} in {resolved.relative_to(ROOT)}",
                    )

    def test_offline_parallax_walkthrough_has_no_external_cdns_and_all_local_assets_exist(self):
        self.assertTrue((ROOT / "docs" / ".nojekyll").is_file(), "docs/.nojekyll must exist for GitHub Pages")
        walkthrough = ROOT / "docs" / "walkthrough.html"
        index_page = ROOT / "docs" / "index.html"
        self.assertTrue(walkthrough.is_file(), "docs/walkthrough.html must exist")
        self.assertTrue(index_page.is_file(), "docs/index.html must exist")
        index_html = index_page.read_text(encoding="utf-8")
        walkthrough_html = walkthrough.read_text(encoding="utf-8")
        self.assertLess(len(walkthrough_html.splitlines()), 40, "docs/walkthrough.html should stay a compact redirect stub")
        self.assertIn('href="index.html"', walkthrough_html)
        self.assertIn('window.location.replace("index.html" + window.location.search + window.location.hash)', walkthrough_html)
        # Ensure zero external script, stylesheet, image, or font requests for offline air-gapped viewing.
        for page_name, html in (("docs/index.html", index_html), ("docs/walkthrough.html", walkthrough_html)):
            external_assets = re.findall(r'(?:src|href)\s*=\s*["\'](https?://[^"\']+)["\']', html, flags=re.I)
            self.assertEqual(external_assets, [], f"{page_name} must remain 100% offline, found: {external_assets}")
        for asset_rel in ("assets/site.css", "assets/site.js"):
            asset_path = (index_page.parent / asset_rel).resolve()
            self.assertTrue(asset_path.is_file(), f"Missing local asset {asset_rel}")
            self.assertGreater(asset_path.stat().st_size, 512)
        local_imgs = re.findall(r'<img[^>]+src=["\']([^"\']+)["\']', index_html, flags=re.I)
        self.assertGreaterEqual(len(local_imgs), 4)
        for img_rel in local_imgs:
            img_path = (index_page.parent / img_rel).resolve()
            self.assertTrue(img_path.is_file(), f"Missing walkthrough image {img_rel}")
            self.assertGreater(img_path.stat().st_size, 1024)

    def test_bundled_policy_routing_ecr_and_digest_map_examples_run_end_to_end(self):
        as_of_str = (EXAMPLES / "as-of.txt").read_text(encoding="utf-8").strip()
        as_of = datetime.fromisoformat(as_of_str)

        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            previous_cwd = Path.cwd()
            os.chdir(work)
            try:
                with redirect_stdout(io.StringIO()):
                    rc = cli_main([
                        "connect", "--source", "file", "--file", str(EXAMPLES / "inspector.json"),
                        "--workloads", str(EXAMPLES / "workloads.json"),
                        "--kev", str(EXAMPLES / "kev.json"),
                        "--epss", str(EXAMPLES / "epss.csv"),
                        "--policy", str(EXAMPLES / "setups" / "policy.json"),
                        "--destination", "none", "--save", "policy-example",
                    ])
                self.assertEqual(rc, 0)
                saved = json.loads((work / "private" / "policy-example.json").read_text(encoding="utf-8"))
                self.assertEqual(saved["policy"]["sla_days"], {"CRITICAL": 15, "HIGH": 30})
                self.assertEqual(saved["policy"]["top"], 5)
            finally:
                os.chdir(previous_cwd)

            routing_out = work / "routing.json"
            self.assertEqual(
                cli_main([
                    "route", "--findings", str(EXAMPLES / "inspector.json"),
                    "--workloads", str(EXAMPLES / "workloads.json"),
                    "--kev", str(EXAMPLES / "kev.json"),
                    "--as-of", as_of_str,
                    "--routing-policy", str(EXAMPLES / "setups" / "routing-policy.json"),
                    "--output", str(routing_out),
                ]),
                0,
            )
            routing_doc = json.loads(routing_out.read_text(encoding="utf-8"))
            self.assertEqual(routing_doc["schema"], "patch-raccoon/routing-preview/v1")
            statuses = {item["status"] for item in routing_doc["items"]}
            self.assertIn("resolved", statuses)
            self.assertIn("review_required", statuses)

            ecr_brief = work / "ecr-brief.txt"
            self.assertEqual(
                cli_main([
                    "rank", "--findings", str(EXAMPLES / "inspector.json"),
                    "--kev", str(EXAMPLES / "kev.json"),
                    "--as-of", as_of_str,
                    "--ecr-image-evidence", str(EXAMPLES / "review-demos" / "ecr-image-evidence.json"),
                    "--format", "brief", "--output", str(ecr_brief),
                ]),
                0,
            )
            self.assertIn("protected", ecr_brief.read_text(encoding="utf-8").lower())
            ecr_report = diagnose(
                EXAMPLES / "inspector.json",
                kev=EXAMPLES / "kev.json",
                ecr_image_evidence=EXAMPLES / "review-demos" / "ecr-image-evidence.json",
                policy=Policy(as_of),
            )
            diag, = ecr_report["ecr_image_evidence"]["diagnostics"]
            self.assertEqual(diag["code"], "known_exploited_on_protected_ecr_image")
            self.assertEqual(len(diag["findings"]), 2)

            dm_report = diagnose(
                EXAMPLES / "inspector.json",
                workloads=EXAMPLES / "review-demos" / "workloads-index.json",
                digest_map=EXAMPLES / "review-demos" / "digest-map.json",
                kev=EXAMPLES / "kev.json",
                policy=Policy(as_of),
            )
            top_action = dm_report["queue"][0]
            self.assertEqual(top_action["priority"], "P0_NOW")
            self.assertEqual(top_action["evidence"][0]["workload"], "web-prod-index")
            self.assertEqual(top_action["evidence"][0]["image_identity_basis"], "platform_child")


    def test_portal_snippets_and_contract_terms_match_engine(self):
        forbidden = (
            "CycloneDX",
            "installed_file",
            "dependency_manifest",
            "dependency_graph",
            "generic_binary",
            "P1_SOON",
            "patch-raccoon/queue/v3",
            'report["summary"]',
            "private/runs/",
        )
        for path in (
            ROOT / "README.md",
            ROOT / "contrib" / "cli.py",
            ROOT / "docs" / "index.html",
            ROOT / "docs" / "assets" / "site.js",
        ):
            text = path.read_text(encoding="utf-8")
            for term in forbidden:
                with self.subTest(path=str(path.relative_to(ROOT)), term=term):
                    self.assertNotIn(term, text)

        site_js = (ROOT / "docs" / "assets" / "site.js").read_text(encoding="utf-8")
        self.assertIn(";security_level_id=10021", site_js)
        self.assertIn("private/group-approval-weekly-review.json", site_js)
        self.assertIn("--approval weekly-review", site_js)
        self.assertIn('"../CONTRIBUTING.md"', site_js)
        self.assertIn('"../CHANGELOG.md"', site_js)

        contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        index_html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("## Decision matrix", contributing)
        self.assertIn("### Commit and update notes", contributing)
        self.assertIn("**Lazy CLI & API startup:**", changelog)
        self.assertIn('id="hub-panel-decisions"', index_html)
        self.assertIn("../CONTRIBUTING.md#decision-matrix", index_html)
        self.assertIn("../CHANGELOG.md", index_html)

        from contrib.gcp_occurrences import IMAGE as GCP_IMAGE_RE
        self.assertIn("convert gcp raw-gcp-occurrences.json", site_js)
        match = re.search(r"--image (us-docker\.pkg\.dev/[^ \n\"\\]+)", site_js)
        self.assertIsNotNone(match)
        self.assertIsNotNone(GCP_IMAGE_RE.fullmatch(match.group(1)))

        report = diagnose(str(EXAMPLES / "portable.json"))
        self.assertGreaterEqual(len(report["queue"]), 1)

        as_of = (EXAMPLES / "as-of.txt").read_text(encoding="utf-8").strip()
        with TemporaryDirectory() as tmp:
            brief = Path(tmp) / "sim-brief.txt"
            routing = Path(tmp) / "sim-routing.json"
            common = [
                "--findings", str(EXAMPLES / "inspector.json"),
                "--findings", str(EXAMPLES / "portable.json"),
                "--as-of", as_of,
                "--workloads", str(EXAMPLES / "workloads.json"),
                "--kev", str(EXAMPLES / "kev.json"),
                "--epss", str(EXAMPLES / "epss.csv"),
                "--ecr-image-evidence", str(EXAMPLES / "review-demos" / "ecr-image-evidence.json"),
            ]
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["rank", *common, "--format", "brief", "--output", str(brief)]), 0)
                self.assertEqual(
                    cli_main(["route", *common,
                              "--routing-policy", str(EXAMPLES / "setups" / "routing-policy.json"),
                              "--output", str(routing)]),
                    0,
                )
            self.assertTrue(brief.read_text(encoding="utf-8").strip())
            self.assertTrue(json.loads(routing.read_text(encoding="utf-8")))

    def test_tabpanel_stack_css_disables_hidden_pointer_events(self):
        css = (ROOT / "docs" / "assets" / "site.css").read_text(encoding="utf-8")
        active_block = re.search(
            r'\.tabpanel-stack\s*>\s*\[role="tabpanel"\]:not\(\[hidden\]\)\s*\{([^}]*)\}',
            css,
        )
        hidden_block = re.search(
            r'\.tabpanel-stack\s*>\s*\[role="tabpanel"\]\[hidden\]\s*\{([^}]*)\}',
            css,
        )
        self.assertIsNotNone(active_block)
        self.assertIsNotNone(hidden_block)
        self.assertRegex(active_block.group(1), r"position\s*:\s*relative")
        self.assertRegex(active_block.group(1), r"z-index\s*:\s*1")
        self.assertRegex(hidden_block.group(1), r"pointer-events\s*:\s*none")

    def test_portal_tabs_have_aria_controls_and_mobile_grid_constraints(self):
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        css = (ROOT / "docs" / "assets" / "site.css").read_text(encoding="utf-8")
        tabs = re.findall(r'<button\b[^>]*role="tab"[^>]*>', html)
        self.assertEqual(len(tabs), 7)
        panel_ids = set(re.findall(r'<div\b[^>]*id="([^"]+)"[^>]*role="tabpanel"', html))
        for tag in tabs:
            controls = re.search(r'aria-controls="([^"]+)"', tag)
            target = re.search(r'data-panel-target="([^"]+)"', tag)
            self.assertIsNotNone(controls, f"Missing aria-controls on {tag}")
            self.assertIsNotNone(target, f"Missing data-panel-target on {tag}")
            self.assertEqual(controls.group(1), target.group(1))
            self.assertIn(controls.group(1), panel_ids)
        for selector in (".tabpanel-stack", ".e2e-timeline"):
            block = re.search(rf"{re.escape(selector)}\s*\{{([^}}]*)\}}", css)
            self.assertIsNotNone(block, f"Missing CSS block for {selector}")
            self.assertRegex(block.group(1), r"grid-template-columns\s*:\s*minmax\(0,\s*1fr\)")

    def test_all_cli_commands_and_streamlined_portal_setup_stay_in_sync(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        index_html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        site_js = (ROOT / "docs" / "assets" / "site.js").read_text(encoding="utf-8")

        from contrib import cli as cli_mod
        from patchqueue.inputs import canonical_sha256

        readme_block = re.search(r"## CLI at a glance\s+```text\s*(.*?)```", readme, flags=re.S)
        self.assertIsNotNone(readme_block, "Missing 'CLI at a glance' code block in README.md")
        cli_glance = "\n".join(line.split("#", 1)[0] for line in readme_block.group(1).splitlines())

        top_commands = tuple(dict.fromkeys([
            "demo", "local", "rank", "connect", "run", "observe", "route", "aws",
            *cli_mod.COMMANDS.keys(),
            *cli_mod.GROUPS.keys(),
        ]))
        for cmd in top_commands:
            with self.subTest(command=cmd):
                self.assertIn(cmd, cli_mod.HELP)
                self.assertRegex(cli_glance, rf"\b{re.escape(cmd)}\b")
                self.assertRegex(index_html, rf'class="cli-cmd-name">patch-raccoon\s+(?:[^<]*\b)?{re.escape(cmd)}\b')

        cli_cards = re.findall(r'<article\b[^>]*class="cli-card"[^>]*>', index_html)
        expected_cards = (
            len(top_commands)
            + 1  # --version
            - 1  # aws / collect [tags] share one card
            - len(cli_mod.GROUPS)
            + sum(len(v) if name == "convert" else 1 for name, v in cli_mod.GROUPS.items())
        )
        self.assertEqual(len(cli_cards), expected_cards)
        self.assertIn(f"{expected_cards} of {expected_cards} commands", index_html)
        self.assertIn(f"{expected_cards} Commands · 10 Formats", index_html)
        self.assertIn(f"{expected_cards} CLI subcommands", site_js)

        import patchqueue
        major, minor, _ = patchqueue.__version__.split(".")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"## {patchqueue.__version__}", changelog)
        self.assertIn(f"v{major}.{minor} · 0 deps", index_html)

        self.assertIn("--observation-history FILE --observation-scope SCOPE", site_js)
        self.assertIn('const prepareFlags = dst === "github"', site_js)
        self.assertEqual(site_js.count("--allow-route-labels"), 2)  # github branch + DOC_GUIDES note
        for token in (
            "--init-routing team-pilot-routing",
            "--save team-pilot-preview",
            "--routing-policy private/team-pilot-routing.json",
            "docs/collection.md",
            "--discover",
            "--all-issues",
            "--allow-route-labels",
            "--allow-route-assignees",
            "--discover-project-id",
            "PATCH_RACCOON_GITLAB_TOKEN_DIR/gitlab.com.token",
        ):
            with self.subTest(token=token):
                self.assertIn(token, site_js)

        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            previous_cwd = Path.cwd()
            os.chdir(work)
            try:
                connect_out = io.StringIO()
                with redirect_stdout(connect_out):
                    rc = cli_main([
                        "connect", "--source", "file", "--file", str(EXAMPLES / "portable.json"),
                        "--workloads", str(EXAMPLES / "workloads.json"),
                        "--init-routing", "team-pilot-routing",
                        "--target", "github:sample-org/security-review",
                        "--save", "team-pilot",
                    ])
                self.assertEqual(rc, 0)
                policy_path = work / "private" / "team-pilot-routing.json"
                policy = json.loads(policy_path.read_text(encoding="utf-8"))
                for rule in policy["rules"]:
                    rule["owner"] = "shop"
                policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")

                plan_out = io.StringIO()
                with redirect_stdout(plan_out):
                    rc = cli_main([
                        "plan", "team-pilot",
                        "--only", "github:sample-org/security-review",
                        "--minimum-priority", "P2",
                        "--cap", "10",
                        "--out", "weekly-review",
                    ])
                self.assertEqual(rc, 0)
                plan_path = work / "private" / "ticket-review-weekly-review.json"
                self.assertTrue(plan_path.is_file())
                plan_doc = json.loads(plan_path.read_text(encoding="utf-8"))
                expected_sha = canonical_sha256(plan_doc)
                self.assertIn(f"Plan SHA-256: {expected_sha}.", plan_out.getvalue())
                self.assertEqual(plan_doc["destination"]["repo"], "sample-org/security-review")
                self.assertTrue(plan_doc["issues"] or plan_doc["held_actions"])
            finally:
                os.chdir(previous_cwd)


if __name__ == "__main__":
    unittest.main()
