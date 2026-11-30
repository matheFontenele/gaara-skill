import argparse
import json
import tempfile
import unittest
from pathlib import Path
import sys
import subprocess

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import runtime_check as rc
import validate_report
import assessment_report

CVE = ROOT / "tests/fixtures/cve-2026-115560.json"
RELEASES = ROOT / "tests/fixtures/php-releases.json"


class RuntimeCheckTests(unittest.TestCase):
    def fixture(self, docker=None, composer=None, workflow=None, php_version=None, tools=None):
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name)
        if docker is not None: (root / "Dockerfile").write_text(f"FROM php:{docker}-fpm\n")
        if composer is not None: (root / "composer.json").write_text(json.dumps(composer))
        if workflow is not None:
            d = root / ".github/workflows"; d.mkdir(parents=True)
            (d / "ci.yml").write_text(f"php-version: {workflow}\n")
        if php_version is not None: (root / ".php-version").write_text(php_version + "\n")
        if tools is not None: (root / ".tool-versions").write_text("php " + tools + "\n")
        return temp, root

    def result(self, root, cve=True, releases=False, observed=None):
        args = argparse.Namespace(paths=[str(root)], max_files=5000, releases_file=str(RELEASES) if releases else None,
                                  online=False, cve=[], cve_file=str(CVE) if cve else None,
                                  observed_php=observed)
        return rc.run(args)

    def test_01_pinned_docker(self):
        t, p = self.fixture("8.2.35"); self.addCleanup(t.cleanup)
        d = rc.scan([str(p)], 50)[0]; self.assertEqual((d["version"], d["pinned"], d["scope"], d["confidence"]), ("8.2.35", True, "deploy", "high"))

    def test_02_minor_docker(self):
        t, p = self.fixture("8.2"); self.addCleanup(t.cleanup)
        d = rc.scan([str(p)], 50)[0]; self.assertEqual((d["pinned"], d["confidence"]), (False, "medium"))

    def test_03_composer_range_no_patch_state(self):
        t, p = self.fixture(composer={"require": {"php": "^8.1"}}); self.addCleanup(t.cleanup)
        d = rc.scan([str(p)], 50)[0]; self.assertEqual((d["scope"], d["confidence"]), ("constraint", "low"))
        self.assertFalse(self.result(p, releases=True)["findings"])

    def test_04_platform_php(self):
        t, p = self.fixture(composer={"config": {"platform": {"php": "8.1.2"}}}); self.addCleanup(t.cleanup)
        d = rc.scan([str(p)], 50)[0]; self.assertEqual((d["version"], d["scope"], d["confidence"]), ("8.1.2", "deploy", "medium"))

    def test_05_version_files(self):
        t, p = self.fixture(php_version="8.2.1", tools="8.3.1"); self.addCleanup(t.cleanup)
        self.assertEqual({d["source"] for d in rc.scan([str(p)], 50)}, {".php-version", ".tool-versions"})

    def test_06_empty_declared_runtime(self):
        t, p = self.fixture(); self.addCleanup(t.cleanup)
        self.assertEqual(self.result(p, False)["summary"]["not_evaluated"][0], rc.NO_DECLARATION)

    def test_07_affected_vulnerability(self):
        t, p = self.fixture("8.4.27"); self.addCleanup(t.cleanup)
        r = self.result(p); f = r["findings"][0]
        self.assertEqual((f["category"], f["severity"]), ("cve/exposure", "critical"))
        self.assertTrue(f["evidence"][0]["url"] and f["evidence"][0]["retrieved_at"])
        self.assertIn("8.4.28", f["observations"]["fixed"])

    def test_08_not_affected_vulnerability(self):
        t, p = self.fixture("8.1.9"); self.addCleanup(t.cleanup)
        r = self.result(p); self.assertFalse(r["findings"]); self.assertEqual(r["summary"]["checks"][0]["verdict"], "not affected")

    def test_09_range_unknown(self):
        t, p = self.fixture(composer={"require": {"php": "^8.1"}}); self.addCleanup(t.cleanup)
        r = self.result(p); check = r["summary"]["checks"][0]
        self.assertEqual(check["verdict"], "unknown"); self.assertIn("range", check["reason"])

    def test_10_ci_does_not_vote(self):
        t, p = self.fixture("8.4.27", workflow="['8.2', '8.3']"); self.addCleanup(t.cleanup)
        r = self.result(p); check = r["summary"]["checks"][0]
        self.assertEqual(check["verdict"], "affected"); self.assertIn("at least one deploy", check["reason"])
        self.assertIn("CI workflow versions are informational and did not decide the CVE verdict", r["summary"]["not_evaluated"])

    def test_11_minor_affected_series_unknown(self):
        t, p = self.fixture("8.4"); self.addCleanup(t.cleanup)
        check = self.result(p)["summary"]["checks"][0]
        self.assertEqual(check["verdict"], "unknown"); self.assertIn("loaded patch level decides", check["reason"])

    def test_12_release_states(self):
        for v, expected in (("8.2.35", "medium"), ("8.2.36", None), ("8.2", "low")):
            t, p = self.fixture(v); self.addCleanup(t.cleanup)
            r = self.result(p, False, True)
            if expected is None: self.assertFalse(r["findings"]); self.assertEqual(r["summary"]["checks"][0]["verdict"], "up to date")
            else: self.assertEqual(r["findings"][0]["severity"], expected)

    def test_13_non_php_record(self):
        t, p = self.fixture("8.4.27"); self.addCleanup(t.cleanup)
        record = json.loads(CVE.read_text()); record[0]["containers"]["cna"]["affected"][0].update(vendor="Other", product="Other")
        temp = Path(t.name) / "other.json"; temp.write_text(json.dumps(record))
        args = argparse.Namespace(paths=[str(p)], max_files=5000, releases_file=None, online=False, cve=[], cve_file=str(temp))
        r = rc.run(args); self.assertFalse(r["findings"]); self.assertEqual(r["summary"]["checks"][0]["verdict"], "not applicable")

    def test_14_validate_and_markdown(self):
        t, p = self.fixture("8.4.27"); self.addCleanup(t.cleanup)
        r = self.result(p)
        self.assertEqual(validate_report.validate_report(r)[0], [])
        md = rc.render_markdown(r); self.assertIn("## CVE checks", md); self.assertIn("## Not assessed", md)

    def test_15_coverage_mirrors_not_evaluated(self):
        t, p = self.fixture("8.4.27"); self.addCleanup(t.cleanup)
        r = self.result(p)
        self.assertEqual(r["summary"]["coverage"]["not_evaluated"], r["summary"]["not_evaluated"])
        self.assertGreater(r["summary"]["coverage"]["files_visited"], 0)

    def test_16_file_limit_is_reported(self):
        t, p = self.fixture("8.4.27"); self.addCleanup(t.cleanup)
        for n in range(5): (p / f"other-{n}.txt").write_text("data")
        args = argparse.Namespace(paths=[str(p)], max_files=1, releases_file=None, online=False, cve=[], cve_file=None)
        r = rc.run(args)
        self.assertTrue(r["scan"]["limits"]["truncated"])
        self.assertTrue(any("the file limit (1) was reached" in x for x in r["summary"]["not_evaluated"]))

    def test_16b_dangling_symlink_does_not_abort_the_scan(self):
        # Laravel's public/storage is a symlink that dangles until storage:link
        # runs, so it is present in most fresh checkouts. It cannot declare a
        # version, and one broken link must not turn the whole scan into an error.
        t, p = self.fixture("8.4.27"); self.addCleanup(t.cleanup)
        (p / "public").mkdir()
        (p / "public/storage").symlink_to("../storage/app/public")
        declared = rc.scan([str(p)], 50)
        self.assertEqual([d["version"] for d in declared], ["8.4.27"])

    def test_17_affected_evidence_uses_affected_declaration(self):
        # 8.5.13 is the fixed version: it is a real declaration that is *not*
        # affected, so the finding must cite the 8.4.27 Dockerfile and nothing
        # else. A second affected version would prove nothing.
        t, p = self.fixture("8.4.27", php_version="8.5.13"); self.addCleanup(t.cleanup)
        r = self.result(p)
        self.assertEqual(r["summary"]["checks"][0]["verdict"], "affected")
        evidence = next(e for e in r["findings"][0]["evidence"] if e["source_type"] == "code")
        self.assertEqual(evidence["locator"], "Dockerfile:1")
        self.assertIn("8.4.27", evidence["excerpt"])

    def test_18_assessment_preserves_runtime_gaps(self):
        t, p = self.fixture("8.4.27"); self.addCleanup(t.cleanup)
        report = self.result(p)
        label, loaded = "runtime", report
        assessment = assessment_report.build_assessment([(label, loaded)])
        summary = assessment["reports"][0]
        self.assertEqual(summary["not_evaluated"], report["summary"]["not_evaluated"][:8])
        self.assertIn("runtime:", assessment["not_evaluated"][0])
        self.assertIn("1 declared PHP version(s)", assessment_report._developer_tool_detail(summary))

    def test_19_markdown_series_check_delivers_latest(self):
        t, p = self.fixture("8.2.36"); self.addCleanup(t.cleanup)
        r = self.result(p, cve=False, releases=True)
        md = rc.render_markdown(r)
        self.assertIn("## Series checks", md)
        self.assertIn("8.2.36", md)

    def test_22_end_of_life_latest_release(self):
        t, p = self.fixture("5.6.40"); self.addCleanup(t.cleanup)
        r = self.result(p, cve=False, releases=True)
        self.assertEqual(len(r["findings"]), 1)
        finding = r["findings"][0]
        self.assertEqual((finding["category"], finding["severity"], finding["recommendation"]["action"]), ("legacy/eol-runtime", "high", "migrate"))
        self.assertIs(finding["recommendation"]["requires_approval"], True)
        self.assertFalse(any(f["category"] == "cve/patch-state" for f in r["findings"]))
        self.assertIn("end of life", rc.render_markdown(r))

    def test_23_end_of_life_older_release_suppresses_patch_lag(self):
        t, p = self.fixture("5.6.30"); self.addCleanup(t.cleanup)
        r = self.result(p, cve=False, releases=True)
        self.assertEqual([f["category"] for f in r["findings"]], ["legacy/eol-runtime"])

    def test_24_unknown_support_state_is_not_called_eol(self):
        t, p = self.fixture("8.2.36"); self.addCleanup(t.cleanup)
        r = self.result(p, cve=False, releases=True)
        self.assertFalse(any(f["category"] == "legacy/eol-runtime" for f in r["findings"]))
        self.assertIn("the support state of PHP 8.2 was not in the source used (--releases-file without supported_versions)", r["summary"]["not_evaluated"])

    def test_25_not_affected_cve_on_eol_series_has_caveat(self):
        t, p = self.fixture("5.6.40"); self.addCleanup(t.cleanup)
        r = self.result(p, cve=True, releases=True)
        check = next(c for c in r["summary"]["checks"] if c.get("cve"))
        self.assertEqual(check["verdict"], "not affected")
        self.assertTrue(check["reason"].endswith("; the series is end of life and receives no security fixes (last release 5.6.40, 10 Jan 2019)"))

    def test_26_eol_finding_combines_declaration_evidence(self):
        t, p = self.fixture("5.6.40", php_version="5.6.40"); self.addCleanup(t.cleanup)
        r = self.result(p, cve=False, releases=True)
        findings = [f for f in r["findings"] if f["category"] == "legacy/eol-runtime"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(sum(e["source_type"] == "code" for e in findings[0]["evidence"]), 2)

    def test_27_not_affected_without_release_index_has_caveat(self):
        """`not affected` answers one record; without --online we cannot say more."""
        t, p = self.fixture("8.4.28"); self.addCleanup(t.cleanup)
        check = next(c for c in self.result(p)["summary"]["checks"] if c.get("cve"))
        self.assertEqual(check["verdict"], "not affected")
        self.assertTrue(check["reason"].endswith("; the support state of this series was not checked (use --online)"))

    def test_28_unpinned_runtime_is_unverified(self):
        t, p = self.fixture("8.5"); self.addCleanup(t.cleanup)
        r = self.result(p, cve=False, releases=True)
        findings = [f for f in r["findings"] if f["category"] == "cve/patch-state"]
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f["severity"], f["confidence"]), ("low", "medium"))
        self.assertEqual(f["recommendation"]["action"], "investigate")
        self.assertIs(f["recommendation"]["requires_approval"], False)
        self.assertEqual(f["observations"]["classification"], "runtime_version_unverified")
        check = next(c for c in r["summary"]["checks"] if c.get("series") == "8.5")
        self.assertEqual(check["verdict"], "runtime_version_unverified")
        self.assertNotIn("vulnerable", f["title"] + f["impact"])
        self.assertNotIn("attacker", f["title"] + f["impact"])
        self.assertEqual(validate_report.validate_report(r)[0], [])

    def test_29_platform_hint_is_flagged(self):
        t, p = self.fixture(composer={"config": {"platform": {"php": "8.5"}}}); self.addCleanup(t.cleanup)
        self.assertEqual(rc.scan([str(p)], 50)[0]["confidence"], "medium")
        r = self.result(p, cve=False, releases=True)
        f = next(f for f in r["findings"] if f["category"] == "cve/patch-state")
        self.assertIn("resolution hint", f["false_positive_notes"])
        self.assertIn("does not assert", f["impact"])

    def test_20_same_version_in_two_files_is_one_finding(self):
        t, p = self.fixture("8.4.27", composer={"require": {"php": "^8.1"},
                                               "config": {"platform": {"php": "8.4.27"}}})
        self.addCleanup(t.cleanup)
        r = self.result(p, cve=False, releases=True)
        patch = [f for f in r["findings"] if f["category"] == "cve/patch-state"]
        self.assertEqual(len(patch), 1)
        locators = [e["locator"] for e in patch[0]["evidence"] if e["source_type"] == "code"]
        self.assertEqual(sorted(locators), ["Dockerfile:1", "composer.json:1"])
        self.assertEqual(sum("series" in c for c in r["summary"]["checks"]), 1)

    def test_21_headings_are_not_swallowed_by_a_table(self):
        """A row directly followed by `##` stays inside the table for CommonMark.

        The "not assessed" section is the part of the report the reader must
        read; it cannot depend on a renderer's leniency.
        """
        t, p = self.fixture("8.4.27"); self.addCleanup(t.cleanup)
        md = rc.render_markdown(self.result(p))
        self.assertIn("\n\n## Series checks\n", md)
        self.assertIn("\n\n## CVE checks\n", md)
        self.assertIn("\n\n## Not assessed\n", md)

    def test_30_runtime_manifest_only_is_unverified(self):
        t, p = self.fixture(composer={"require": {"php": "^8.4"}}); self.addCleanup(t.cleanup)
        runtime = self.result(p, False)["summary"]["runtime"]
        self.assertEqual([d["version"] for d in runtime["declared_runtime"]], ["^8.4"])
        self.assertEqual(runtime["composer_platform_runtime"], [])
        self.assertEqual(runtime["image_runtime"], [])
        self.assertEqual(runtime["runtime_verification_status"], "unverified")

    def test_31_composer_platform_is_a_separate_field(self):
        t, p = self.fixture(composer={"config": {"platform": {"php": "8.4"}}}); self.addCleanup(t.cleanup)
        runtime = self.result(p, False)["summary"]["runtime"]
        self.assertEqual([d["version"] for d in runtime["composer_platform_runtime"]], ["8.4"])
        self.assertEqual(runtime["declared_runtime"], [])

    def test_32_floating_image_tag_has_a_series_but_is_not_pinned(self):
        t, p = self.fixture(); self.addCleanup(t.cleanup)
        (p / "Dockerfile").write_text("FROM php:8-apache\n")
        runtime = self.result(p, False)["summary"]["runtime"]
        image = runtime["image_runtime"][0]
        self.assertEqual((image["version"], image["pinned"], image["pinned_by"]), ("8", False, "tag"))
        self.assertEqual(runtime["runtime_verification_status"], "unverified")

    def test_33_digest_pins_the_image(self):
        t, p = self.fixture(); self.addCleanup(t.cleanup)
        (p / "Dockerfile").write_text("FROM php:8.3.14@sha256:abc123\n")
        image = self.result(p, False)["summary"]["runtime"]["image_runtime"][0]
        self.assertEqual((image["version"], image["pinned"], image["pinned_by"]), ("8.3.14", True, "digest"))
        self.assertEqual(image["digest"], "sha256:abc123")

    def test_34_digest_without_a_tag_does_not_claim_a_version(self):
        t, p = self.fixture(); self.addCleanup(t.cleanup)
        (p / "Dockerfile").write_text("FROM php@sha256:abc123\n")
        image = self.result(p, False)["summary"]["runtime"]["image_runtime"][0]
        self.assertIsNone(image["version"])
        self.assertTrue(image["pinned"])

    def test_35_observed_runtime_consistent_with_the_image(self):
        t, p = self.fixture("8.3"); self.addCleanup(t.cleanup)
        runtime = self.result(p, False, observed="8.3.14")["summary"]["runtime"]
        self.assertEqual(runtime["runtime_verification_status"], "verified")
        self.assertEqual(runtime["observed_runtime"]["provenance"], "operator-supplied")

    def test_36_observed_runtime_contradicts_the_image(self):
        t, p = self.fixture("8.2"); self.addCleanup(t.cleanup)
        runtime = self.result(p, False, observed="7.4.33")["summary"]["runtime"]
        self.assertEqual(runtime["runtime_verification_status"], "unverified")
        self.assertIn("differs", runtime["verification_note"])

    def test_37_no_declaration_and_no_observation_is_not_running(self):
        t, p = self.fixture(); self.addCleanup(t.cleanup)
        self.assertEqual(self.result(p, False)["summary"]["runtime"]["runtime_verification_status"],
                         "not_running")

    def test_38_runtime_report_validates(self):
        t, p = self.fixture("8.3"); self.addCleanup(t.cleanup)
        payload = self.result(p, False, observed="8.3.14")
        errors, warnings = validate_report.validate_report(payload)
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])


if __name__ == "__main__": unittest.main()
