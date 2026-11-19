import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("deps_audit", ROOT / "scripts" / "deps_audit.py")
deps = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = deps
SPEC.loader.exec_module(deps)


class MergeAndListingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.pkg = deps.Package("go", "example.com/mod", "1.0.2", "go.mod")

    def tearDown(self):
        self.temp.cleanup()

    def hit(self, osv, cve="CVE-2025-68664", fixed=None, score=5.0):
        return deps.Hit(self.pkg, osv, cve, "Example advisory", fixed,
                        cvss_score=score, cvss_source="OSV/CVSS")

    def result(self, hits, cap=100):
        return deps.build_result(
            inventory=deps.Inventory(packages=[self.pkg], manifests=[deps.Manifest("go.mod", "go.mod", True, 1)]),
            hits=hits, sources=[deps.SourceMeta("OSV.dev", deps.OSV_BATCH_URL, "2026-01-01T00:00:00Z")],
            root=self.root, paths=[], limits={}, now=datetime.now(timezone.utc), host="test",
            scan_id="test", queried=1, skipped_ecosystems=[], not_evaluated=[],
            internet_exposed=False, epss_threshold=.1, max_findings=cap, online=True)

    def test_cve_records_merge_ids_fixed_and_severity(self):
        report = self.result([self.hit("GHSA-a", fixed="1.0.7", score=6),
                              self.hit("PYSEC-a", fixed="0.3.80", score=9)])
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["observations"]["advisory_ids"], ["GHSA-a", "PYSEC-a"])
        self.assertEqual(finding["observations"]["fixed_versions"], "1.0.7")
        self.assertEqual(finding["severity"], "critical")

    def test_stable_release_beats_prerelease(self):
        report = self.result([self.hit("PYSEC-a", fixed="1.0.10rc1"),
                              self.hit("GHSA-a", fixed="1.0.10")])
        self.assertEqual(report["findings"][0]["observations"]["fixed_versions"], "1.0.10")

    def test_no_cve_different_ids_stay_distinct_and_no_fix_has_no_command(self):
        report = self.result([self.hit("OSV-a", None, None), self.hit("OSV-b", None, None)])
        self.assertEqual(len(report["findings"]), 2)
        rec = report["findings"][0]["recommendation"]
        self.assertEqual(rec["action"], "investigate")
        self.assertNotIn("command", rec)
        self.assertNotIn("@", rec["target"])

    def test_listing_counts_all_and_capped_json_validates(self):
        report = self.result([self.hit(f"OSV-{n}", f"CVE-2025-{1000+n}", "1.1.0", 5) for n in range(3)], cap=1)
        listing = report["summary"]["listing"]
        self.assertEqual(listing, {"total": 3, "shown": 1, "truncated": True})
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(sum(report["summary"]["counts"].values()), 3)
        self.assertTrue(any("1 of 3" in line for line in report["summary"]["not_observed"]))
        path = self.root / "report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        import subprocess
        result = subprocess.run([sys.executable, str(ROOT / "scripts/validate_report.py"), str(path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_assessment_keeps_dependency_chain_and_mentions_truncation(self):
        spec = importlib.util.spec_from_file_location("assessment_report", ROOT / "scripts/assessment_report.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        report = {"tool": "deps_audit", "coverage": {"dependencies": 150,
                   "dependencies_unpinned": 9}, "summary": {}}
        detail = module._developer_tool_detail(report)
        self.assertIn("150 dependencies", detail)
        self.assertNotIn("0 resolved dependencies", detail)
        report["summary"]["listing"] = {"shown": 2, "total": 8, "truncated": True}
        self.assertIn("showing 2 of 8", module._developer_tool_detail(report))


if __name__ == "__main__":
    unittest.main()
