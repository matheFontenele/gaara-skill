import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "scripts" / "deps_audit.py"
VALIDATE = ROOT / "scripts" / "validate_report.py"


class NpmManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.report_path = self.root / "report.json"

    def tearDown(self):
        self.temp.cleanup()

    def write_package(self, deps=None, dev=None):
        data = {"dependencies": deps or {}, "devDependencies": dev or {}}
        (self.root / "package.json").write_text(json.dumps(data), encoding="utf-8")

    def run_audit(self):
        result = subprocess.run(
            [sys.executable, str(AUDIT), str(self.root), "--format", "json",
             "--output", str(self.report_path)], capture_output=True, text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(self.report_path.read_text(encoding="utf-8"))

    def validate(self):
        result = subprocess.run([sys.executable, str(VALIDATE), str(self.report_path)],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_ranges_without_lockfile_are_reported_and_validate(self):
        self.write_package({"one": "^1", "two": "~2", "three": "*"}, {"tool": "^3"})
        report = self.run_audit()
        coverage = report["summary"]["coverage"]
        self.assertEqual(coverage["dependencies"], 0)
        self.assertEqual(coverage["dependencies_unpinned"], 4)
        matches = [f for f in report["findings"] if f["category"] == "supply-chain/unpinned-dependency"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["title"], "4 dependency(ies) without a resolved version")
        self.assertTrue(any("no lockfile covers 4 declared range(s)" in line
                            for line in coverage["not_evaluated"]))
        self.validate()

    def test_lockfile_resolved_entries_are_not_unpinned(self):
        self.write_package({"one": "^1", "two": "~2", "three": "*"})
        lock = {"name": "fixture", "lockfileVersion": 3, "packages": {
            "": {"name": "fixture", "version": "1.0.0"},
            "node_modules/one": {"version": "1.2.0"},
            "node_modules/two": {"version": "2.3.0"},
        }}
        (self.root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        report = self.run_audit()
        coverage = report["summary"]["coverage"]
        self.assertEqual(coverage["dependencies"], 2)
        self.assertEqual(coverage["dependencies_unpinned"], 1)
        self.assertFalse(any(f["category"] == "supply-chain/unpinned-dependency"
                             and f["title"].startswith("2 dependency")
                             for f in report["findings"]))

    def test_local_references_and_non_string_values_are_skipped(self):
        self.write_package({"workspace": "workspace:*", "file": "file:../lib",
                            "link": "link:../lib", "portal": "portal:../lib",
                            "invalid": 5})
        report = self.run_audit()
        coverage = report["summary"]["coverage"]
        self.assertEqual(coverage["dependencies_unpinned"], 0)
        self.assertFalse(any(f["category"] == "supply-chain/unpinned-dependency"
                             for f in report["findings"]))

    def test_malformed_manifest_is_a_failed_manifest(self):
        (self.root / "package.json").write_text("{broken", encoding="utf-8")
        report = self.run_audit()
        self.assertEqual(report["summary"]["coverage"]["manifests_failed"], 1)
        self.assertTrue(any(f["category"] == "supply-chain/inventory-gap"
                            for f in report["findings"]))
        self.validate()

    def test_pyproject_is_reported_as_unread_but_not_a_read_manifest(self):
        (self.root / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
        self.write_package({"one": "^1"})
        report = self.run_audit()
        coverage = report["summary"]["coverage"]
        self.assertEqual(coverage["manifests_found"], 1)
        self.assertTrue(any("pyproject.toml (1)" in line for line in coverage["not_evaluated"]))
        self.assertFalse(any(f["category"] == "supply-chain/inventory-gap"
                             for f in report["findings"]))
        self.validate()

    def test_only_pyproject_does_not_claim_no_manifest_was_found(self):
        (self.root / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
        report = self.run_audit()
        coverage = report["summary"]["coverage"]
        self.assertEqual(coverage["manifests_found"], 0)
        self.assertTrue(any("pyproject.toml (1)" in line for line in coverage["not_evaluated"]))
        self.assertFalse(any(f["category"] == "supply-chain/inventory-gap"
                             for f in report["findings"]))
        self.validate()

    def test_npm_workspace_range_resolved_by_root_lockfile(self):
        (self.root / "package.json").write_text(
            json.dumps({"name": "root", "private": True,
                        "workspaces": ["packages/*"]}), encoding="utf-8")
        member = self.root / "packages" / "app"
        member.mkdir(parents=True)
        (member / "package.json").write_text(
            json.dumps({"name": "app", "dependencies": {"left-pad": "^1.3.0"}}),
            encoding="utf-8")
        lock = {"name": "root", "lockfileVersion": 3, "packages": {
            "": {"name": "root", "workspaces": ["packages/*"]},
            "packages/app": {"name": "app", "dependencies": {"left-pad": "^1.3.0"}},
            "node_modules/left-pad": {"version": "1.3.0"},
        }}
        (self.root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        report = self.run_audit()
        coverage = report["summary"]["coverage"]
        self.assertEqual(coverage["dependencies"], 1)
        self.assertEqual(coverage["dependencies_unpinned"], 0)
        self.assertEqual(coverage["dependencies_resolved_by_workspace_lock"], 1)
        self.assertFalse(any(f["category"] == "supply-chain/unpinned-dependency"
                             for f in report["findings"]))
        self.validate()

    def test_npm_workspace_range_missing_from_lockfile_stays_unpinned(self):
        (self.root / "package.json").write_text(
            json.dumps({"name": "root", "private": True,
                        "workspaces": ["packages/*"]}), encoding="utf-8")
        member = self.root / "packages" / "app"
        member.mkdir(parents=True)
        (member / "package.json").write_text(
            json.dumps({"name": "app", "dependencies": {"left-pad": "^1.3.0"}}),
            encoding="utf-8")
        lock = {"name": "root", "lockfileVersion": 3, "packages": {
            "": {"name": "root", "workspaces": ["packages/*"]},
            "packages/app": {"name": "app"},
        }}
        (self.root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        report = self.run_audit()
        coverage = report["summary"]["coverage"]
        self.assertEqual(coverage["dependencies"], 0)
        self.assertEqual(coverage["dependencies_unpinned"], 1)
        self.assertEqual(coverage["dependencies_resolved_by_workspace_lock"], 0)
        self.assertTrue(any(f["category"] == "supply-chain/unpinned-dependency"
                            for f in report["findings"]))
        self.validate()

    def test_workspace_directory_outside_declared_globs_is_not_resolved(self):
        (self.root / "package.json").write_text(
            json.dumps({"name": "root", "private": True,
                        "workspaces": ["packages/*"]}), encoding="utf-8")
        other = self.root / "apps" / "unrelated"
        other.mkdir(parents=True)
        (other / "package.json").write_text(
            json.dumps({"name": "unrelated", "dependencies": {"left-pad": "^1.3.0"}}),
            encoding="utf-8")
        lock = {"name": "root", "lockfileVersion": 3, "packages": {
            "": {"name": "root", "workspaces": ["packages/*"]},
            "apps/unrelated": {"name": "unrelated"},
            "node_modules/left-pad": {"version": "1.3.0"},
        }}
        (self.root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        report = self.run_audit()
        coverage = report["summary"]["coverage"]
        self.assertEqual(coverage["dependencies_unpinned"], 1)
        self.assertEqual(coverage["dependencies_resolved_by_workspace_lock"], 0)
        self.validate()


if __name__ == "__main__":
    unittest.main()
