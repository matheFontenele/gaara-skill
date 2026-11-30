"""Tests for finding classification: what a finding claims, not how bad it is."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import finding_classify as fc  # noqa: E402


def item(**overrides):
    base = {
        "title": "A finding",
        "category": "code/rce",
        "severity": "critical",
        "confidence": "medium",
        "origin": "script",
        "evidence": [{"source": "app.php", "locator": "line 1", "source_type": "code"}],
        "observations": {},
    }
    base.update(overrides)
    return base


class ClassifyTests(unittest.TestCase):
    def test_taint_flow_is_potential_not_a_demonstrated_exploit(self) -> None:
        result = fc.classify(item(observations={"sink": "exec"}))
        self.assertEqual(result["finding_type"], "potential_vulnerability")
        self.assertEqual(result["validation_status"], "evidence_backed")
        self.assertEqual(result["environment_scope"], "repository")

    def test_hibp_lookup_is_informational(self) -> None:
        result = fc.classify(item(category="posture/secrets", confidence="high",
                                  title="Fast hash used in a password lookup: sha1 (HIBP k-anonymity)",
                                  observations={"algorithm": "sha1"}))
        self.assertEqual(result["finding_type"], "informational")

    def test_weak_password_hash_is_potential(self) -> None:
        result = fc.classify(item(category="posture/secrets", confidence="high",
                                  title="Fast hash used on a password: md5",
                                  observations={"algorithm": "md5"}))
        self.assertEqual(result["finding_type"], "potential_vulnerability")

    def test_default_credential_is_its_own_type(self) -> None:
        result = fc.classify(item(category="posture/secrets", severity="low",
                                  observations={"credential_type": "default_credential"}))
        self.assertEqual(result["finding_type"], "default_credential")
        self.assertEqual(result["validation_status"], "evidence_backed")

    def test_literal_credential_is_a_credential_finding(self) -> None:
        result = fc.classify(item(category="posture/secrets", confidence="high",
                                  observations={"name": "DB_PASSWORD"}))
        self.assertEqual(result["finding_type"], "credential_finding")

    def test_unpinned_dependency_is_a_coverage_gap(self) -> None:
        result = fc.classify(item(category="supply-chain/unpinned-dependency",
                                  severity="medium", confidence="high"))
        self.assertEqual(result["finding_type"], "coverage_gap")
        self.assertEqual(result["validation_status"], "unvalidated")

    def test_dependency_advisory_is_a_vulnerability_in_the_repository(self) -> None:
        result = fc.classify(item(category="cve/cve-2026-0001", confidence="high",
                                  observations={"package": "one", "installed": "1.0.0"}))
        self.assertEqual(result["finding_type"], "vulnerability_finding")
        self.assertEqual(result["environment_scope"], "repository")

    def test_advisory_without_reachability_is_potential(self) -> None:
        result = fc.classify(item(category="cve/CVE-2026-123007", confidence="medium",
                                  observations={"verdict": "reach"}))
        self.assertEqual(result["finding_type"], "potential_vulnerability")
        self.assertEqual(result["environment_scope"], "deployed_host")

    def test_advisory_with_the_condition_not_met_is_constrained(self) -> None:
        result = fc.classify(item(category="cve/CVE-2026-123007", confidence="high",
                                  observations={"verdict": "disabled"}))
        self.assertEqual(result["finding_type"], "vulnerability_finding")
        self.assertEqual(result["exploitability"], "constrained")

    def test_inferred_reasoning_is_never_confirmed(self) -> None:
        result = fc.classify(item(origin="inferred", confidence="high"))
        self.assertEqual(result["finding_type"], "potential_vulnerability")
        self.assertEqual(result["validation_status"], "unvalidated")

    def test_migration_blocker_is_informational(self) -> None:
        result = fc.classify(item(category="legacy/migration-blocker",
                                  severity="low", confidence="high"))
        self.assertEqual(result["finding_type"], "informational")

    def test_lab_context_is_explicit_not_inferred_from_the_path(self) -> None:
        plain = fc.classify(item(title="DVWA view_help.php"))
        lab = fc.classify(item(title="DVWA view_help.php"), context="intentional-lab")
        self.assertEqual(plain["finding_type"], "potential_vulnerability")
        self.assertEqual(lab["finding_type"], "intentional_vulnerability")

    def test_apply_preserves_an_explicit_override(self) -> None:
        entry = item(finding_type="informational", validation_status="unvalidated",
                     exploitability="constrained", environment_scope="unknown")
        fc.apply_classification(entry)
        self.assertEqual(entry["finding_type"], "informational")
        self.assertEqual(entry["validation_status"], "unvalidated")
        self.assertEqual(entry["exploitability"], "constrained")
        self.assertEqual(entry["environment_scope"], "unknown")

    def test_apply_fills_the_four_fields(self) -> None:
        entry = item(observations={"sink": "exec"})
        fc.apply_classification(entry)
        for field in ("finding_type", "validation_status", "exploitability", "environment_scope"):
            self.assertIn(field, entry)


if __name__ == "__main__":
    unittest.main()
