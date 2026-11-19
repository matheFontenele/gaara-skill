#!/usr/bin/env python3
"""Tests for the report validator: a claim that cannot be backed must not pass."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "validate_report.py"
sys.path.insert(0, str(ROOT / "scripts"))

import validate_report as vr  # noqa: E402


def finding(**overrides):
    item = {
        "id": "F-001",
        "title": "SSH brute force from a single address",
        "category": "detection/ssh-brute-force",
        "severity": "high",
        "confidence": "high",
        "origin": "script",
        "evidence": [{
            "source": "auth.log",
            "locator": "lines 12-24",
            "excerpt": "Failed password for invalid user admin from 203.0.113.45",
            "redacted": True,
            "source_type": "log",
        }],
        "impact": "Repeated authentication attempts against SSH.",
        "recommendation": {"action": "investigate", "requires_approval": False},
        "not_observed": ["no successful login from 203.0.113.45"],
    }
    item.update(overrides)
    return item


def report(*findings, **overrides):
    counts = {level: 0 for level in ("critical", "high", "medium", "low")}
    for item in findings:
        if item.get("origin") != "inferred" and item.get("severity") in counts:
            counts[item["severity"]] += 1
    payload = {
        "schema_version": "1.2",
        "scan": {
            "id": "gaara-20261119-0001",
            "tool": "log_triage",
            "host": "host",
            "started_at": "2026-11-19T10:00:00Z",
            "finished_at": "2026-11-19T10:01:00Z",
            "window": {"from": "2026-11-18T10:00:00Z", "to": "2026-11-19T10:00:00Z"},
            "sources": ["auth.log"],
            "limits": {"bytes_read": 1024, "lines_read": 40, "truncated": False},
        },
        "findings": list(findings),
        "summary": {
            "verdict": "attention",
            "counts": counts,
            "correlations": [],
            "not_observed": [],
        },
    }
    payload.update(overrides)
    return payload


class TaxonomyTests(unittest.TestCase):
    """The closed list is enforced by value, not only by prefix."""

    def test_every_producer_category_passes_the_closed_list(self) -> None:
        import app_surface
        import data_exposure
        import deps_audit
        import log_triage
        import secrets_scan

        producers = (set(log_triage.CATEGORIES) | set(deps_audit.SUPPLY_CHAIN_CATEGORIES)
                     | set(secrets_scan.ALLOWED_CATEGORIES)
                     | set(app_surface.ALLOWED_CATEGORIES)
                     | set(data_exposure.ALLOWED_CATEGORIES))
        for category in sorted(producers):
            errors = vr.validate_report(report(finding(category=category)))[0]
            self.assertEqual(errors, [], f"{category}: {errors}")

    def test_unknown_suffix_under_a_known_prefix_is_rejected(self) -> None:
        errors = vr.validate_report(report(finding(category="code/tpyo")))[0]
        self.assertTrue(any("closed list" in error for error in errors), errors)

    def test_validator_list_is_not_missing_a_real_producer_category(self) -> None:
        import app_surface
        import data_exposure
        import deps_audit
        import log_triage
        import secrets_scan

        producers = (set(log_triage.CATEGORIES) | set(deps_audit.SUPPLY_CHAIN_CATEGORIES)
                     | set(secrets_scan.ALLOWED_CATEGORIES)
                     | set(app_surface.ALLOWED_CATEGORIES)
                     | set(data_exposure.ALLOWED_CATEGORIES))
        missing = {
            category for category in producers
            if category not in vr.CLOSED_CATEGORIES and not vr.CVE_CATEGORY_RE.match(category)
        }
        self.assertEqual(missing, set())


class ValidatorTests(unittest.TestCase):
    def errors(self, payload) -> list[str]:
        errors, _ = vr.validate_report(payload)
        return errors

    def test_valid_report_passes(self) -> None:
        self.assertEqual(self.errors(report(finding())), [])

    def test_missing_origin_is_rejected(self) -> None:
        item = finding()
        item.pop("origin")
        self.assertTrue(any("origin" in error for error in self.errors(report(item))))

    def test_invented_cve_in_the_narrative_is_rejected(self) -> None:
        item = finding(impact="Exploits CVE-2026-99999 to run code.")
        errors = self.errors(report(item))
        self.assertTrue(any("CVE-2026-99999" in error for error in errors), errors)

    def test_cve_tied_to_advisory_evidence_is_accepted(self) -> None:
        item = finding(
            id="F-001",
            title="Known vulnerability in lib-x 1.0",
            category="cve/cve-2026-12345",
            impact="CVE-2026-12345 affects lib-x 1.0.",
            evidence=[{
                "source": "OSV.dev",
                "locator": "CVE-2026-12345",
                "excerpt": "heap overflow in lib-x",
                "redacted": False,
                "source_type": "advisory",
                "url": "https://osv.dev/vulnerability/CVE-2026-12345",
                "retrieved_at": "2026-11-19T10:00:00Z",
            }],
        )
        self.assertEqual(self.errors(report(item)), [])

    def test_cve_label_in_the_category_does_not_back_the_claim(self) -> None:
        item = finding(title="CVE-2026-99999 affects the server",
                       category="cve/cve-2026-99999")
        errors = self.errors(report(item))
        self.assertTrue(any("CVE-2026-99999" in error for error in errors), errors)

    def test_evidence_without_locator_is_rejected(self) -> None:
        item = finding(evidence=[{"source": "auth.log", "locator": "", "excerpt": "x"}])
        self.assertTrue(any("locator" in error for error in self.errors(report(item))))

    def test_advisory_evidence_without_url_is_rejected(self) -> None:
        item = finding(evidence=[{
            "source": "OSV.dev", "locator": "CVE-2026-12345", "excerpt": "x",
            "redacted": False, "source_type": "advisory",
        }])
        self.assertTrue(any("url" in error for error in self.errors(report(item))))

    def test_advisory_evidence_without_retrieval_date_is_rejected(self) -> None:
        item = finding(evidence=[{
            "source": "OSV.dev", "locator": "CVE-2026-12345", "excerpt": "x",
            "redacted": False, "source_type": "advisory",
            "url": "https://osv.dev/vulnerability/CVE-2026-12345",
        }])
        self.assertTrue(any("retrieved_at" in error for error in self.errors(report(item))))

    def test_inferred_finding_cannot_change_the_system(self) -> None:
        item = finding(origin="inferred",
                       recommendation={"action": "ban", "requires_approval": True,
                                       "rollback": "unban"})
        errors = self.errors(report(item))
        self.assertTrue(any("inferred" in error and "action" in error for error in errors), errors)

    def test_inferred_finding_stays_outside_the_counts(self) -> None:
        item = finding(origin="inferred")
        self.assertEqual(self.errors(report(item)), [])

    def test_inferred_finding_counted_as_script_is_rejected(self) -> None:
        item = finding(origin="inferred")
        payload = report(item)
        payload["summary"]["counts"]["high"] = 1
        errors = self.errors(payload)
        self.assertTrue(any("counts" in error for error in errors), errors)

    def test_counts_must_match_the_severity_of_each_finding(self) -> None:
        payload = report(finding(severity="high"))
        payload["summary"]["counts"] = {"critical": 0, "high": 0, "medium": 1, "low": 0}
        errors = self.errors(payload)
        self.assertTrue(any("severity" in error for error in errors), errors)

    def test_duplicated_id_is_rejected(self) -> None:
        errors = self.errors(report(finding(), finding()))
        self.assertTrue(any("duplicated id" in error for error in errors), errors)

    def test_category_outside_the_taxonomy_is_rejected(self) -> None:
        item = finding(category="madeup/thing")
        self.assertTrue(any("taxonomy" in error for error in self.errors(report(item))))

    def test_correlation_with_unknown_finding_is_rejected(self) -> None:
        payload = report(finding())
        payload["summary"]["correlations"] = [{"key": "203.0.113.45", "findings": ["F-999"]}]
        self.assertTrue(any("correlation" in error for error in self.errors(payload)))

    def test_stable_verdict_with_high_count_is_rejected(self) -> None:
        payload = report(finding(severity="high"))
        payload["summary"]["verdict"] = "stable"
        self.assertTrue(any("stable" in error for error in self.errors(payload)))

    def test_legacy_schema_is_accepted_with_a_warning(self) -> None:
        item = finding()
        item.pop("origin")
        payload = report(item)
        payload["schema_version"] = "1.1"
        errors, warnings = vr.validate_report(payload)
        self.assertEqual(errors, [])
        self.assertTrue(any("origin is not declared" in warning for warning in warnings))

    def test_unsupported_schema_is_rejected(self) -> None:
        payload = report(finding(), schema_version="9.9")
        self.assertTrue(any("schema_version" in error for error in self.errors(payload)))


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gaara-validate-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.tmp)], check=False))

    def write(self, name: str, payload) -> Path:
        path = self.tmp / name
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return path

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(SCRIPT), *args],
                              capture_output=True, text=True, timeout=60, check=False)

    def test_cli_reports_valid_and_invalid(self) -> None:
        good = self.write("good.json", report(finding()))
        bad_item = finding()
        bad_item.pop("origin")
        bad = self.write("bad.json", report(bad_item))

        proc = self.run_cli(str(good))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("VALID", proc.stdout)

        proc = self.run_cli(str(bad))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("INVALID", proc.stdout)

        proc = self.run_cli(str(good), str(bad))
        self.assertEqual(proc.returncode, 1)

    def test_cli_json_output_declares_origins(self) -> None:
        path = self.write("good.json", report(finding(), finding(id="F-002", origin="inferred")))
        proc = self.run_cli(str(path), "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["reports"][0]["origins"]["script"], 1)
        self.assertEqual(payload["reports"][0]["origins"]["inferred"], 1)

    def test_unreadable_file_is_a_usage_error(self) -> None:
        broken = self.tmp / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        self.assertEqual(self.run_cli(str(broken)).returncode, 2)
        self.assertEqual(self.run_cli().returncode, 2)


class ProducerTests(unittest.TestCase):
    """A report produced by the scanners must pass its own validator."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gaara-producer-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.tmp)], check=False))

    def test_log_triage_emits_script_origin_and_validates(self) -> None:
        log = self.tmp / "auth.log"
        lines = [f"Jan  1 10:00:0{i} host sshd[1]: Failed password for invalid user admin "
                 f"from 203.0.113.45 port 51{i} ssh2" for i in range(1, 8)]
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        output = self.tmp / "log.json"
        proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "log_triage.py"),
                               str(log), "--format", "json", "--output", str(output)],
                              capture_output=True, text=True, timeout=120, check=False)
        self.assertIn(proc.returncode, (0, 3), proc.stderr)
        payload = json.loads(output.read_text(encoding="utf-8"))
        self.assertTrue(payload["findings"], "the fixture must produce at least one finding")
        for item in payload["findings"]:
            self.assertEqual(item["origin"], "script")
        errors, _ = vr.validate_report(copy.deepcopy(payload))
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
