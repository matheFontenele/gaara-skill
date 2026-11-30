"""Tests for the public-repo precision gate (scripts/precision_gate.py).

The gate runs the real auditor against two pinned external trees, so the
end-to-end case uses a stub auditor that returns a fixed report. The comparison
logic itself is tested directly.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import precision_gate as pg  # noqa: E402


def report(critical=0, high=0, medium=0, low=0, findings=None):
    return {
        "summary": {"counts": {"critical": critical, "high": high,
                               "medium": medium, "low": low}},
        "findings": findings or [],
    }


class ExpectationTests(unittest.TestCase):
    def test_parse_expectation(self) -> None:
        self.assertEqual(pg.parse_expectation("31:5:12:14"),
                         {"total": 31, "critical": 5, "high": 12, "medium": 14})

    def test_parse_expectation_rejects_total_below_parts(self) -> None:
        with self.assertRaises(Exception):
            pg.parse_expectation("2:5:0:0")


class EvaluateTests(unittest.TestCase):
    def test_evaluate_passes_on_the_pinned_counts(self) -> None:
        expected = pg.parse_expectation("31:5:12:14")
        self.assertEqual(pg.evaluate("DVWA", report(5, 12, 14), expected), [])

    def test_evaluate_reports_count_drift(self) -> None:
        expected = pg.parse_expectation("31:5:12:14")
        problems = pg.evaluate("DVWA", report(5, 12, 13), expected)
        self.assertTrue(any("total is 30" in line for line in problems), problems)
        self.assertTrue(any("medium is 13" in line for line in problems), problems)

    def test_evaluate_reports_a_forbidden_category(self) -> None:
        expected = pg.parse_expectation("1:0:0:0")
        result = report(0, 0, 0, 1, findings=[{"category": "code/injection"}])
        problems = pg.evaluate("Firefly III", result, expected, {"code/injection"})
        self.assertTrue(any("forbidden category code/injection" in line
                            for line in problems), problems)

    def test_evaluate_is_silent_when_the_only_finding_is_allowed(self) -> None:
        expected = pg.parse_expectation("1:0:0:0")
        result = report(0, 0, 0, 1, findings=[{"category": "posture/secrets"}])
        self.assertEqual(pg.evaluate("Firefly III", result, expected,
                                     {"code/injection", "code/rce"}), [])


class EndToEndTests(unittest.TestCase):
    def _stub(self, dvwa_report: dict, firefly_report: dict) -> Path:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "stub_audit.py"
        path.write_text(
            "import json, sys\n"
            f"DVWA = {json.dumps(dvwa_report)}\n"
            f"FIREFLY = {json.dumps(firefly_report)}\n"
            "target = sys.argv[1]\n"
            "print(json.dumps(DVWA if 'dvwa' in target else FIREFLY))\n"
            "sys.exit(3)\n",
            encoding="utf-8",
        )
        return path

    def _targets(self) -> tuple[Path, Path]:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        dvwa, firefly = root / "dvwa", root / "firefly"
        dvwa.mkdir()
        firefly.mkdir()
        return dvwa, firefly

    def test_gate_passes_when_both_sides_match(self) -> None:
        stub = self._stub(report(5, 12, 14),
                          report(0, 0, 0, 1, [{"category": "posture/secrets"}]))
        dvwa, firefly = self._targets()
        self.assertEqual(pg.main(["--dvwa", str(dvwa), "--firefly", str(firefly),
                                  "--php-audit", str(stub)]), 0)

    def test_gate_fails_on_dvwa_count_drift(self) -> None:
        stub = self._stub(report(5, 15, 14),
                          report(0, 0, 0, 1, [{"category": "posture/secrets"}]))
        dvwa, firefly = self._targets()
        self.assertEqual(pg.main(["--dvwa", str(dvwa), "--firefly", str(firefly),
                                  "--php-audit", str(stub)]), 1)

    def test_gate_fails_on_a_new_firefly_code_finding(self) -> None:
        stub = self._stub(report(5, 12, 14),
                          report(0, 0, 0, 2, [{"category": "code/injection"}]))
        dvwa, firefly = self._targets()
        self.assertEqual(pg.main(["--dvwa", str(dvwa), "--firefly", str(firefly),
                                  "--php-audit", str(stub)]), 1)


if __name__ == "__main__":
    unittest.main()
