#!/usr/bin/env python3
"""Two Next.js + Supabase projects, scanned by every app-layer tool at once.

The pair exists to answer the question a reader actually asks: what does this
look like when it is wrong, and what does it look like when it is right. Each
scanner is tested in isolation elsewhere; here they run against the same tree
and the results are compared, because a tool that is honest alone can still
add up to a report that reads like a clean bill of health.

Nothing in these fixtures is a working credential: the host is `.invalid`
(RFC 2606) and the values exist only to match the shape of what gets leaked.
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
CORPUS = ROOT / "tests" / "corpus"
VULNERABLE = CORPUS / "next-app-vulnerable"
CLEAN = CORPUS / "next-app-clean"

TOOLS = ("deps_audit", "secrets_scan", "app_surface", "data_exposure")


def run_tool(tool: str, project: Path) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, str(SCRIPTS / f"{tool}.py"), str(project)],
        capture_output=True, text=True, timeout=300, check=False,
    )
    if not completed.stdout.strip():
        raise AssertionError(f"{tool} produced no output: {completed.stderr}")
    return completed.returncode, json.loads(completed.stdout)


class CorpusCase(unittest.TestCase):
    def scan_all(self, project: Path) -> dict[str, dict]:
        return {tool: run_tool(tool, project)[1] for tool in TOOLS}

    def categories(self, report: dict) -> set[str]:
        return {item["category"] for item in report["findings"]}


class VulnerableCorpusTests(CorpusCase):
    def test_each_scanner_finds_its_own_layer(self) -> None:
        reports = self.scan_all(VULNERABLE)

        # The inventory exists, but nothing was queried: an offline run cannot
        # claim the dependencies are clean, and it says so.
        self.assertEqual(reports["deps_audit"]["summary"]["counts"]["high"], 0)
        self.assertEqual(reports["deps_audit"]["summary"]["coverage"]["dependencies"], 4)
        self.assertEqual(reports["deps_audit"]["summary"]["coverage"]["queried"], 0)

        self.assertIn("code/secret-committed", self.categories(reports["secrets_scan"]))
        self.assertIn("code/missing-auth", self.categories(reports["app_surface"]))
        self.assertIn("code/data-exposure", self.categories(reports["data_exposure"]))

    def test_the_committed_connection_string_is_located_by_full_path(self) -> None:
        _, report = run_tool("secrets_scan", VULNERABLE)
        sources = {item["evidence"][0]["source"] for item in report["findings"]}

        self.assertIn("app/lib/db.ts", sources)
        # and the value is never in the output
        self.assertNotIn("CorpusFixturePw1", json.dumps(report))

    def test_no_scanner_declares_an_incident(self) -> None:
        """A pattern in source is not an observed attack; `incident` would be a lie."""
        for tool, report in self.scan_all(VULNERABLE).items():
            severities = {item["severity"] for item in report["findings"]}
            self.assertNotIn("incident", severities, tool)
            self.assertIn(report["summary"]["verdict"], {"stable", "attention"}, tool)

    def test_each_report_declares_what_it_did_not_do(self) -> None:
        for tool, report in self.scan_all(VULNERABLE).items():
            gaps = report["summary"]["coverage"].get("not_evaluated") or []
            self.assertTrue(gaps, f"{tool} declared no gap")

    def test_every_finding_is_marked_as_script_output(self) -> None:
        for tool, report in self.scan_all(VULNERABLE).items():
            for item in report["findings"]:
                self.assertEqual(item["origin"], "script", tool)
                self.assertTrue(item["evidence"], tool)


class CleanCorpusTests(CorpusCase):
    def test_the_fixed_project_is_quiet_on_every_layer_it_touches(self) -> None:
        reports = self.scan_all(CLEAN)

        self.assertEqual(reports["secrets_scan"]["findings"], [])
        self.assertEqual(reports["data_exposure"]["findings"], [])
        self.assertEqual(reports["deps_audit"]["findings"], [])

        # The sanitized HTML path is still reported, at low confidence and with
        # the counter-argument attached: suppressing it entirely would train the
        # reader to trust `dangerouslySetInnerHTML` whenever a name looks right.
        self.assertEqual(len(reports["app_surface"]["findings"]), 1)
        finding = reports["app_surface"]["findings"][0]
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["confidence"], "low")
        self.assertIn("sanitizer", finding["false_positive_notes"].lower())

    def test_a_clean_run_never_claims_the_app_is_safe(self) -> None:
        reports = self.scan_all(CLEAN)
        text = json.dumps(reports).lower()
        for claim in ("is secure", "is safe", "no risk", "all clear", "is protected"):
            self.assertNotIn(claim, text)

    def test_clean_reports_still_carry_their_gaps(self) -> None:
        for tool, report in self.scan_all(CLEAN).items():
            gaps = report["summary"]["coverage"].get("not_evaluated") or []
            self.assertTrue(gaps, f"{tool} declared no gap on the clean project")

    def test_an_offline_dependency_run_does_not_bless_the_clean_project(self) -> None:
        """Zero findings here means "not queried", which the report has to say."""
        _, report = run_tool("deps_audit", CLEAN)

        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["coverage"]["queried"], 0)
        # The lockfile and the manifest beside it are both read: three resolved
        # dependencies, and none of the ranges left over as unpinned.
        self.assertEqual(report["summary"]["coverage"]["manifests_parsed"], 2)
        self.assertEqual(report["summary"]["coverage"]["dependencies"], 3)
        self.assertEqual(report["summary"]["coverage"]["dependencies_unpinned"], 0)
        gaps = " ".join(report["summary"]["coverage"]["not_evaluated"]).lower()
        self.assertIn("zero-days", gaps)
        self.assertIn("osv/nvd", gaps)


class AggregatedReportTests(CorpusCase):
    """The four reports, summarized for someone who cannot read them."""

    def setUp(self) -> None:
        self._tmp = None

    def tearDown(self) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()

    def build(self, project: Path) -> str:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        directory = Path(self._tmp.name)
        inputs: list[str] = []
        for tool in TOOLS:
            target = directory / f"{tool}.json"
            subprocess.run(
                [sys.executable, str(SCRIPTS / f"{tool}.py"), str(project),
                 "--output", str(target)],
                capture_output=True, text=True, timeout=300, check=False,
            )
            inputs += ["--input", f"{tool}={target}"]
        completed = subprocess.run(
            [sys.executable, str(SCRIPTS / "assessment_report.py"), *inputs,
             "--audience", "developer", "--format", "md"],
            capture_output=True, text=True, timeout=300, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return completed.stdout

    def test_gaps_come_before_the_findings(self) -> None:
        text = self.build(VULNERABLE)
        checked = text.index("## What I checked")
        gaps = text.index("## What I did not check")
        fixes = text.index("## Fix today")
        self.assertLess(checked, gaps)
        self.assertLess(gaps, fixes)

    def test_the_report_names_the_project_and_every_scanner(self) -> None:
        text = self.build(VULNERABLE)
        self.assertIn("next-app-vulnerable", text)
        for tool in TOOLS:
            self.assertIn(tool, text)

    def test_it_ends_with_the_limits_of_the_report_itself(self) -> None:
        text = self.build(VULNERABLE)
        self.assertIn("No report says an app is safe", text)
        self.assertIn("nothing above was executed", text.lower())


if __name__ == "__main__":
    unittest.main()
