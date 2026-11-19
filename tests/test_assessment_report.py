#!/usr/bin/env python3
"""Tests for the read-only guided assessment report builder."""

from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import assessment_report as ar  # noqa: E402


def report(tool: str, category: str, severity: str = "high", title: str = "Finding",
           observations: dict | None = None, evidence: list | None = None,
           summary: dict | None = None, limits: dict | None = None) -> dict:
    return {
        "schema_version": "1.1",
        "scan": {"tool": tool, "finished_at": "2026-10-29T12:00:00Z", "limits": limits or {}},
        "findings": [{
            "id": "F-001", "category": category, "severity": severity,
            "confidence": "high", "title": title,
            "observations": observations or {}, "evidence": evidence or [],
        }],
        "summary": summary or {"not_observed": []},
    }


class AssessmentTests(unittest.TestCase):
    def test_combines_dependencies_php_hardening_and_logs(self) -> None:
        reports = [
            ("deps", report("deps_audit", "cve/CVE-2026-12345", observations={"package": "lib-x", "installed": "1.0", "aliases": ["CVE-2026-12345"]})),
            ("php", report("php_audit", "code/sql-injection", severity="medium")),
            ("host", report("harden_check", "posture/ssh-root-login", severity="low", summary={"score": 70, "not_observed": []}, limits={"controls_assessed": 8})),
            ("logs", report("log_triage", "detection/ssh-bruteforce", severity="high")),
        ]
        result = ar.build_assessment(reports)
        self.assertEqual(result["summary"]["reports_received"], 4)
        self.assertEqual(result["summary"]["unique_findings"], 4)
        text = ar.render_markdown(result)
        self.assertIn("host score 70", text)
        self.assertIn("CVE-2026-12345", text)
        self.assertIn("does not confirm", text)

    def test_deduplicates_same_advisory_across_labels(self) -> None:
        common = {"package": "lib-x", "installed": "1.0", "aliases": ["CVE-2026-12345"]}
        result = ar.build_assessment([
            ("api", report("deps", "cve/CVE-2026-12345", observations=common)),
            ("web", report("deps", "cve/CVE-2026-12345", observations=common)),
        ])
        self.assertEqual(result["summary"]["unique_findings"], 1)
        self.assertEqual(result["findings"][0]["sources"], ["api", "web"])
        self.assertEqual(result["findings"][0]["occurrences"], 2)

    def test_counts_advisories_separately_from_cves(self) -> None:
        result = ar.build_assessment([("deps", report(
            "deps", "supply-chain/known-vulnerability", severity="high",
            title="GHSA-example-1234-5678 em pacote 1.0",
            observations={"package": "pacote", "installed": "1.0",
                          "aliases": ["CVE-2026-12345"]},
        ))])
        self.assertEqual(result["summary"]["unique_advisories"], 1)
        self.assertEqual(result["summary"]["unique_cves"], 1)
        self.assertIn("**Unique advisories:** 1", ar.render_markdown(result))

    def test_reports_coverage_and_unknowns(self) -> None:
        source = report("deps", "cve/CVE-2026-12345", observations={"aliases": ["CVE-2026-12345"]},
                        summary={"coverage": {"dependencies": 3, "manifests_found": 2,
                                               "manifests_parsed": 1, "not_evaluated": ["runtime"]}})
        result = ar.build_assessment([("deps", source)])
        markdown = ar.render_markdown(result)
        self.assertIn("1/2 manifests read", markdown)
        self.assertIn("deps: runtime", markdown)
        self.assertIn("does not confirm", markdown)

    def test_json_summary_does_not_copy_full_inventory_or_nested_metadata(self) -> None:
        source = report("deps", "cve/CVE-2026-12345", observations={"aliases": ["CVE-2026-12345"]},
                        summary={"coverage": {"dependencies": 1,
                                               "inventory": [{"name": "private-internal-package"}],
                                               "custom_metadata": {"token": "sensitive"}}})
        result = ar.build_assessment([("deps", source)])
        output = json.dumps(result)
        self.assertIn('"dependencies": 1', output)
        self.assertNotIn("private-internal-package", output)
        self.assertNotIn("sensitive", output)

    def test_markdown_escapes_untrusted_title_and_omits_evidence_content(self) -> None:
        item = report("log_triage", "detection/test", title="**token** | <script>",
                      evidence=[{"source": "/var/log/private.log", "locator": "line 4", "excerpt": "secret=abc123"}])
        text = ar.render_markdown(ar.build_assessment([("logs", item)]))
        self.assertIn(r"\*\*token\*\* \| \<script\>", text)
        self.assertIn("private.log:line 4", text)
        self.assertNotIn("abc123", text)

    def test_cli_writes_json_and_markdown_and_rejects_invalid_input(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "input.json"
            source.write_text(json.dumps(report("deps", "cve/CVE-2026-12345")), encoding="utf-8")
            output = Path(temp) / "result.json"
            code = ar.main(["--input", f"deps={source}", "--format", "json", "--output", str(output)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["summary"]["reports_received"], 1)
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = ar.main(["--input", f"deps={source}"])
            self.assertEqual(code, 0)
            self.assertIn("Security summary", out.getvalue())
            self.assertEqual(err.getvalue(), "")
            with redirect_stdout(io.StringIO()), redirect_stderr(err := io.StringIO()):
                code = ar.main(["--input", f"bad={Path(temp) / 'missing.json'}"])
            self.assertEqual(code, 2)
            self.assertIn("could not read", err.getvalue())


class ProvenanceTests(unittest.TestCase):
    """A finding written by the agent must not pass as a scanner observation."""

    def source(self) -> dict:
        payload = report("log_triage", "detection/ssh-brute-force", severity="high")
        payload["schema_version"] = "1.2"
        payload["findings"][0]["origin"] = "script"
        return payload

    def test_inferred_findings_stay_outside_the_severity_counts(self) -> None:
        payload = self.source()
        extra = copy.deepcopy(payload["findings"][0])
        extra.update({
            "id": "F-002",
            "origin": "inferred",
            "category": "detection/exfiltration-c2",
            "title": "Possible outbound channel",
            "severity": "critical",
        })
        payload["findings"].append(extra)

        result = ar.build_assessment([("logs", payload)])
        self.assertEqual(result["summary"]["unique_findings"], 1)
        self.assertEqual(result["summary"]["unique_inferred"], 1)
        self.assertEqual(result["summary"]["severity_counts"]["critical"], 0)
        self.assertEqual(result["summary"]["provenance"]["inferred"], 1)

        markdown = ar.render_markdown(result)
        self.assertIn("Written by the agent, not by a scanner", markdown)
        self.assertIn("Possible outbound channel", markdown)

    def test_inferred_cve_does_not_enter_the_cve_count(self) -> None:
        payload = self.source()
        extra = copy.deepcopy(payload["findings"][0])
        extra.update({
            "id": "F-002",
            "origin": "inferred",
            "category": "cve/cve-2026-99999",
            "title": "Maybe CVE-2026-99999",
            "severity": "critical",
        })
        payload["findings"].append(extra)
        result = ar.build_assessment([("logs", payload)])
        self.assertEqual(result["summary"]["unique_cves"], 0)
        self.assertEqual(result["summary"]["unique_advisories"], 0)
        self.assertNotIn("CVE-2026-99999", ar.render_markdown(result).split("## Written by the agent")[0])

    def test_agent_finding_cannot_carry_a_change_action(self) -> None:
        payload = self.source()
        extra = copy.deepcopy(payload["findings"][0])
        extra.update({
            "id": "F-002",
            "origin": "inferred",
            "title": "Agent suspicion",
            "recommendation": {"action": "ban", "requires_approval": True,
                               "rollback": "unban"},
        })
        payload["findings"].append(extra)
        result = ar.build_assessment([("logs", payload)])
        inferred = result["inferred_findings"][0]
        self.assertEqual(inferred["priority"], "investigate")

    def test_schema_1_2_finding_without_origin_is_refused(self) -> None:
        payload = self.source()
        payload["findings"][0].pop("origin")
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                         encoding="utf-8") as handle:
            json.dump(payload, handle)
            name = handle.name
        self.addCleanup(lambda: Path(name).unlink(missing_ok=True))
        with self.assertRaises(ValueError) as caught:
            ar.load_report(f"logs={name}")
        self.assertIn("origin", str(caught.exception))

    def test_legacy_report_declares_that_provenance_is_missing(self) -> None:
        payload = self.source()
        payload["schema_version"] = "1.1"
        payload["findings"][0].pop("origin")
        result = ar.build_assessment([("logs", payload)])
        self.assertEqual(result["summary"]["unique_findings"], 1)
        self.assertEqual(result["summary"]["provenance"]["reports_without_declared_origin"], ["logs"])
        self.assertIn("do not declare the origin", result["summary"]["headline"])


class DeveloperAudienceTests(unittest.TestCase):
    """The reader cannot audit the output, so the order and the gaps carry the weight."""

    def build(self, *reports: tuple[str, dict], audience: str = "developer") -> dict:
        return ar.build_assessment(list(reports), audience=audience)

    def test_gaps_come_before_the_first_finding(self) -> None:
        payload = report("secrets_scan", "code/secret-committed", title="Committed AWS key",
                         summary={"not_observed": [], "coverage": {
                             "files_scanned": 40,
                             "not_evaluated": ["git history was not scanned"]}})
        text = ar.render_developer_markdown(self.build(("repo", payload)))
        gap = text.index("## What I did not check")
        finding = text.index("## Fix today")
        self.assertLess(gap, finding)
        self.assertIn("git history was not scanned", text)

    def test_zero_findings_still_declares_the_gap_and_never_claims_safety(self) -> None:
        payload = report("secrets_scan", "code/secret-committed", severity="low",
                         summary={"not_observed": [], "coverage": {
                             "files_scanned": 12,
                             "not_evaluated": ["git history was not scanned"]}})
        payload["findings"] = []
        text = ar.render_developer_markdown(self.build(("repo", payload)))
        self.assertIn("## What I did not check", text)
        self.assertIn("not the same as safe", text)
        for claim in ("is secure", "no vulnerabilities", "all clear", "you can ship"):
            self.assertNotIn(claim, text.lower())

    def test_one_line_reported_by_two_scanners_is_counted_once(self) -> None:
        """Two checks describing the same line must not read as two things to fix."""
        line = [{"source": "app/components/AdminPanel.tsx", "locator": "line 9"}]
        app = report("app_surface", "code/secret-committed", title="Public variable is exposed",
                     evidence=line)
        data = report("data_exposure", "code/data-exposure",
                      title="Service role key in the browser", evidence=line)

        assessment = self.build(("app", app), ("data", data))
        text = ar.render_developer_markdown(assessment)

        self.assertEqual(len(ar._places(assessment["findings"])), 1)
        self.assertIn("1 place(s) in your project", text)
        self.assertIn("(2 findings, 1 places)", text)
        self.assertIn("The same line was also reported as", text)
        # Both claims survive: collapsing the count must not hide one of them.
        self.assertIn("Public variable is exposed", text)
        self.assertIn("Service role key in the browser", text)

    def test_an_urgent_place_is_never_dropped_from_the_report(self) -> None:
        """The fix section caps at three; the rest must still be visible and labelled."""
        reports = []
        for index in range(5):
            reports.append((f"r{index}", report(
                "app_surface", "code/missing-auth", title=f"Open route {index}",
                evidence=[{"source": f"app/api/r{index}.ts", "locator": "line 4"}])))
        text = ar.render_developer_markdown(self.build(*reports))

        self.assertIn("5 place(s) in your project to look at, 5 of them urgent", text)
        for index in range(5):
            self.assertIn(f"Open route {index}", text)
        self.assertIn("The report expands the first three urgent places", text)

    def test_two_findings_without_evidence_are_not_merged(self) -> None:
        one = report("app_surface", "code/missing-auth", title="Open route")
        two = report("secrets_scan", "code/secret-committed", title="Committed key")
        assessment = self.build(("a", one), ("b", two))
        self.assertEqual(len(ar._places(assessment["findings"])), 2)

    def test_action_sentence_replaces_analyst_jargon(self) -> None:
        payload = report("secrets_scan", "code/secret-committed", title="Committed Stripe key")
        payload["findings"][0]["recommendation"] = {
            "action": "rotate-credential", "requires_approval": True,
        }
        payload["findings"][0]["impact"] = "Anyone with the repository can charge this account."
        text = ar.render_developer_markdown(self.build(("repo", payload)))
        self.assertIn("Revoke this credential at the provider", text)
        self.assertIn("What happens if you ignore it", text)
        self.assertNotIn("classifies this finding as high/critical", text)

    def test_audience_is_recorded_and_json_is_audience_neutral(self) -> None:
        payload = report("secrets_scan", "code/secret-committed", title="Committed key")
        developer = self.build(("repo", payload), audience="developer")
        analyst = ar.build_assessment([("repo", payload)])
        self.assertEqual(developer["audience"], "developer")
        self.assertEqual(analyst["audience"], "analyst")
        self.assertEqual(developer["summary"], analyst["summary"])

    def test_inferred_findings_are_named_but_stay_out_of_the_counts(self) -> None:
        payload = report("secrets_scan", "code/secret-committed", title="Committed key")
        payload["findings"].append({
            "id": "F-002", "category": "code/injection", "severity": "critical",
            "confidence": "low", "title": "Suspected SQL injection", "origin": "inferred",
            "evidence": [], "recommendation": {"action": "investigate"},
        })
        result = self.build(("repo", payload))
        self.assertEqual(result["summary"]["severity_counts"]["critical"], 0)
        text = ar.render_developer_markdown(result)
        self.assertIn("agent's reasoning", text)

    def test_truncated_dependency_list_is_declared_in_the_developer_report(self) -> None:
        payload = report(
            "deps_audit", "cve/CVE-2026-12345", title="CVE-2026-12345 in lib-x 1.0",
            observations={"package": "lib-x", "installed": "1.0", "aliases": ["CVE-2026-12345"]},
            summary={"not_observed": [], "coverage": {"dependencies": 1710},
                     "listing": {"total": 324, "shown": 1, "truncated": True}},
        )
        result = self.build(("deps", payload))
        self.assertEqual(result["summary"]["listing"],
                         {"total": 324, "shown": 1, "truncated": True})
        text = ar.render_developer_markdown(result)
        self.assertIn("shows the 1 most severe of 324 finding(s)", text)
        self.assertIn("showing 1 of 324 findings", text)
        qualified = ar.render_developer_markdown(self.build(
            ("deps", report("deps_audit", "cve/CVE-2026-1", summary={"not_observed": []}))))
        self.assertNotIn("most severe", qualified)

    def test_agent_confirmed_is_counted_and_declared(self) -> None:
        payload = {
            "schema_version": "1.3",
            "scan": {"tool": "code_review", "finished_at": "2026-11-19T10:00:00Z",
                     "limits": {}},
            "findings": [{
                "id": "F-001", "category": "code/secret-committed", "severity": "high",
                "confidence": "high", "origin": "agent-confirmed",
                "title": "Database password committed in config/database.php",
                "evidence": [{"source": "config/database.php", "locator": "line 10",
                              "excerpt": "'password' => '***',", "redacted": True,
                              "source_type": "code"}],
                "recommendation": {"action": "rotate-credential"},
            }],
            "summary": {"verdict": "attention",
                        "counts": {"critical": 0, "high": 1, "medium": 0, "low": 0},
                        "not_observed": []},
        }
        result = self.build(("code", payload))
        self.assertEqual(result["summary"]["provenance"]["agent-confirmed"], 1)
        self.assertEqual(result["summary"]["provenance"]["script"], 0)
        self.assertEqual(result["summary"]["severity_counts"]["high"], 1)
        self.assertEqual(result["summary"]["unique_agent_confirmed"], 1)
        self.assertEqual(result["summary"]["unique_inferred"], 0)
        self.assertIn("confirmed by the agent reading the cited file:line",
                      result["summary"]["headline"])
        text = ar.render_developer_markdown(result)
        self.assertIn("confirmed by reading the file at the cited line", text)


if __name__ == "__main__":
    unittest.main()
