#!/usr/bin/env python3
"""assessment_report.py — summarizes Gaara reports for a non-technical decision.

Read-only on the JSON reports provided. It does not run scanners, does not access
the network, does not open the project and does not change hosts. The output separates
observed signals, possible impacts and what still needs confirmation.

Usage:
    python3 assessment_report.py --input api=/tmp/api-deps.json \
        --input web=/tmp/web-deps.json --input php=/tmp/php-audit.json
    python3 assessment_report.py --input api=/tmp/api.json --format json \
        --output /tmp/summary.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

VERSION = "1.1.0"
MAX_INPUT_BYTES = 64 * 1024 * 1024
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}

ORIGIN_SCRIPT = "script"
ORIGIN_AGENT = "agent-confirmed"
ORIGIN_INFERRED = "inferred"
ORIGIN_LEGACY = "legacy"
NO_APPROVAL = {"none", "monitor", "investigate", "escalate"}

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MARKDOWN_RE = re.compile(r"([\\`*_{}\[\]()#+!|<>])")


def plain(value: Any, limit: int = 400) -> str:
    text = ANSI_RE.sub("", str(value or ""))
    text = CONTROL_RE.sub(" ", text)
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def md(value: Any, limit: int = 400) -> str:
    return MARKDOWN_RE.sub(r"\\\1", plain(value, limit))


def origin_of(finding: dict[str, Any]) -> str:
    """`script` = scanner output, `agent-confirmed` = agent read the artifact,
    `inferred` = agent reasoning.

    Schema 1.0/1.1 reports predate the field; they are treated as `legacy` and
    counted as script output, but the summary declares that provenance was not
    stated by the report.
    """
    value = str(finding.get("origin", "")).strip().lower()
    if value in {ORIGIN_SCRIPT, ORIGIN_AGENT, ORIGIN_INFERRED}:
        return value
    return ORIGIN_LEGACY


def load_report(spec: str) -> tuple[str, dict[str, Any]]:
    if "=" in spec:
        label, filename = spec.split("=", 1)
    else:
        filename = spec
        label = Path(filename).stem
    label = plain(label, 80)
    if not label or not filename:
        raise ValueError("use --input label=path.json or --input path.json")
    path = Path(filename)
    try:
        if path.stat().st_size > MAX_INPUT_BYTES:
            raise ValueError(f"report above the {MAX_INPUT_BYTES}-byte limit")
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"could not read {label}: {exc}") from exc
    if not isinstance(report, dict):
        raise ValueError(f"{label}: the JSON root must be an object")
    if not isinstance(report.get("findings", []), list):
        raise ValueError(f"{label}: findings must be a list")
    if not isinstance(report.get("scan", {}), dict) or not isinstance(report.get("summary", {}), dict):
        raise ValueError(f"{label}: invalid scan/summary structure")
    if str(report.get("schema_version", "")) in {"1.2", "1.3", "1.4"}:
        for index, finding in enumerate(report.get("findings", []), 1):
            if not isinstance(finding, dict):
                raise ValueError(f"{label}: finding {index} is not an object")
            if origin_of(finding) == ORIGIN_LEGACY:
                raise ValueError(
                    f"{label}: finding {finding.get('id') or index} has no origin; "
                    "schema 1.2+ requires script, agent-confirmed or inferred"
                )
    return label, report


def _cve_id(finding: dict[str, Any]) -> str | None:
    category = str(finding.get("category", ""))
    match = re.search(r"CVE-\d{4}-\d{4,}", category, re.IGNORECASE)
    if match:
        return match.group(0).upper()
    observations = finding.get("observations") or {}
    for alias in observations.get("aliases") or []:
        match = re.search(r"CVE-\d{4}-\d{4,}", str(alias), re.IGNORECASE)
        if match:
            return match.group(0).upper()
    return None


def _advisory_id(finding: dict[str, Any]) -> str:
    cve = _cve_id(finding)
    if cve:
        return cve
    observations = finding.get("observations") or {}
    aliases = observations.get("aliases") or []
    for alias in aliases:
        if str(alias).upper().startswith("GHSA-"):
            return plain(alias, 80).upper()
    title = str(finding.get("title", ""))
    match = re.match(r"(GHSA-[\w-]+|OSV-[\w-]+)", title, re.IGNORECASE)
    return match.group(1).upper() if match else ""


def _package(finding: dict[str, Any]) -> tuple[str, str]:
    observations = finding.get("observations") or {}
    name = str(observations.get("package") or "")
    version = str(observations.get("installed") or "")
    if name:
        return name, version
    title = str(finding.get("title", ""))
    match = re.search(r"\b(?:in|em)\s+(.+?)\s+([^\s]+)$", title)
    return (match.group(1), match.group(2)) if match else ("", "")


def _finding_identity(label: str, finding: dict[str, Any]) -> tuple[str, ...]:
    category = str(finding.get("category", ""))
    advisory = _advisory_id(finding)
    package, version = _package(finding)
    if advisory:
        return ("advisory", advisory, package.lower(), version)
    title = plain(finding.get("title", ""), 240).lower()
    evidence = finding.get("evidence") or []
    locator = plain(evidence[0].get("locator", ""), 120).lower() if evidence else ""
    # IDs F-001 are regenerated per report; do not use them as cross-report identity.
    local_disambiguator = "" if locator else str(finding.get("id", ""))
    return (label.lower(), category.lower(), title, locator, local_disambiguator)


def _priority(finding: dict[str, Any]) -> tuple[str, str]:
    severity = str(finding.get("severity", "low"))
    observations = finding.get("observations") or {}
    if severity in {"critical", "high"}:
        if observations.get("kev"):
            return "Investigate first", "There is a high/critical finding associated with a flaw in the actively exploited catalog. This does not prove an attack against this system."
        return "Investigate first", "The report classifies this finding as high/critical. Confirm the impact and scope before changing production."
    if severity == "medium":
        return "Investigate and plan", "There is a relevant signal that deserves confirmation; the report does not, by itself, demonstrate exploitation or impact in production."
    return "Track or fix in a batch", "The report classifies this finding as low; keep the evidence and handle it according to the project context."


def _plain_finding(finding: dict[str, Any]) -> str:
    category = str(finding.get("category", ""))
    package, version = _package(finding)
    if category.startswith("cve/") or category == "supply-chain/known-vulnerability":
        item = f"{package} {version}".strip() or "a component"
        advisory = _advisory_id(finding)
        reference = f" ({advisory})" if advisory else ""
        return (f"The report links {item}{reference} to a security advisory. "
                "That confirms the association recorded in the analysis; it does not confirm that the same version is in production, "
                "that the affected feature is used or that there was exploitation.")
    if category.startswith("code/") or category.startswith("legacy/"):
        return ("The analysis found a code or runtime pattern that deserves review. "
                "The pattern alone does not prove that an attacker can exploit it.")
    if category.startswith("detection/"):
        return ("The report found activity consistent with this signal in the records analyzed. "
                "That does not, by itself, confirm that an attempt succeeded.")
    if category.startswith("posture/"):
        return ("The check observed a configuration that deserves attention in this scope. "
                "Confirm that the report matches the server and environment you want to assess.")
    if category.startswith("ir/"):
        return ("The report found a signal that must be investigated while preserving the evidence. "
                "Do not conclude compromise without sufficient correlation.")
    return "The report contains a finding to review; confirm the scope and the evidence before acting."


def _evidence_refs(finding: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for evidence in finding.get("evidence") or []:
        source = str(evidence.get("source") or "")
        if source.startswith("/"):
            source = Path(source).name
        locator = plain(evidence.get("locator", ""), 120)
        if source or locator:
            ref = f"{source}:{locator}" if locator else source
            if ref not in refs:
                refs.append(ref)
    return refs[:4]


def _safe_coverage(coverage: dict[str, Any]) -> dict[str, Any]:
    # Keep only scalar counts needed for the summary; dependency inventories,
    # source URLs, and arbitrary nested metadata belong in the original report.
    allowed = {
        "dependencies", "dependencies_unpinned", "manifests_found",
        "manifests_parsed", "manifests_failed", "queried", "with_advisory",
        "docker_images", "files_scanned", "files_skipped", "tracked_only",
        "git_history_scanned", "public_keys_ignored", "include_tests",
        "include_examples", "files_skipped_tests", "files_skipped_examples",
        "manifests_skipped_tests", "manifests_skipped_examples",
        "dependencies_resolved_by_workspace_lock",
        "dynamic_table_names", "framework", "application_checked", "route_files",
        "mutating_routes", "without_auth_reference", "middleware_present",
        "supabase_detected", "sql_files", "tables_created", "tables_without_rls",
        "permissive_policies", "client_files_with_service_role",
        "declared_versions", "series_checked", "cve_checked", "online", "files_visited",
    }
    return {
        key: value for key, value in coverage.items()
        if key in allowed and isinstance(value, (str, int, float, bool, type(None)))
    }


def build_assessment(reports: list[tuple[str, dict[str, Any]]],
                     *, audience: str = "analyst") -> dict[str, Any]:
    grouped: dict[tuple[str, ...], dict[str, Any]] = {}
    report_summaries: list[dict[str, Any]] = []
    not_evaluated: list[str] = []
    not_observed: list[str] = []
    counts = Counter({level: 0 for level in SEVERITY_ORDER})
    kev_unique: set[str] = set()
    cves: set[str] = set()
    advisories: set[str] = set()
    inferred_total = 0

    for label, report in reports:
        scan = report.get("scan", {})
        summary = report.get("summary", {})
        coverage = summary.get("coverage") or {}
        if not isinstance(coverage, dict):
            coverage = {}
        scan_limits = scan.get("limits") or {}
        findings = report.get("findings") or []
        schema_version = str(report.get("schema_version", "")).strip()
        report_summaries.append({
            "label": label,
            "tool": plain(scan.get("tool", "unidentified tool"), 80),
            "project": plain(scan.get("project") or scan.get("host") or "", 120),
            "finished_at": plain(scan.get("finished_at", ""), 40),
            "schema_version": plain(schema_version or "undeclared", 16),
            "provenance_declared": schema_version in {"1.2", "1.3", "1.4"},
            "finding_records": len(findings),
            "coverage": _safe_coverage(coverage),
            "scan_limits": scan_limits,
            "listing": summary.get("listing") if isinstance(summary.get("listing"), dict) else None,
            "score": summary.get("score"),
            "not_observed": [plain(x, 240) for x in (summary.get("not_observed") or [])[:8]],
            "not_evaluated": [plain(x, 240) for x in (coverage.get("not_evaluated") or [])[:8]],
        })
        for note in report_summaries[-1]["not_evaluated"]:
            not_evaluated.append(f"{label}: {note}")
        for note in report_summaries[-1]["not_observed"]:
            not_observed.append(f"{label}: {note}")

        for finding in findings:
            if not isinstance(finding, dict):
                continue
            origin = origin_of(finding)
            if origin == ORIGIN_INFERRED:
                inferred_total += 1
            severity = str(finding.get("severity", "low"))
            if severity not in counts:
                severity = "low"
            identity = (origin, *_finding_identity(label, finding))
            observations = finding.get("observations") or {}
            advisory = _advisory_id(finding)
            if origin != ORIGIN_INFERRED:
                if advisory:
                    advisories.add(advisory)
                if advisory.startswith("CVE-"):
                    cves.add(advisory)
                if observations.get("kev"):
                    kev_unique.add(advisory or identity[-1])
            item = grouped.get(identity)
            if item is None:
                action, explanation = _priority(finding)
                if origin == ORIGIN_INFERRED and action not in NO_APPROVAL:
                    action = "investigate"
                    explanation = ("written by the agent, not by a scanner; "
                                   "collect evidence before acting")
                package, version = _package(finding)
                item = {
                    "label": label,
                    "origin": origin,
                    "severity": severity,
                    "confidence": str(finding.get("confidence", "low")),
                    "title": plain(finding.get("title", "Untitled finding"), 300),
                    "category": plain(finding.get("category", ""), 120),
                    "advisory_id": advisory or None,
                    "package": plain(package, 180),
                    "version": plain(version, 100),
                    "priority": action,
                    "priority_explanation": explanation,
                    "plain_explanation": _plain_finding(finding),
                    "impact": plain(finding.get("impact", ""), 400),
                    "action": str((finding.get("recommendation") or {}).get("action", "")),
                    "command": code_text(
                        (finding.get("recommendation") or {}).get("command", ""), 600),
                    "evidence": _evidence_refs(finding),
                    "sources": [label],
                    "occurrences": 1,
                    "kev": bool(observations.get("kev")),
                }
                grouped[identity] = item
            else:
                item["occurrences"] += 1
                if label not in item["sources"]:
                    item["sources"].append(label)
                if SEVERITY_ORDER[severity] < SEVERITY_ORDER[item["severity"]]:
                    item["severity"] = severity
                item["kev"] = item["kev"] or bool(observations.get("kev"))
                action, explanation = _priority({
                    "severity": item["severity"],
                    "observations": {"kev": item["kev"]},
                })
                item["priority"] = action
                item["priority_explanation"] = explanation

    findings = sorted(grouped.values(), key=lambda item: (
        SEVERITY_ORDER[item["severity"]],
        0 if item.get("advisory_id") in kev_unique else 1,
        item["label"].lower(),
        item["title"].lower(),
    ))
    script_findings = [item for item in findings if item["origin"] != ORIGIN_INFERRED]
    inferred_findings = [item for item in findings if item["origin"] == ORIGIN_INFERRED]
    agent_findings = [item for item in findings if item["origin"] == ORIGIN_AGENT]
    script_only = [item for item in findings if item["origin"] == ORIGIN_SCRIPT]
    for item in script_findings:
        counts[item["severity"]] += 1
    findings = script_findings

    high_or_critical = counts["critical"] + counts["high"]
    if high_or_critical:
        headline = (f"The reports provided contain {high_or_critical} finding(s) classified as high/critical. "
                   "That indicates investigation priority; it does not confirm exploitation or impact in production.")
    elif findings:
        headline = (f"The reports provided contain {len(findings)} finding(s), with no high/critical classification. "
                    "The scope and gaps of each analysis still need to be considered.")
    else:
        headline = ("The reports provided contain no findings. This is not a security certificate: "
                    "the conclusion applies only to what was analyzed and to the sources consulted.")

    if inferred_findings:
        headline += (f" In addition, {len(inferred_findings)} item(s) were written by the agent's reasoning, "
                     "not by a scanner; they are listed separately and are not included in the severity counts.")
    if agent_findings:
        headline += (f" {len(agent_findings)} item(s) were confirmed by the agent reading the "
                     "cited file:line; they are included in the counts, and the quoted line can be re-read.")
    legacy_reports = [r["label"] for r in report_summaries if not r["provenance_declared"]]
    if legacy_reports:
        headline += (" The following report(s) do not declare the origin of their findings "
                     f"(schema before 1.2): {', '.join(legacy_reports)}.")

    listings = [r["listing"] for r in report_summaries if r.get("listing")]
    listing_summary = None
    if listings:
        listing_summary = {
            "total": sum(int(item.get("total") or 0) for item in listings),
            "shown": sum(int(item.get("shown") or 0) for item in listings),
            "truncated": any(item.get("truncated") is True for item in listings),
        }
        if listing_summary["truncated"]:
            headline += (f" The list below shows the {listing_summary['shown']} most severe of "
                         f"{listing_summary['total']} finding(s); the severity counts cover all of them.")

    if findings:
        recommended_next = findings[0]["priority_explanation"]
    else:
        recommended_next = "Review the coverage and confirm that the reports match the code and environment you intended."

    return {
        "assessment_version": VERSION,
        "audience": audience,
        "summary": {
            "headline": headline,
            "reports_received": len(reports),
            "unique_findings": len(findings),
            "unique_inferred": len(inferred_findings),
            "unique_agent_confirmed": len(agent_findings),
            "provenance": {
                ORIGIN_SCRIPT: len(script_only),
                ORIGIN_AGENT: len(agent_findings),
                ORIGIN_INFERRED: len(inferred_findings),
                "reports_without_declared_origin": legacy_reports,
            },
            "unique_advisories": len(advisories),
            "severity_counts": dict(counts),
            "listing": listing_summary,
            "unique_cves": len(cves),
            "findings_with_kev": len(kev_unique),
            "next_step": recommended_next,
            "not_a_compromise_verdict": True,
        },
        "reports": report_summaries,
        "findings": findings,
        "inferred_findings": inferred_findings,
        "not_evaluated": list(dict.fromkeys(not_evaluated)),
        "not_observed": list(dict.fromkeys(not_observed)),
        "limitations": [
            "This file only summarizes the reports provided; it does not run scanners or validate their results.",
            "A local report does not confirm the deployed version, real exposure, use of a vulnerable feature or exploitation.",
            "A finding missing from a report does not prove remediation; compare scope, coverage, date and sources.",
            "Items marked as written by the agent are reasoning, not observation: they carry no scanner evidence and are excluded from the severity counts.",
            "Items marked agent-confirmed were read by the agent at the cited file:line and are included in the counts; this summary does not re-read the line.",
        ],
    }


def _developer_project(assessment: dict[str, Any]) -> str:
    for report in assessment["reports"]:
        if report.get("project"):
            return str(report["project"])
    return "your project"


def _places(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Groups claims that point at the same file and line.

    Two scanners can describe one line in different words — `app_surface` calls
    it a public variable, `data_exposure` calls it a service role key in the
    browser — and counting it twice tells the reader there is more to fix than
    there is. The claims stay intact; only the count and the heading collapse.
    """
    grouped: dict[str, dict[str, Any]] = {}
    for item in findings:
        ref = item["evidence"][0] if item["evidence"] else ""
        key = ref or f"title:{item['title'].lower()}"
        place = grouped.get(key)
        if place is None:
            grouped[key] = {"ref": ref, "claims": [item], "severity": item["severity"]}
            continue
        place["claims"].append(item)
        if SEVERITY_ORDER[item["severity"]] < SEVERITY_ORDER[place["severity"]]:
            place["severity"] = item["severity"]

    places = list(grouped.values())
    for place in places:
        place["claims"].sort(key=lambda claim: (SEVERITY_ORDER[claim["severity"]],
                                                claim["title"].lower()))
    places.sort(key=lambda place: (SEVERITY_ORDER[place["severity"]],
                                   place["claims"][0]["title"].lower()))
    return places


def _developer_headline(assessment: dict[str, Any], places: list[dict[str, Any]]) -> str:
    urgent = sum(1 for place in places if place["severity"] in {"critical", "high"})
    claims = assessment["summary"]["unique_findings"]
    if urgent:
        text = (f"{len(places)} place(s) in your project to look at, {urgent} of them "
                "urgent. Urgent means someone could use it without much effort — it is "
                "not evidence that it already happened.")
    elif places:
        text = (f"{len(places)} place(s) to fix when you can. Nothing in this list is "
                "urgent, but an easy fix now is cheaper than an incident later.")
    else:
        return ("Nothing was found in what was checked. That is not the same as safe: "
                "the list below says what was not checked.")
    if claims and claims != len(places):
        text += (f" Two checks describing the same line are counted once "
                 f"({claims} findings, {len(places)} places).")
    listing = assessment["summary"].get("listing")
    if isinstance(listing, dict) and listing.get("truncated") is True:
        text += (f" The list below shows the {listing['shown']} most severe of "
                 f"{listing['total']} finding(s); the severity counts cover all of them.")
    return text


def _developer_tool_detail(report: dict[str, Any]) -> str:
    coverage = report["coverage"] or {}
    tool = report["tool"]
    parts: list[str] = []
    if tool == "secrets_scan":
        if coverage.get("files_scanned") is not None:
            parts.append(f"{coverage['files_scanned']} files checked for committed credentials")
    elif tool == "deps_audit":
        if coverage.get("dependencies"):
            parts.append(f"{coverage['dependencies']} dependencies")
        elif coverage.get("dependencies_unpinned"):
            parts.append(f"0 resolved dependencies, {coverage['dependencies_unpinned']} declared without a lockfile")
        listing = report.get("listing") or report.get("summary", {}).get("listing")
        if isinstance(listing, dict) and listing.get("truncated") is True:
            parts.append(f"showing {listing.get('shown')} of {listing.get('total')} findings")
        if coverage.get("manifests_found") is not None:
            parts.append(f"{coverage.get('manifests_parsed', 0)}/"
                         f"{coverage['manifests_found']} dependency files")
        if coverage.get("queried") is not None:
            parts.append(f"{coverage['queried']} package(s) checked against public "
                         "vulnerability lists")
    elif tool == "php_audit":
        limits = report.get("scan_limits") or {}
        if limits.get("php_files") is not None:
            parts.append(f"{limits['php_files']} PHP files")
    elif tool == "runtime_check":
        versions = coverage.get("declared_versions")
        if versions:
            parts.append(f"{versions} declared PHP version(s)")
        series = coverage.get("series_checked", 0)
        if series:
            parts.append(f"{series} PHP series checked")
        if coverage.get("cve_checked"):
            parts.append(f"{coverage['cve_checked']} CVE record(s) compared with the declared version")
        if series == 0:
            parts.append("no patch-level check (--online not used)")
    elif tool == "harden_check":
        if isinstance(report.get("score"), (int, float)):
            parts.append(f"host configuration, score {report['score']} out of 100")
    elif tool == "log_triage":
        parts.append("authentication and web logs, for signs of attack")
    elif tool == "advisory_check":
        playbooks = coverage.get("playbooks", 0)
        parts.append(f"{coverage.get('evaluated', 0)} of {playbooks} advisory playbook(s) checked "
                     "against the nginx build and configuration")
        undecided = coverage.get("unknown", 0)
        if undecided:
            parts.append(f"{undecided} could not be decided from this host")
        missing = coverage.get("facts_missing", 0)
        if missing:
            parts.append(f"{missing} fact(s) not collected")
    elif tool == "app_surface":
        if not coverage.get("application_checked"):
            parts.append(f"no application check ({coverage.get('framework', 'unknown framework')}"
                         " is not supported by this version)")
        else:
            routes = coverage.get("route_files", 0)
            mutating = coverage.get("mutating_routes", 0)
            parts.append(f"{coverage.get('framework', 'app')}: "
                         f"{routes} route file(s), {mutating} that change data")
    elif tool == "data_exposure":
        if not coverage.get("supabase_detected"):
            parts.append("no database check (Supabase was not detected)")
        else:
            tables = coverage.get("tables_created", 0)
            exposed = coverage.get("tables_without_rls", 0)
            parts.append(f"database rules: {tables} table(s) created in SQL, "
                         f"{exposed} without row level security")
    if not parts and coverage.get("files_scanned") is not None:
        parts.append(f"{coverage['files_scanned']} files")
    excluded = []
    for key, label in (("files_skipped_examples", "example"),
                       ("files_skipped_tests", "test"),
                       ("manifests_skipped_examples", "example"),
                       ("manifests_skipped_tests", "test")):
        count = coverage.get(key)
        if isinstance(count, int) and count:
            excluded.append(f"{count} {label} file(s)")
    if excluded:
        parts.append("excluded by default: " + ", ".join(dict.fromkeys(excluded)))
    return ", ".join(parts) or "no coverage declared"


def _developer_action(item: dict[str, Any]) -> str:
    return {
        "rotate-credential": "Revoke this credential at the provider and issue a new one. "
                             "Deleting the line is not enough: the old credential keeps working.",
        "patch": "Apply the fix, then confirm it is deployed. Keep a way to roll back.",
        "migrate": "Move to a supported version or component; this one will not be patched.",
        "isolate": "Contain the affected part first, then look for evidence of use.",
        "investigate": "Confirm it is real before changing anything; the evidence is in the file shown.",
        "monitor": "Keep it on the list and watch for changes; no change is needed now.",
        "none": "Nothing to execute. It stays on the list as context.",
    }.get(item.get("action", ""),
          "Decide with someone who knows this part of the app; do not change it blindly.")


def code_text(value: Any, limit: int = 800) -> str:
    """Keeps line breaks: a command the reader cannot copy is not a fix."""
    raw = ANSI_RE.sub("", str(value or ""))
    raw = CONTROL_RE.sub("", raw)
    lines = [line.rstrip() for line in raw.strip().splitlines()]
    return "\n".join(lines).strip()[:limit]


def _developer_place_fix(place: dict[str, Any]) -> list[str]:
    """One fix block per place, carrying every distinct command the checks proposed."""
    lines = [f"**What to do:** {md(_developer_action(place['claims'][0]), 300)}"]
    commands: list[str] = []
    for claim in place["claims"]:
        command = code_text(claim.get("command", ""))
        if command and command not in commands:
            commands.append(command)
    if commands:
        lines += ["", "Suggested fix (nothing was executed — run it only if you approve it):",
                  "", "```", "\n\n".join(commands), "```"]
    return lines


def _developer_checked(assessment: dict[str, Any]) -> list[str]:
    return [
        f"- `{report['tool']}` — {_developer_tool_detail(report)}"
        f" ({report['finished_at'] or 'no date'})"
        for report in assessment["reports"]
    ]


def render_developer_markdown(assessment: dict[str, Any]) -> str:
    """Report for someone who cannot audit the scanner: gaps come first, jargon last."""
    findings = assessment["findings"]
    project = _developer_project(assessment)
    places = _places(findings)

    lines = [
        f"# Security check — {project}",
        "",
        _developer_headline(assessment, places),
        "",
        "## What I checked",
        "",
    ]
    lines += _developer_checked(assessment) or ["- No scanner report was provided."]
    confirmed = assessment["summary"].get("unique_agent_confirmed")
    if confirmed:
        lines.append(f"- {confirmed} finding(s) were confirmed by reading the file at the cited "
                     "line, not by a scanner; the quoted line is in the technical report and can "
                     "be re-read.")

    lines += ["", "## What I did not check", "",
              "Read this before the findings. Everything below can be true while one of "
              "these gaps hides the actual problem.", ""]
    if assessment["not_evaluated"]:
        lines += [f"- {md(note, 240)}" for note in assessment["not_evaluated"][:12]]
    else:
        lines.append("- The reports did not declare their gaps, so this list is incomplete by definition.")
    if assessment["not_observed"]:
        lines += ["", "Also, the data analyzed did not show:", ""]
        lines += [f"- {md(note, 240)}" for note in assessment["not_observed"][:8]]
    if assessment["inferred_findings"]:
        lines += ["", f"- {len(assessment['inferred_findings'])} item(s) came from the agent's reasoning, "
                      "not from a scanner, and were left out of the counts."]

    urgent = [place for place in places if place["severity"] in {"critical", "high"}][:3]
    lines += ["", "## Fix today", ""]
    if not urgent:
        lines += ["Nothing in what was checked is urgent.", ""]
    for index, place in enumerate(urgent, 1):
        claim = place["claims"][0]
        lines += [
            f"### {index}. {SEVERITY_LABEL[place['severity']]} — {md(claim['title'], 200)}",
            "",
        ]
        if claim["evidence"]:
            lines.append("**Where:** " + ", ".join(f"`{md(x, 160)}`" for x in claim["evidence"]))
        consequence = claim["impact"] or claim["plain_explanation"]
        lines += [f"**What happens if you ignore it:** {md(consequence, 400)}"]
        also = place["claims"][1:]
        if also:
            lines += ["", "The same line was also reported as:"]
            for other in also:
                sources = "`, `".join(md(source, 40) for source in other["sources"])
                lines.append(f"- {md(other['title'], 160)} (`{sources}`)")
            lines.append("")
        lines += _developer_place_fix(place)
        lines.append("")

    rest = places[len(urgent):]
    if rest:
        urgent_left = sum(1 for place in rest if place["severity"] in {"critical", "high"})
        lines += ["## The rest", "",
                  "| Severity | What | Where | Confidence |",
                  "|---|---|---|---|"]
        for place in rest:
            claim = place["claims"][0]
            where = ", ".join(claim["evidence"]) or "no structured reference"
            extra = (f" (+{len(place['claims']) - 1} more claim on this line)"
                     if len(place["claims"]) > 1 else "")
            lines.append(
                f"| {SEVERITY_LABEL[place['severity']]} | {md(claim['title'], 160)}{extra} | "
                f"{md(where, 160)} | {md(claim['confidence'], 20)} |")
        if urgent_left:
            lines += ["", f"Rows marked High are urgent too. The report expands the first "
                          f"three urgent places and lists the other {urgent_left} here."]
        lines.append("")

    next_step = (md(_developer_action(places[0]["claims"][0]), 400) if places
                 else "Decide what to check next; the gaps above are the map.")
    lines += ["## Next step", "", next_step, "",
              "Every item that changes your app needs your explicit approval first: "
              "nothing above was executed.",
              "",
              "> No report says an app is safe. This one says what was checked, "
              "what was not, and what to do next.", ""]
    return "\n".join(lines)


def render_markdown(assessment: dict[str, Any]) -> str:
    summary = assessment["summary"]
    lines = [
        "# Security summary for decision",
        "",
        "## Summary for you",
        "",
        summary["headline"],
        "",
        "This document summarizes existing reports; it ran no additional analysis and changed no systems.",
        "",
        "## What the reports found",
        "",
        (f"**Unique findings:** {summary['unique_findings']} · "
         f"**Unique advisories:** {summary['unique_advisories']} · "
         f"**CVEs identified:** {summary['unique_cves']} · "
         f"**KEV findings:** {summary['findings_with_kev']}"),
        "",
        "| Technical severity | Count | How to read it |\n|---|---:|---|",
        f"| Critical | {summary['severity_counts']['critical']} | Requires confirmation and high priority; it does not mean an attack occurred. |",
        f"| High | {summary['severity_counts']['high']} | Investigate before the medium items; validate exposure and use. |",
        f"| Medium | {summary['severity_counts']['medium']} | Confirm the condition and plan handling that fits. |",
        f"| Low | {summary['severity_counts']['low']} | Track it or group it with low-risk fixes. |",
        "",
        "The severity counts include only findings produced by a scanner. Items written by the agent appear in their own section.",
        "",
    ]
    if findings := assessment["findings"]:
        lines += ["## Priorities", ""]
        for index, finding in enumerate(findings[:3], 1):
            lines += [
                f"### {index}. [{SEVERITY_LABEL[finding['severity']]}] {md(finding['title'], 240)}",
                "",
                f"**What it means:** {md(finding['plain_explanation'])}",
                f"**Priority:** {md(finding['priority'])} — {md(finding['priority_explanation'])}",
                f"**Report confidence:** {md(finding['confidence'])}.",
                f"**Report(s):** {', '.join(md(x, 80) for x in finding['sources'])}.",
            ]
            if finding["evidence"]:
                lines.append("**Reference:** " + ", ".join(f"`{md(x, 180)}`" for x in finding["evidence"]))
            if finding["advisory_id"]:
                lines.append(f"**Technical identifier:** `{md(finding['advisory_id'], 80)}`.")
            lines.append("")
        if len(findings) > 3:
            lines += [f"There are {len(findings) - 3} more finding(s) in the technical JSON annex or in the original reports.", ""]
    else:
        lines += ["No finding was included in the reports received. That does not prove the absence of vulnerabilities.", ""]

    if inferred := assessment.get("inferred_findings"):
        lines += [
            "## Written by the agent, not by a scanner",
            "",
            "These items came from reasoning over the reports. They carry no scanner evidence, "
            "stay outside the severity counts and need confirmation before any action.",
            "",
            "| Item | Origin | Category | Report(s) |",
            "|---|---|---|---|",
        ]
        for finding in inferred:
            lines.append(
                f"| {md(finding['title'], 180)} | agent | `{md(finding['category'], 100)}` | "
                f"{md(', '.join(finding['sources']), 80)} |"
            )
        lines.append("")

    lines += ["## Where this summary came from", "", "| Report | Tool | Date | Records | Finding origin | Declared coverage |",
              "|---|---|---|---:|---|---|"]
    for report in assessment["reports"]:
        coverage = report["coverage"] or {}
        coverage_text = []
        if "dependencies" in coverage:
            coverage_text.append(f"{coverage['dependencies']} dependencies")
        if "manifests_found" in coverage:
            coverage_text.append(
                f"{coverage.get('manifests_parsed', '?')}/{coverage['manifests_found']} manifests read")
        if "files_scanned" in coverage:
            coverage_text.append(f"{coverage['files_scanned']} files read")
        limits = report.get("scan_limits") or {}
        if limits.get("php_files") is not None:
            coverage_text.append(f"{limits['php_files']} PHP files")
        if isinstance(report.get("score"), (int, float)):
            coverage_text.append(f"host score {report['score']} (partial coverage possible)")
        lines.append(
            f"| {md(report['label'], 80)} | {md(report['tool'], 80)} | "
            f"{md(report['finished_at'] or 'no date', 40)} | {report['finding_records']} | "
            f"{'declared' if report.get('provenance_declared') else 'not declared'} | "
            f"{md('; '.join(coverage_text) or 'see annex / original report', 160)} |"
        )
    lines += ["", "## What has not been assessed yet", ""]
    if assessment["not_evaluated"]:
        lines.extend(f"- {md(note, 240)}" for note in assessment["not_evaluated"][:12])
    else:
        lines.append("The reports received did not declare structured gaps in this section.")
    lines += ["", "## What was not observed in the data analyzed", ""]
    if assessment["not_observed"]:
        lines.extend(f"- {md(note, 240)}" for note in assessment["not_observed"][:12])
    else:
        lines.append("The reports did not bring structured 'not observed' items.")
    lines += ["", "## Next safe step", "", md(summary["next_step"]), "",
              "Before updating dependencies, changing configuration or rotating credentials, confirm the affected environment, compatibility and authorization.",
              "", "## Limits of this summary", ""]
    lines.extend(f"- {md(note, 260)}" for note in assessment["limitations"])
    lines += ["", "## Summarized technical annex", "", "| Priority | Finding | Category | Occurrences | Reference evidence |",
              "|---|---|---|---:|---|"]
    for finding in findings:
        refs = ", ".join(finding["evidence"]) or "no structured reference"
        lines.append(
            f"| {SEVERITY_LABEL[finding['severity']]} | {md(finding['title'], 180)} | "
            f"`{md(finding['category'], 100)}` | {finding['occurrences']} | {md(refs, 200)} |"
        )
    lines += ["", "> For the complete evidence, sources and redacted excerpts, consult the original JSON report. This summary does not replace those records.", ""]
    return "\n".join(lines)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="assessment_report.py",
        description="Summarizes Gaara JSON reports into an understandable decision.",
        epilog="Only reads the JSON files provided; it runs no scanners and does not access the network.",
    )
    parser.add_argument("--input", action="append", required=True, metavar="[LABEL=]FILE.json",
                        help="existing JSON report; repeat to combine analyses")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--audience", choices=("analyst", "developer"), default="analyst",
                        help="developer puts the gaps before the findings and drops the jargon")
    parser.add_argument("--output", help="output file; default: stdout")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        reports = [load_report(spec) for spec in args.input]
        labels = [label.lower() for label, _ in reports]
        if len(set(labels)) != len(labels):
            raise ValueError("--input labels must be unique")
        assessment = build_assessment(reports, audience=args.audience)
        if args.format == "md":
            output = (render_developer_markdown(assessment) if args.audience == "developer"
                      else render_markdown(assessment))
        else:
            output = json.dumps(assessment, ensure_ascii=False, indent=2)
        if args.output:
            Path(args.output).write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
        return 0
    except (OSError, ValueError) as exc:
        print(f"could not build the summary: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
