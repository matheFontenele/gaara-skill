#!/usr/bin/env python3
"""validate_report.py — refuses a Gaara report that cannot be backed by evidence.

A Gaara report is a claim about someone's system. This checker answers one
question before the report circulates: can every assertion be traced back to an
artifact? It reads only the JSON files given, runs no scanner, opens no host and
uses no network.

What it verifies:

- the schema version and the mandatory blocks (`scan`, `findings`, `summary`);
- `origin` on every finding (schema 1.2+): `script`, `agent-confirmed` (1.3) or
  `inferred`;
- severity, confidence, category and action against the closed lists;
- at least one evidence item per finding, each with a `locator`;
- advisory/API evidence with a direct URL and a retrieval date;
- every CVE/GHSA cited in the narrative appears somewhere in the evidence;
- `summary.counts` adds up, and covers the observed findings only (`script`, and
  `agent-confirmed` from 1.3); reasoning stays outside;
- an `agent-confirmed` finding carries a code/command evidence item with a line
  locator and a non-empty excerpt; with `--root <dir>` the excerpt is re-read
  against the file at `source:locator`, so the quote cannot be invented;
- correlations point to findings that exist;
- a finding written by the agent's reasoning never carries an action that
  changes the system.

Usage:
    python3 validate_report.py report.json
    python3 validate_report.py --input report.json --input other.json
    python3 validate_report.py report.json --root /path/to/project
    python3 validate_report.py report.json --json

Exit codes: 0 valid | 1 invalid | 2 usage or unreadable file.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import urlparse

VERSION = "1.0.0"
MAX_INPUT_BYTES = 64 * 1024 * 1024

SCHEMA_VERSIONS = {"1.0", "1.1", "1.2", "1.3", "1.4"}
SEVERITIES = ("critical", "high", "medium", "low")
CONFIDENCES = ("high", "medium", "low")
ORIGINS_12 = ("script", "inferred")
ORIGINS = ("script", "agent-confirmed", "inferred")
COUNTED = {"script", "agent-confirmed"}
# Duplicated deliberately, like CLOSED_CATEGORIES: the validator must not
# inherit a producer's classification mistake.
FINDING_TYPES = {
    "vulnerability_finding", "potential_vulnerability", "environment_observation",
    "credential_finding", "default_credential", "informational",
    "intentional_vulnerability", "coverage_gap", "not_applicable",
}
VALIDATION_STATUSES = {"unvalidated", "evidence_backed", "confirmed"}
EXPLOITABILITIES = {"not_assessed", "plausible", "constrained", "demonstrated"}
ENVIRONMENT_SCOPES = {
    "repository", "declared_deployment", "container_image",
    "deployed_host", "runtime_process", "agent_runtime", "unknown",
}
RUNTIME_STATUSES = {"verified", "unverified", "not_running"}
COVERAGE_ACTIONS = {"none", "monitor", "investigate", "escalate"}
INFORMATIONAL_ACTIONS = {"none", "monitor", "investigate", "migrate"}
LAB_ACTIONS = {"none", "monitor", "escalate"}
SOURCE_TYPES = {"log", "code", "command", "api", "advisory"}
CODE_TYPES = {"code", "command"}
# `34`, `line 34`, `lines 34-51`, `config/app.php:34`: the number is what makes
# a code locator re-readable. A bare file name is not a locator.
LINE_RE = re.compile(r"\d+")
RANGE_RE = re.compile(r"(\d+)\s*[-–]\s*(\d+)")
# A redacted excerpt keeps the surrounding statement and hides the value. The
# verifier matches the literal segments and ignores the masked runs, so a
# redacted quote is still checkable — and a fully masked one is not.
REDACTION_RE = re.compile(r"(?:[*]{2,}|…+|\[redacted\]|<redacted>)", re.IGNORECASE)
MIN_QUOTE_CHARS = 3

ACTIONS = {
    "none", "monitor", "investigate", "escalate",
    "ban", "unban", "isolate", "patch", "migrate", "rotate-credential",
}
NO_APPROVAL = {"none", "monitor", "investigate", "escalate"}

CATEGORY_PREFIXES = {
    "detection", "posture", "cve", "supply-chain", "legacy", "code", "ir", "meta",
}
# Deliberately duplicated instead of imported: the validator must not inherit a
# producer's mistake. `tests/test_validate_report.py` fails if the lists diverge.
CLOSED_CATEGORIES = {
    "detection/ssh-brute-force",
    "detection/credential-stuffing",
    "detection/scan-enumeration",
    "detection/path-traversal",
    "detection/rce-runtime",
    "detection/sql-injection",
    "detection/upload-webshell",
    "detection/cryptomining",
    "detection/exfiltration-c2",
    "detection/api-abuse",
    "detection/prompt-injection",
    "posture/ssh-config",
    "posture/firewall",
    "posture/permissions",
    "posture/tls",
    "posture/secrets",
    "posture/docker",
    "posture/updates",
    "cve/exposure",
    "cve/patch-state",
    "supply-chain/known-vulnerability",
    "supply-chain/inventory-gap",
    "supply-chain/unpinned-dependency",
    "supply-chain/docker-base-image",
    "supply-chain/os-package",
    "supply-chain/image-vulnerability",
    "legacy/eol-runtime",
    "legacy/unsupported-dependency",
    "legacy/migration-blocker",
    "code/rce",
    "code/injection",
    "code/upload",
    "code/secret-committed",
    "code/missing-auth",
    "code/insecure-config",
    "code/data-exposure",
    "ir/persistence",
    "ir/lateral-movement",
    "ir/evidence-integrity",
    "meta/prompt-injection-attempt",
    "meta/baseline-poisoning",
}
CATEGORY_RE = re.compile(r"^[a-z][a-z-]*/[a-z0-9][a-z0-9._-]*$")
CVE_CATEGORY_RE = re.compile(r"^cve/cve-\d{4}-\d{4,}$", re.IGNORECASE)
FINDING_ID_RE = re.compile(r"^F-\d{3,}$")
CVE_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b",
    re.IGNORECASE,
)
EXCERPT_MAX = 500


def text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def tokens(value: str) -> set[str]:
    return {match.group(0).upper() for match in CVE_RE.finditer(value)}


def flatten_text(value: Any) -> str:
    """Collects every string under a structure, for token comparison."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(flatten_text(item) for item in value.values())
    if isinstance(value, (list, tuple, set)):
        return " ".join(flatten_text(item) for item in value)
    if isinstance(value, (int, float, bool)):
        return ""
    return ""


def narrative_tokens(finding: dict[str, Any]) -> set[str]:
    """Identifiers asserted in prose — these are the ones that need backing."""
    recommendation = finding.get("recommendation") or {}
    fields: list[Any] = [
        finding.get("title"),
        finding.get("impact"),
        finding.get("false_positive_notes"),
        recommendation.get("command") if isinstance(recommendation, dict) else "",
        recommendation.get("target") if isinstance(recommendation, dict) else "",
        recommendation.get("rollback") if isinstance(recommendation, dict) else "",
    ]
    found: set[str] = set()
    for field in fields:
        found |= tokens(flatten_text(field))
    return found


def has_external_evidence(finding: dict[str, Any]) -> bool:
    evidence = finding.get("evidence")
    if not isinstance(evidence, list):
        return False
    for item in evidence:
        if not isinstance(item, dict):
            continue
        if text(item.get("source_type")).strip().lower() in {"advisory", "api"} \
                and text(item.get("url")).strip() and text(item.get("retrieved_at")).strip():
            return True
    return False


def backed_tokens(finding: dict[str, Any]) -> set[str]:
    """Identifiers the report ties to an artifact, a category or an advisory field."""
    observations = finding.get("observations") or {}
    probes: list[Any] = [
        finding.get("advisory_id"),
        finding.get("advisories"),
        evidence_fields(finding),
    ]
    # The category is a label the author chose, so it backs a CVE only when the
    # finding also carries advisory/API evidence with a URL and a date.
    if has_external_evidence(finding):
        probes.append(finding.get("category"))
    if isinstance(observations, dict):
        probes.append(observations.get("aliases"))
        probes.append(observations.get("advisory_id"))
        probes.append(observations.get("advisory"))
    found: set[str] = set()
    for probe in probes:
        found |= tokens(flatten_text(probe))
    return found


def evidence_fields(finding: dict[str, Any]) -> str:
    chunks: list[str] = []
    evidence = finding.get("evidence")
    if not isinstance(evidence, list):
        return ""
    for item in evidence:
        if not isinstance(item, dict):
            continue
        for key in ("source", "locator", "excerpt", "url"):
            chunks.append(flatten_text(item.get(key)))
    return " ".join(chunks)


def is_http(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def line_span(locator: str) -> tuple[int, int] | None:
    """The line or line range in a locator — the last number group wins."""
    matches = list(re.finditer(r"(\d+)(?:\s*[-–]\s*(\d+))?", locator))
    if not matches:
        return None
    match = matches[-1]
    start = int(match.group(1))
    end = int(match.group(2) or start)
    return (min(start, end), max(start, end))


def code_evidence(finding: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = finding.get("evidence")
    if not isinstance(evidence, list):
        return []
    return [item for item in evidence
            if isinstance(item, dict)
            and text(item.get("source_type")).strip().lower() in CODE_TYPES]


def _normalize(value: str) -> str:
    return " ".join(value.split())


def verify_code_evidence(root: Path, item: dict[str, Any]) -> str | None:
    """Re-reads the cited lines and matches the quote. Returns a problem or None."""
    source = text(item.get("source")).strip()
    locator = text(item.get("locator")).strip()
    excerpt = text(item.get("excerpt")).strip()
    if Path(source).is_absolute() or source.startswith("~"):
        return f"code evidence must use a path relative to --root ({source})"
    span = line_span(locator)
    if span is None:
        return f"code locator without a line number ({locator or 'empty'})"
    root_resolved = root.resolve()
    try:
        resolved = (root_resolved / source).resolve()
    except OSError as exc:
        return f"could not resolve {source}: {exc}"
    if resolved != root_resolved and root_resolved not in resolved.parents:
        return f"{source} resolves outside --root"
    if not resolved.is_file():
        return f"{source} not found under --root"
    try:
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return f"could not read {source}: {exc}"
    start, end = span
    if start < 1 or end > len(lines):
        return f"{source}:{start}-{end} is outside the file ({len(lines)} line(s))"
    haystack = _normalize(" ".join(lines[start - 1:end]))
    segments = [_normalize(part) for part in REDACTION_RE.split(excerpt)]
    segments = [part for part in segments if len(part) >= MIN_QUOTE_CHARS]
    if not segments:
        return f"{source}:{locator}: the excerpt is entirely redacted, so it proves nothing"
    cursor = 0
    for segment in segments:
        position = haystack.find(segment, cursor)
        if position < 0:
            return f"{source}:{locator}: the excerpt does not match the file text"
        cursor = position + len(segment)
    return None


def readable_excerpt(value: str) -> bool:
    """Whether a quote keeps enough literal text to be re-read after redaction."""
    return any(len(_normalize(part)) >= MIN_QUOTE_CHARS
               for part in REDACTION_RE.split(value))


def check_agent_evidence(finding: dict[str, Any], label: str, errors: list[str]) -> None:
    """An agent-confirmed finding must quote something a reader can re-open."""
    items = code_evidence(finding)
    if not items:
        errors.append(f"{label}: agent-confirmed without a code or command evidence item")
        return
    usable = False
    for item in items:
        excerpt = text(item.get("excerpt")).strip()
        if not excerpt:
            continue
        if not readable_excerpt(excerpt):
            errors.append(f"{label}: the excerpt is entirely redacted, so it proves nothing")
            continue
        source_type = text(item.get("source_type")).strip().lower()
        if source_type == "code" and line_span(text(item.get("locator"))) is None:
            errors.append(f"{label}: code evidence without a line in the locator — "
                          "the claim cannot be re-read")
            continue
        usable = True
    if not usable:
        errors.append(f"{label}: agent-confirmed without an excerpt that can be re-read")


def validate_finding(finding: Any, position: int, *, require_origin: bool,
                     allowed_origins: Sequence[str], schema_version: str,
                     scan_context: str | None,
                     seen: set[str], errors: list[str], warnings: list[str]) -> str | None:
    if not isinstance(finding, dict):
        errors.append(f"finding #{position}: not an object")
        return None

    fid = text(finding.get("id")).strip()
    label = fid or f"#{position}"
    if not fid:
        errors.append(f"{label}: missing id")
    elif not FINDING_ID_RE.match(fid):
        errors.append(f"{label}: id outside the F-NNN pattern")
    elif fid in seen:
        errors.append(f"{label}: duplicated id")
    else:
        seen.add(fid)

    for field in ("title", "impact"):
        if not text(finding.get(field)).strip():
            warnings.append(f"{label}: empty {field}")

    category = text(finding.get("category")).strip()
    if not category:
        errors.append(f"{label}: missing category")
    else:
        prefix = category.split("/", 1)[0]
        if prefix not in CATEGORY_PREFIXES:
            errors.append(f"{label}: prefix outside the taxonomy ({prefix})")
        elif not CATEGORY_RE.match(category):
            errors.append(f"{label}: malformed category ({category})")
        elif category not in CLOSED_CATEGORIES and not CVE_CATEGORY_RE.match(category):
            errors.append(f"{label}: category outside the closed list ({category})")

    severity = text(finding.get("severity")).strip().lower()
    if severity not in SEVERITIES:
        errors.append(f"{label}: invalid severity ({severity or 'empty'})")
    confidence = text(finding.get("confidence")).strip().lower()
    if confidence not in CONFIDENCES:
        errors.append(f"{label}: invalid confidence ({confidence or 'empty'})")

    origin = text(finding.get("origin")).strip().lower()
    if require_origin and origin not in allowed_origins:
        if origin == "agent-confirmed":
            errors.append(f"{label}: origin agent-confirmed requires schema 1.3")
        else:
            errors.append(f"{label}: missing or invalid origin (schema 1.2)")
    elif origin and origin not in allowed_origins:
        if origin == "agent-confirmed":
            errors.append(f"{label}: origin agent-confirmed requires schema 1.3")
        else:
            errors.append(f"{label}: invalid origin ({origin})")

    evidence = finding.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        errors.append(f"{label}: no evidence")
    else:
        for index, item in enumerate(evidence, 1):
            if not isinstance(item, dict):
                errors.append(f"{label}: evidence {index} is not an object")
                continue
            if not text(item.get("source")).strip():
                errors.append(f"{label}: evidence {index} without source")
            if not text(item.get("locator")).strip():
                errors.append(f"{label}: evidence {index} without locator — unverifiable")
            excerpt = text(item.get("excerpt"))
            if len(excerpt) > EXCERPT_MAX:
                errors.append(f"{label}: evidence {index} excerpt above {EXCERPT_MAX} characters")
            source_type = text(item.get("source_type")).strip().lower()
            if source_type and source_type not in SOURCE_TYPES:
                errors.append(f"{label}: evidence {index} invalid source_type ({source_type})")
            if source_type in {"advisory", "api"}:
                url = text(item.get("url")).strip()
                if not url:
                    errors.append(f"{label}: {source_type} evidence without url")
                elif not is_http(url):
                    errors.append(f"{label}: {source_type} evidence with a non-http url")
                if not text(item.get("retrieved_at")).strip():
                    errors.append(f"{label}: {source_type} evidence without retrieved_at")

    recommendation = finding.get("recommendation") or {}
    if not isinstance(recommendation, dict):
        errors.append(f"{label}: recommendation is not an object")
        recommendation = {}
    action = text(recommendation.get("action")).strip().lower()
    if action not in ACTIONS:
        errors.append(f"{label}: invalid action ({action or 'empty'})")
    elif action not in NO_APPROVAL:
        if recommendation.get("requires_approval") is not True:
            errors.append(f"{label}: action that changes the system without requires_approval")
        if not text(recommendation.get("rollback")).strip():
            errors.append(f"{label}: action that changes the system without rollback")
    if origin == "inferred" and action not in NO_APPROVAL:
        errors.append(f"{label}: inferred finding cannot carry an action that changes the system")

    finding_type = text(finding.get("finding_type")).strip().lower()
    validation_status = text(finding.get("validation_status")).strip().lower()
    exploitability = text(finding.get("exploitability")).strip().lower()
    environment_scope = text(finding.get("environment_scope")).strip().lower()
    if schema_version == "1.4":
        if finding_type not in FINDING_TYPES:
            errors.append(f"{label}: missing or invalid finding_type (schema 1.4)")
        if validation_status not in VALIDATION_STATUSES:
            errors.append(f"{label}: missing or invalid validation_status (schema 1.4)")
        if environment_scope not in ENVIRONMENT_SCOPES:
            errors.append(f"{label}: missing or invalid environment_scope (schema 1.4)")
    else:
        if finding_type and finding_type not in FINDING_TYPES:
            errors.append(f"{label}: invalid finding_type ({finding_type})")
        if validation_status and validation_status not in VALIDATION_STATUSES:
            errors.append(f"{label}: invalid validation_status ({validation_status})")
        if environment_scope and environment_scope not in ENVIRONMENT_SCOPES:
            errors.append(f"{label}: invalid environment_scope ({environment_scope})")
    if exploitability and exploitability not in EXPLOITABILITIES:
        errors.append(f"{label}: invalid exploitability ({exploitability})")
    if finding_type:
        if finding_type == "potential_vulnerability" and validation_status == "confirmed":
            errors.append(f"{label}: potential_vulnerability cannot be confirmed")
        if finding_type == "coverage_gap" and action and action not in COVERAGE_ACTIONS:
            errors.append(f"{label}: coverage_gap cannot carry action {action}")
        if finding_type == "vulnerability_finding" and exploitability == "demonstrated" \
                and validation_status != "confirmed":
            errors.append(f"{label}: demonstrated exploitability requires validation_status confirmed")
        if finding_type == "intentional_vulnerability":
            if scan_context != "intentional-lab":
                errors.append(f"{label}: intentional_vulnerability requires scan.context intentional-lab")
            if environment_scope and environment_scope != "repository":
                errors.append(f"{label}: intentional_vulnerability must stay in repository scope")
            if action and action not in LAB_ACTIONS:
                errors.append(f"{label}: intentional_vulnerability cannot carry action {action}")
        if finding_type in {"informational", "not_applicable"} and action and action not in INFORMATIONAL_ACTIONS:
            errors.append(f"{label}: {finding_type} cannot carry action {action}")
        if finding_type == "not_applicable" and action and action != "none":
            errors.append(f"{label}: not_applicable must use action none")
        if origin == "inferred" and finding_type not in {
                "potential_vulnerability", "environment_observation",
                "coverage_gap", "informational", "not_applicable"}:
            errors.append(f"{label}: inferred finding cannot be {finding_type}")

    unbacked = narrative_tokens(finding) - backed_tokens(finding)
    for token_id in sorted(unbacked):
        errors.append(f"{label}: {token_id} cited without evidence reference")

    return fid or label


def validate_report(report: Any, code_root: Path | None = None) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(report, dict):
        return ["the JSON root must be an object"], warnings

    schema_version = text(report.get("schema_version")).strip()
    if schema_version not in SCHEMA_VERSIONS:
        errors.append(f"unsupported schema_version ({schema_version or 'empty'})")
    require_origin = schema_version in {"1.2", "1.3", "1.4"}
    allowed_origins = ORIGINS if schema_version in {"1.3", "1.4"} else ORIGINS_12
    if schema_version in {"1.0", "1.1"}:
        warnings.append("schema before 1.2: finding origin is not declared")

    scan = report.get("scan")
    if not isinstance(scan, dict):
        errors.append("missing scan block")
        scan = {}
    else:
        if not text(scan.get("tool")).strip():
            errors.append("scan.tool is empty")
        for field in ("started_at", "finished_at"):
            if not text(scan.get(field)).strip():
                errors.append(f"scan.{field} is empty")
        if not isinstance(scan.get("sources"), list):
            errors.append("scan.sources is not a list")
        if not isinstance(scan.get("limits"), dict):
            errors.append("scan.limits is not an object")

    scan_context = text(scan.get("context")).strip().lower() or None
    findings = report.get("findings")
    if not isinstance(findings, list):
        errors.append("findings is not a list")
        findings = []

    seen: set[str] = set()
    counted_total = 0
    inferred_total = 0
    agent_total = 0
    unverified_quotes = 0
    for position, finding in enumerate(findings, 1):
        validate_finding(finding, position, require_origin=require_origin,
                         allowed_origins=allowed_origins, schema_version=schema_version,
                         scan_context=scan_context,
                         seen=seen, errors=errors, warnings=warnings)
        if not isinstance(finding, dict):
            continue
        origin = text(finding.get("origin")).strip().lower()
        label = text(finding.get("id")).strip() or f"#{position}"
        if origin == "agent-confirmed":
            agent_total += 1
            check_agent_evidence(finding, label, errors)
            for item in code_evidence(finding):
                if text(item.get("excerpt")).strip() and \
                        text(item.get("source_type")).strip().lower() == "code":
                    if code_root is None:
                        unverified_quotes += 1
                    else:
                        problem = verify_code_evidence(code_root, item)
                        if problem:
                            errors.append(f"{label}: {problem}")
        if origin == "inferred":
            inferred_total += 1
        else:
            counted_total += 1

    summary = report.get("summary")
    if not isinstance(summary, dict):
        errors.append("missing summary block")
        summary = {}
    else:
        verdict = text(summary.get("verdict")).strip().lower()
        if verdict not in {"stable", "attention", "incident"}:
            errors.append(f"invalid verdict ({verdict or 'empty'})")
        counts = summary.get("counts")
        if not isinstance(counts, dict):
            errors.append("summary.counts is not an object")
            counts = {}
        else:
            for level in SEVERITIES:
                if level not in counts:
                    errors.append(f"summary.counts missing {level}")
            unknown = set(counts) - set(SEVERITIES)
            if unknown:
                errors.append(f"summary.counts has unknown levels: {', '.join(sorted(unknown))}")
            invalid = [level for level in SEVERITIES if not isinstance(counts.get(level), int)]
            listing = summary.get("listing")
            if listing is not None:
                if not isinstance(listing, dict):
                    errors.append("summary.listing is not an object")
                    listing = {}
                total, shown = listing.get("total"), listing.get("shown")
                if not isinstance(total, int) or not isinstance(shown, int):
                    errors.append("summary.listing total and shown must be integers")
                elif shown > total:
                    errors.append("summary.listing shown exceeds total")
                elif shown != counted_total:
                    errors.append(f"summary.listing.shown is {shown}, but {counted_total} observed finding(s) are listed")
                elif not invalid and sum(counts[level] for level in SEVERITIES) != total:
                    errors.append("summary.counts does not match summary.listing.total")
            if invalid:
                errors.append("summary.counts values must be integers")
            elif listing is None and sum(counts[level] for level in SEVERITIES) != counted_total:
                errors.append(
                    "summary.counts does not match the observed findings "
                    f"({sum(counts[level] for level in SEVERITIES)} in counts, {counted_total} in findings)"
                )
            elif listing is None and all(isinstance(counts.get(level), int) for level in SEVERITIES):
                expected = {level: 0 for level in SEVERITIES}
                for finding in findings:
                    if not isinstance(finding, dict):
                        continue
                    if text(finding.get("origin")).strip().lower() == "inferred":
                        continue
                    level = text(finding.get("severity")).strip().lower()
                    if level in expected:
                        expected[level] += 1
                for level in SEVERITIES:
                    if counts.get(level) != expected[level]:
                        errors.append(
                            f"summary.counts.{level} is {counts.get(level)}, "
                            f"but {expected[level]} finding(s) have that severity"
                        )
            if verdict == "stable" and (counts.get("critical") or counts.get("high")):
                errors.append("verdict stable contradicts a critical/high count")

        correlations = summary.get("correlations", [])
        if not isinstance(correlations, list):
            errors.append("summary.correlations is not a list")
        else:
            for correlation in correlations:
                if not isinstance(correlation, dict):
                    continue
                for reference in correlation.get("findings", []) or []:
                    if reference not in seen:
                        errors.append(f"correlation references an unknown finding ({reference})")

        if not isinstance(summary.get("not_observed"), list):
            warnings.append("summary.not_observed is not a list")

        runtime = summary.get("runtime")
        if runtime is not None:
            if not isinstance(runtime, dict):
                errors.append("summary.runtime is not an object")
            else:
                for key in ("declared_runtime", "composer_platform_runtime", "image_runtime"):
                    if key in runtime and not isinstance(runtime[key], list):
                        errors.append(f"summary.runtime.{key} is not a list")
                status = text(runtime.get("runtime_verification_status")).strip().lower()
                if status not in RUNTIME_STATUSES:
                    errors.append(f"summary.runtime invalid status ({status or 'empty'})")
                observed = runtime.get("observed_runtime")
                if status == "verified":
                    if not isinstance(observed, dict) \
                            or not text(observed.get("version")).strip() \
                            or not text(observed.get("provenance")).strip():
                        errors.append(
                            "summary.runtime verified requires observed_runtime.version and provenance")
                for image in runtime.get("image_runtime") or []:
                    if not isinstance(image, dict):
                        errors.append("summary.runtime.image_runtime item is not an object")
                        continue
                    version = text(image.get("version")).strip()
                    basis = text(image.get("version_basis")).strip().lower()
                    digest = text(image.get("digest")).strip()
                    tag = text(image.get("tag")).strip()
                    if version and basis != "tag":
                        errors.append("summary.runtime image version requires version_basis tag")
                    if not version and basis:
                        errors.append("summary.runtime image version_basis without a version")
                    if digest and not tag and version:
                        errors.append("summary.runtime digest-only image must not claim a version")

    if inferred_total:
        warnings.append(
            f"{inferred_total} finding(s) written by the agent's reasoning; "
            f"excluded from counts and requiring confirmation"
        )
    if agent_total and unverified_quotes:
        warnings.append(
            f"{agent_total} agent-confirmed finding(s), {unverified_quotes} code quote(s) "
            "not re-read; pass --root <directory> to verify the cited lines"
        )
    return errors, warnings


def describe(report: Any, path: Path) -> dict[str, Any]:
    data = report if isinstance(report, dict) else {}
    findings = data.get("findings") if isinstance(data.get("findings"), list) else []
    origins = {"script": 0, "agent-confirmed": 0, "inferred": 0, "undeclared": 0}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        origin = text(finding.get("origin")).strip().lower()
        origins[origin if origin in ORIGINS else "undeclared"] += 1
    scan = data.get("scan") if isinstance(data.get("scan"), dict) else {}
    return {
        "path": str(path),
        "tool": text(scan.get("tool")),
        "schema_version": text(data.get("schema_version")),
        "findings": len(findings),
        "origins": origins,
    }


def load(path: Path) -> Any:
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"{path}: file above the {MAX_INPUT_BYTES}-byte limit")
    return json.loads(path.read_text(encoding="utf-8"))


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="validate_report.py",
        description="Checks whether a Gaara JSON report can be backed by its evidence.",
        epilog=("Read-only: opens the JSON files given and, with --root, the source files "
                "they cite; runs no scanner and uses no network."),
    )
    parser.add_argument("files", nargs="*", help="Gaara JSON report")
    parser.add_argument("--input", action="append", default=[], metavar="FILE.json",
                        help="report to validate; repeatable")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--root", default=None, metavar="DIR",
                        help="project directory used to re-read agent-confirmed code quotes")
    parser.add_argument("--quiet", action="store_true", help="only the exit code")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    paths: list[Path] = [Path(name) for name in [*args.files, *args.input]]
    if not paths:
        print("error: no report given", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    invalid = False
    unreadable = False
    code_root = Path(args.root) if args.root else None
    if code_root is not None and not code_root.is_dir():
        print(f"error: --root is not a directory ({code_root})", file=sys.stderr)
        return 2
    for path in paths:
        try:
            report = load(path)
        except json.JSONDecodeError as exc:
            unreadable = True
            results.append({"path": str(path), "valid": False,
                            "errors": [f"invalid JSON: {exc}"], "warnings": []})
            continue
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            unreadable = True
            results.append({"path": str(path), "valid": False,
                            "errors": [f"could not read the file: {exc}"], "warnings": []})
            continue
        errors, warnings = validate_report(report, code_root)
        valid = not errors
        invalid = invalid or not valid
        results.append({**describe(report, path), "valid": valid,
                        "errors": errors, "warnings": warnings})

    if args.json:
        print(json.dumps({"valid": not invalid and not unreadable, "reports": results},
                         ensure_ascii=False, indent=2))
    elif not args.quiet:
        for result in results:
            state = "VALID" if result["valid"] else "INVALID"
            origin_text = ""
            if "origins" in result:
                origins = result["origins"]
                origin_text = (f" · script {origins['script']}"
                               f" · agent-confirmed {origins['agent-confirmed']}"
                               f" · inferred {origins['inferred']}"
                               f" · undeclared {origins['undeclared']}")
            print(f"{state}  {result['path']}{origin_text}")
            for warning in result["warnings"]:
                print(f"  warning: {warning}")
            for error in result["errors"]:
                print(f"  error: {error}")

    if unreadable:
        return 2
    return 1 if invalid else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
