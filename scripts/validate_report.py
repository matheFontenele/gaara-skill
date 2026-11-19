#!/usr/bin/env python3
"""validate_report.py — refuses a Gaara report that cannot be backed by evidence.

A Gaara report is a claim about someone's system. This checker answers one
question before the report circulates: can every assertion be traced back to an
artifact? It reads only the JSON files given, runs no scanner, opens no host and
uses no network.

What it verifies:

- the schema version and the mandatory blocks (`scan`, `findings`, `summary`);
- `origin` on every finding (schema 1.2): `script` or `inferred`;
- severity, confidence, category and action against the closed lists;
- at least one evidence item per finding, each with a `locator`;
- advisory/API evidence with a direct URL and a retrieval date;
- every CVE/GHSA cited in the narrative appears somewhere in the evidence;
- `summary.counts` adds up, and counts only script-origin findings;
- correlations point to findings that exist;
- a finding written by the agent never carries an action that changes the system.

Usage:
    python3 validate_report.py report.json
    python3 validate_report.py --input report.json --input other.json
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

SCHEMA_VERSIONS = {"1.0", "1.1", "1.2"}
SEVERITIES = ("critical", "high", "medium", "low")
CONFIDENCES = ("high", "medium", "low")
ORIGINS = ("script", "inferred")
SOURCE_TYPES = {"log", "code", "command", "api", "advisory"}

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


def validate_finding(finding: Any, position: int, *, require_origin: bool,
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
    if require_origin and origin not in ORIGINS:
        errors.append(f"{label}: missing or invalid origin (schema 1.2)")
    elif origin and origin not in ORIGINS:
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

    unbacked = narrative_tokens(finding) - backed_tokens(finding)
    for token_id in sorted(unbacked):
        errors.append(f"{label}: {token_id} cited without evidence reference")

    return fid or label


def validate_report(report: Any) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(report, dict):
        return ["the JSON root must be an object"], warnings

    schema_version = text(report.get("schema_version")).strip()
    if schema_version not in SCHEMA_VERSIONS:
        errors.append(f"unsupported schema_version ({schema_version or 'empty'})")
    require_origin = schema_version == "1.2"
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

    findings = report.get("findings")
    if not isinstance(findings, list):
        errors.append("findings is not a list")
        findings = []

    seen: set[str] = set()
    script_total = 0
    inferred_total = 0
    for position, finding in enumerate(findings, 1):
        validate_finding(finding, position, require_origin=require_origin,
                         seen=seen, errors=errors, warnings=warnings)
        if not isinstance(finding, dict):
            continue
        origin = text(finding.get("origin")).strip().lower()
        if origin == "inferred":
            inferred_total += 1
        else:
            script_total += 1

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
                elif shown != script_total:
                    errors.append(f"summary.listing.shown is {shown}, but {script_total} script finding(s) are listed")
                elif not invalid and sum(counts[level] for level in SEVERITIES) != total:
                    errors.append("summary.counts does not match summary.listing.total")
            if invalid:
                errors.append("summary.counts values must be integers")
            elif listing is None and sum(counts[level] for level in SEVERITIES) != script_total:
                errors.append(
                    "summary.counts does not match the script-origin findings "
                    f"({sum(counts[level] for level in SEVERITIES)} in counts, {script_total} in findings)"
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

    if inferred_total:
        warnings.append(
            f"{inferred_total} finding(s) written by the agent; "
            f"excluded from counts and requiring confirmation"
        )
    return errors, warnings


def describe(report: Any, path: Path) -> dict[str, Any]:
    data = report if isinstance(report, dict) else {}
    findings = data.get("findings") if isinstance(data.get("findings"), list) else []
    origins = {"script": 0, "inferred": 0, "undeclared": 0}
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
        epilog="Read-only: opens only the JSON files given, runs no scanner and uses no network.",
    )
    parser.add_argument("files", nargs="*", help="Gaara JSON report")
    parser.add_argument("--input", action="append", default=[], metavar="FILE.json",
                        help="report to validate; repeatable")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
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
        errors, warnings = validate_report(report)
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
                origin_text = (f" · script {origins['script']} · inferred {origins['inferred']}"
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
