#!/usr/bin/env python3
"""app_surface.py — checks the parts of a web app that are usually missing.

The target is a repository, not a server: the checks look for the mistakes that
survive code review because nothing fails when they are wrong — a route that
changes data with no authentication, CORS open to every origin, a secret placed
in a variable that ships to the browser.

Scope is deliberately narrow. The script understands the Next.js App Router. It
does not guess about frameworks it does not know: it says so and runs nothing.
A confident wrong answer costs more than no answer here, because the reader
cannot check the output.

Every finding is a **signal to confirm**, not a demonstration of exploitability:
authentication may live in middleware, and CORS may be intentional. The report
says which of those was checked and which was not.

Usage:
    python3 app_surface.py .
    python3 app_surface.py . --format md
    python3 app_surface.py . --format json --output /tmp/app.json

Exit codes: 0 no high/critical finding | 1 error | 2 usage | 3 high/critical finding.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import sys
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import log_triage as triage  # noqa: E402

SCHEMA_VERSION = triage.SCHEMA_VERSION
TOOL = "app_surface"
GAARA_VERSION = "3.10.0"
TOOL_VERSION = "1.0.0"

MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 20000
LINE_MAX = 4000
EXCERPT_MAX = triage.EXCERPT_MAX
MAX_FINDINGS = 100

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".next", ".nuxt", ".svelte-kit", ".cache", ".venv",
    "__pycache__", "node_modules", "bower_components", "vendor", "dist", "build",
    "coverage", "target", "site-packages", "venv", ".tox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "out", ".turbo",
}
EXAMPLE_DIRS = {"examples", "example", "samples", "sample", "demos"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "fixtures", "testdata"}
CODE_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
CONFIG_NAMES = {
    "next.config.js", "next.config.mjs", "next.config.ts", "middleware.ts",
    "middleware.js", "middleware.tsx",
}
ENV_FILE_RE = re.compile(r"^\.env(?:\.[A-Za-z0-9_.-]+)?$")

SEVERITY_RANK = triage.SEVERITY_RANK
SEVERITY_LABEL = triage.SEVERITY_LABEL
CONFIDENCE_RANK = triage.CONFIDENCE_RANK

ALLOWED_CATEGORIES = {
    "code/missing-auth", "code/insecure-config", "code/data-exposure", "code/injection",
}

# Only these are trusted as an authentication check in a route file. A broad
# "auth" substring would match `author`, `authorize` and comments.
AUTH_CALL_RE = re.compile(
    r"(?i)(?:\bgetserversession\b|\bgetsession\b|\bcurrentuser\b|\bgetcurrentuser\b"
    r"|\brequireuser\b|\brequireauth\b|\bwithauth\b|\bverifyidtoken\b|\bverifytoken\b"
    r"|\bgetToken\s*\(|\bclerkMiddleware\b|\bcurrentUser\s*\("
    r"|\bauth\s*\(\s*\)|\bawait\s+auth\s*\(|\bgetUser\s*\(\s*\)"
    r"|from\s+['\"][^'\"]*(?:/auth|/session|/middleware|@clerk|next-auth|@auth)[^'\"]*['\"])")
MUTATING_EXPORT_RE = re.compile(
    r"export\s+(?:async\s+)?(?:function|const)\s+(POST|PUT|PATCH|DELETE)\b")
ROUTE_FILE_RE = re.compile(r"(?:^|/)route\.(?:ts|tsx|js|jsx|mjs)$")

# A webhook is supposed to be called by a machine that has no session. The
# expected control there is a signature check, not a login; flagging it as a
# missing login teaches the reader to ignore this report.
WEBHOOK_PATH_RE = re.compile(r"(?i)(?:webhook|/callback|/hooks?/)")
SIGNATURE_CHECK_RE = re.compile(
    r"(?i)(?:\bconstructEvent\b|\bverifySignature\b|\bverifyWebhook\b|\bsvix\b"
    r"|createHmac|timingSafeEqual|x-hub-signature|x-signature|stripe-signature)")
CRON_PATH_RE = re.compile(r"(?i)(?:/cron|/jobs?/|/tasks?/)")
SECRET_COMPARE_RE = re.compile(
    r"(?i)(?:authorization|bearer|x-cron-secret|cron_secret|api[_-]?key)")

CORS_OPEN_RE = re.compile(
    r"(?i)(?:Access-Control-Allow-Origin\s*['\"]?\s*[:=]\s*['\"]\*['\"]"
    r"|origin\s*:\s*['\"]\*['\"]"
    r"|origin\s*:\s*true\b"
    r"|cors\s*\(\s*\))")
CORS_CREDENTIALS_RE = re.compile(
    r"(?i)(?:credentials\s*:\s*true"
    r"|Access-Control-Allow-Credentials['\"]?\s*[:=]\s*['\"]?true)")
DANGEROUS_HTML_RE = re.compile(r"dangerouslySetInnerHTML")
HEADER_DEF_RE = re.compile(
    r"(?i)(?:Content-Security-Policy|Strict-Transport-Security|X-Frame-Options"
    r"|X-Content-Type-Options|Referrer-Policy|Permissions-Policy)")
PUBLIC_ENV_RE = re.compile(r"\bNEXT_PUBLIC_([A-Z0-9_]+)\b")
SENSITIVE_PUBLIC_RE = re.compile(
    r"(?i)(?:SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSWORD|PASSWD|ADMIN_KEY"
    r"|CLIENT_SECRET|SIGNING_KEY)")
PUBLIC_BY_DESIGN_RE = re.compile(
    r"(?i)(?:ANON|PUBLISHABLE|FIREBASE|PUBLIC_KEY|SITE_URL|APP_URL|API_URL"
    r"|SUPABASE_URL|POSTHOG|SENTRY_DSN|GA_ID|STRIPE_PK)")


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def clip(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 1] + "…"


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\0" in raw[:4096]:
        return None
    return raw.decode("utf-8", "replace")


def walk(root: Path, max_files: int, include_examples: bool = False,
         include_tests: bool = False) -> tuple[list[Path], dict[str, int]]:
    found: list[Path] = []
    skipped = {"files_skipped_examples": 0, "files_skipped_tests": 0}
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        current_path = Path(current)
        for directory in list(dirs):
            parts = (current_path / directory).relative_to(root).parts
            category = ("files_skipped_examples" if any(p.lower() in EXAMPLE_DIRS for p in parts)
                        else "files_skipped_tests" if any(p.lower() in TEST_DIRS for p in parts)
                        else None)
            if category and not ((category.endswith("examples") and include_examples) or
                                 (category.endswith("tests") and include_tests)):
                subtree = current_path / directory
                skipped[category] += sum(len(fs) for _, _, fs in os.walk(subtree))
                dirs.remove(directory)
        for name in sorted(files):
            found.append(Path(current) / name)
            if len(found) >= max_files:
                return found, skipped
    return found, skipped


def downgrade_out_of_scope(findings, *, include_examples: bool, include_tests: bool) -> None:
    note = ("This file is outside the application scope (example or test code) and was read "
            "only because the corresponding --include flag was given.")
    for finding in findings:
        evidence = finding.get("evidence") or []
        if not evidence:
            continue
        parts = Path(evidence[0].get("source", "")).parts
        parents = {part.lower() for part in parts[:-1]}
        out_of_scope = ((include_examples and parents & EXAMPLE_DIRS) or
                        (include_tests and parents & TEST_DIRS))
        if not out_of_scope:
            continue
        finding["severity"] = "low"
        existing = finding.get("false_positive_notes") or ""
        finding["false_positive_notes"] = f"{existing} {note}".strip()


def rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def load_package_json(root: Path) -> dict[str, Any]:
    path = root / "package.json"
    if not path.is_file():
        return {}
    text = read_text(path)
    if not text:
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def detect_framework(root: Path, files: Iterable[Path]) -> tuple[str | None, dict[str, Any]]:
    package = load_package_json(root)
    dependencies = {}
    for field in ("dependencies", "devDependencies", "peerDependencies"):
        value = package.get(field)
        if isinstance(value, dict):
            dependencies.update({str(k): str(v) for k, v in value.items()})
    names = {name.lower() for name in dependencies}
    summary: dict[str, Any] = {"dependencies_read": len(dependencies)}

    has_app_dir = any(ROUTE_FILE_RE.search(rel(path, root)) for path in files)
    has_next_config = any(rel(path, root) in CONFIG_NAMES and "next" in path.name
                          for path in files)

    if "next" in names or has_next_config or has_app_dir:
        summary["next_version"] = dependencies.get("next")
        summary["app_router"] = has_app_dir
        return "next-app-router" if has_app_dir else "next-pages-or-unknown", summary
    if "express" in names:
        summary["express_version"] = dependencies.get("express")
        return "express", summary
    requirements = root / "requirements.txt"
    if "fastapi" in names or (
            requirements.is_file()
            and "fastapi" in (read_text(requirements) or "").lower()):
        return "fastapi", summary
    return None, summary


# ---------------------------------------------------------------- checks

def evidence_for(root: Path, path: Path, line_no: int, line: str,
                 *, source_type: str = "code") -> dict[str, Any]:
    return {
        "source": rel(path, root),
        "locator": f"line {line_no}",
        "excerpt": triage.excerpt(line.strip()[:LINE_MAX], EXCERPT_MAX),
        "redacted": True,
        "source_type": source_type,
    }


def add(findings: list[dict[str, Any]], *, title: str, category: str,
        severity: str, confidence: str, evidence: list[dict[str, Any]],
        impact: str, action: str = "investigate", command: str | None = None,
        rollback: str | None = None, observations: dict[str, Any] | None = None,
        note: str | None = None, not_observed: list[str] | None = None) -> None:
    findings.append(triage.finding(
        title=title, category=category, severity=severity, confidence=confidence,
        evidence_items=evidence, impact=impact, action=action, command=command,
        rollback=rollback, observations=observations, false_positive_notes=note,
        not_observed=not_observed or [],
    ))


def check_routes(root: Path, files: list[Path], *, middleware_present: bool) -> tuple[list[dict[str, Any]], dict[str, int]]:
    findings: list[dict[str, Any]] = []
    stats = {"route_files": 0, "mutating_routes": 0, "without_auth_reference": 0}
    for path in files:
        name = rel(path, root)
        if not ROUTE_FILE_RE.search(name):
            continue
        text = read_text(path)
        if text is None:
            continue
        stats["route_files"] += 1
        methods: list[tuple[str, int]] = []
        for number, line in enumerate(text.splitlines(), 1):
            for match in MUTATING_EXPORT_RE.finditer(line):
                methods.append((match.group(1).upper(), number))
        if not methods:
            continue
        stats["mutating_routes"] += 1
        if AUTH_CALL_RE.search(text):
            continue
        stats["without_auth_reference"] += 1
        method, line_no = methods[0]
        lines = text.splitlines()
        excerpt_line = lines[line_no - 1] if 0 < line_no <= len(lines) else f"export {method}"
        confidence = "low" if middleware_present else "medium"
        reason = None
        severity = "high"
        if WEBHOOK_PATH_RE.search(name) or SIGNATURE_CHECK_RE.search(text):
            severity = "medium"
            confidence = "low"
            reason = ("This path or file suggests a machine caller (webhook, callback) or a "
                      "signature check, which is the expected control instead of a login. "
                      "Confirm that the signature is actually validated before the handler runs.")
        elif CRON_PATH_RE.search(name) and SECRET_COMPARE_RE.search(text):
            severity = "medium"
            confidence = "low"
            reason = ("A cron or task path that compares a secret header is a legitimate way to "
                      "protect a machine endpoint. Confirm the comparison is constant-time and "
                      "the secret is server-side.")
        note = reason
        if middleware_present:
            middleware_note = ("middleware.ts exists and may enforce authentication for this "
                               "route; coverage was not verified route by route.")
            note = f"{reason} {middleware_note}" if reason else middleware_note
        add(findings,
            title=f"Route that changes data has no authentication check in the file ({name})",
            category="code/missing-auth",
            severity=severity,
            confidence=confidence,
            evidence=[evidence_for(root, path, line_no, excerpt_line)],
            impact=("This file exports " + ", ".join(m for m, _ in methods)
                    + " and no authentication or session check appears in it. "
                    "If middleware or the caller does not enforce one, anyone who knows the URL "
                    "can call it. Absence of a check here is not proof that the route is open."),
            action="investigate",
            observations={"methods": [m for m, _ in methods], "middleware_present": middleware_present},
            note=note,
            not_observed=["the route was not called: no request was sent",
                          "middleware coverage was not verified"],
        )
    return findings, stats


def check_cors(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for path in files:
        if path.suffix.lower() not in CODE_SUFFIXES:
            continue
        text = read_text(path)
        if text is None or not ("cors" in text.lower()
                                or "access-control" in text.lower()
                                or "origin" in text.lower()):
            continue
        has_credentials = bool(CORS_CREDENTIALS_RE.search(text))
        for number, line in enumerate(text.splitlines(), 1):
            match = CORS_OPEN_RE.search(line)
            if not match:
                continue
            snippet = line.strip()
            severity = "high" if has_credentials else "medium"
            note = None
            if has_credentials:
                note = ("Browsers reject `*` together with credentials, so the practical effect "
                        "depends on the server reflecting the origin. Confirm what is returned.")
            add(findings,
                title="Cross-origin access is open to every origin",
                category="code/insecure-config",
                severity=severity,
                confidence="medium",
                evidence=[evidence_for(root, path, number, snippet)],
                impact=("Any website can read this endpoint from a visitor's browser. "
                        "Whether that matters depends on what the endpoint returns and "
                        "whether it relies on cookies."),
                action="investigate",
                observations={"credentials": has_credentials},
                note=note,
                not_observed=["the response headers were not observed on a live request"],
            )
            break
    return findings


def check_headers(root: Path, files: list[Path], framework: str | None) -> list[dict[str, Any]]:
    if framework not in {"next-app-router", "next-pages-or-unknown"}:
        return []
    configs = [path for path in files if path.name.startswith("next.config.")]
    if not configs:
        return []
    for path in configs:
        text = read_text(path) or ""
        if HEADER_DEF_RE.search(text) or re.search(r"(?i)\bheaders\s*\(\s*\)", text):
            return []
    path = configs[0]
    return [triage.finding(
        title="No security headers are configured in next.config",
        category="code/insecure-config",
        severity="low",
        confidence="low",
        evidence_items=[evidence_for(root, path, 1, (read_text(path) or "").splitlines()[0]
                                     if (read_text(path) or "").splitlines() else "next.config")],
        impact=("The app does not set a content security policy, HSTS or frame protection. "
                "The hosting provider may add some of them; that was not verified."),
        action="investigate",
        not_observed=["response headers from the deployed site were not read"],
    )]


def check_dangerous_html(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    sanitizers = re.compile(r"(?i)\b(?:DOMPurify|sanitize-html|sanitizeHtml|purify)\b")
    for path in files:
        if path.suffix.lower() not in CODE_SUFFIXES:
            continue
        text = read_text(path)
        if text is None or not DANGEROUS_HTML_RE.search(text):
            continue
        sanitized = bool(sanitizers.search(text))
        lines = text.splitlines()
        for number, line in enumerate(lines, 1):
            if DANGEROUS_HTML_RE.search(line):
                add(findings,
                    title="Raw HTML rendering in a component",
                    category="code/injection",
                    severity="medium",
                    confidence="low" if sanitized else "medium",
                    evidence=[evidence_for(root, path, number, line)],
                    impact=("If the HTML string contains user input, it can carry a script that "
                            "runs in the visitor's session. React escapes normal values; this "
                            "prop is the exception."),
                    action="investigate",
                    note=("A sanitizer is imported in this file; confirm it is applied to this value."
                          if sanitized else
                          "No sanitizer appears in this file. Confirm where the HTML comes from."),
                    not_observed=["the source of the HTML string was not traced"],
                )
                break
    return findings


def check_public_env(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    """A NEXT_PUBLIC_ name is compiled into the browser bundle. Only names are read."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in files:
        is_env = ENV_FILE_RE.match(path.name)
        if not is_env and path.suffix.lower() not in CODE_SUFFIXES:
            continue
        text = read_text(path)
        if text is None or "NEXT_PUBLIC_" not in text:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            names = PUBLIC_ENV_RE.findall(line)
            if not names:
                continue
            for suffix in names:
                full = f"NEXT_PUBLIC_{suffix}"
                if full in seen:
                    continue
                if not SENSITIVE_PUBLIC_RE.search(suffix):
                    continue
                if PUBLIC_BY_DESIGN_RE.search(suffix):
                    continue
                seen.add(full)
                excerpt = line if not is_env else f"{full}=[value not read]"
                add(findings,
                    title=f"{full} is exposed to the browser",
                    category="code/data-exposure",
                    severity="high",
                    confidence="medium",
                    evidence=[evidence_for(root, path, number, excerpt)],
                    impact=("Every variable with this prefix is compiled into the JavaScript sent "
                            "to visitors. If the name reflects the value, the credential is public. "
                            "The value was not read; the name alone is the finding."),
                    action="investigate",
                    observations={"variable": full},
                    note=("Confirm the value and what it grants. Rename or move it to a "
                          "server-only variable, then rotate it if it was ever deployed."),
                    not_observed=["the variable value was not read",
                                  "the deployed bundle was not inspected"],
                )
    return findings


# ---------------------------------------------------------------- reporting

def build_result(*, root: Path, findings: list[dict[str, Any]], framework: str | None,
                 analyzed: bool, stats: dict[str, int], files_read: int,
                 files_skipped: int, files_skipped_examples: int, files_skipped_tests: int,
                 middleware_present: bool, notes: list[str],
                 limits: dict[str, Any], now: datetime, host: str,
                 scan_id: str) -> dict[str, Any]:
    findings = sorted(findings, key=lambda item: (SEVERITY_RANK[item["severity"]],
                                                  CONFIDENCE_RANK[item["confidence"]],
                                                  item["title"]))
    for index, item in enumerate(findings, 1):
        item["id"] = f"F-{index:03d}"
    triage.mark_origin(findings)

    counts = {level: 0 for level in ("critical", "high", "medium", "low")}
    for item in findings:
        counts[item["severity"]] += 1

    not_evaluated: list[str] = []
    if not analyzed:
        detected = f"detected framework: {framework}" if framework else "no supported framework detected"
        not_evaluated.append(
            f"no application check was performed ({detected}; this version checks the "
            "Next.js App Router only) — a guess would be worse than no answer")
        not_evaluated.append(
            "route authentication, CORS, security headers and client-side variables "
            "were not examined at all")
    else:
        not_evaluated.extend([
            "no request was sent to the running app: every finding is a pattern in the "
            "source, not observed behaviour",
            "authentication may be enforced in middleware, a proxy or the caller; that "
            "coverage was not verified route by route",
            "routes are read only where a route file exports a handler; server logic in "
            "another language, generated code and files above the size limit were not read",
            "the response headers and cookies of the deployed site were not read",
            "a handler with no visible check is not proof that the route is open",
            "business logic, authorization rules inside a handler and multi-tenant scoping "
            "were not reviewed",
        ])
    not_evaluated.extend(notes)
    if files_skipped_examples:
        not_evaluated.append(f"{files_skipped_examples} files in example and sample directories were not read (--include-examples to include them): a finding there does not describe the deployed application")
    if files_skipped_tests:
        not_evaluated.append(f"{files_skipped_tests} files in test directories were not read (--include-tests to include them): a finding there does not describe the deployed application")

    return {
        "schema_version": SCHEMA_VERSION,
        "scan": {
            "id": scan_id,
            "tool": TOOL,
            "tool_version": TOOL_VERSION,
            "gaara_version": GAARA_VERSION,
            "project": root.name,
            "host": host,
            "started_at": iso(now),
            "finished_at": iso(now),
            "window": {"from": iso(now), "to": iso(now)},
            "sources": [str(root)],
            "limits": limits,
        },
        "findings": findings,
        "summary": {
            "verdict": "attention" if findings else "stable",
            "counts": counts,
            "correlations": [],
            "not_observed": [
                "no request reached the application, so no exploit was attempted or observed",
            ],
            "coverage": {
                "framework": framework or "not recognized",
                "application_checked": analyzed,
                "files_scanned": files_read,
                "files_skipped": files_skipped,
                "files_skipped_examples": files_skipped_examples,
                "files_skipped_tests": files_skipped_tests,
                "route_files": stats.get("route_files", 0),
                "mutating_routes": stats.get("mutating_routes", 0),
                "without_auth_reference": stats.get("without_auth_reference", 0),
                "middleware_present": middleware_present,
                "not_evaluated": not_evaluated,
            },
        },
    }


def render_markdown(result: dict[str, Any]) -> str:
    scan = result["scan"]
    summary = result["summary"]
    coverage = summary["coverage"]
    lines = [
        f"# Application surface — {scan['project']}",
        "",
        f"**Verdict:** {summary['verdict']}",
        f"**Findings:** " + " · ".join(
            f"{SEVERITY_LABEL[level].lower()} {count}"
            for level, count in summary["counts"].items()),
        f"**Framework:** {coverage['framework']} · **Files read:** {coverage['files_scanned']} · **Skipped examples/tests:** {coverage['files_skipped_examples']}/{coverage['files_skipped_tests']}",
        f"**Route files:** {coverage['route_files']} · "
        f"**Handlers that change data:** {coverage['mutating_routes']} · "
        f"**Without a visible auth check:** {coverage['without_auth_reference']}",
        "",
        "## What was not checked",
        "",
    ]
    lines += [f"- {item}" for item in coverage["not_evaluated"]]
    lines += ["", "## Findings", ""]
    if not result["findings"]:
        if not coverage.get("application_checked"):
            lines += [
                "No application check was run, so there is nothing to report here.",
                "",
                "Read the list above as what this scan did **not** do.",
                "",
            ]
        else:
            lines += [
                "No pattern of this check was found in the files that were read.",
                "",
                "That is not a statement that the application is safe: see the list above.",
                "",
            ]
    for item in result["findings"]:
        reference = item["evidence"][0]
        lines += [
            f"### [{SEVERITY_LABEL[item['severity']]}] {item['title']} ({item['id']})",
            "",
            f"- **Confidence:** {item['confidence']}",
            f"- **Where:** `{reference['source']}` {reference['locator']}",
            f"- **Line:** `{reference['excerpt']}`",
            f"- **Why it matters:** {item['impact']}",
            f"- **What to do:** {item['recommendation']['action']} (requires approval)"
            + (f" — `{item['recommendation']['command']}`"
               if item["recommendation"].get("command") else ""),
        ]
        if item.get("false_positive_notes"):
            lines.append(f"- **Before acting:** {item['false_positive_notes']}")
        for note in item.get("not_observed") or []:
            lines.append(f"- **Not verified:** {note}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def validate(result: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if result.get("schema_version") != SCHEMA_VERSION:
        errors.append("invalid schema_version")
    findings = result.get("findings")
    if not isinstance(findings, list):
        return errors + ["findings is not a list"]
    for item in findings:
        if item.get("category") not in ALLOWED_CATEGORIES:
            errors.append(f"{item.get('id')}: category outside the list")
        if item.get("origin") != "script":
            errors.append(f"{item.get('id')}: missing origin")
        if not item.get("evidence"):
            errors.append(f"{item.get('id')}: no evidence")
        if item["evidence"][0].get("locator") == "":
            errors.append(f"{item.get('id')}: evidence without locator")
    counts = (result.get("summary") or {}).get("counts") or {}
    if sum(counts.values()) != len(findings):
        errors.append("counts do not match findings")
    not_evaluated = ((result.get("summary") or {}).get("coverage") or {}).get("not_evaluated")
    if not not_evaluated:
        errors.append("coverage declares no gap: the report would read as a clean bill")
    return errors


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check route authentication, CORS, headers and client-side variables.")
    parser.add_argument("paths", nargs="*", default=["."],
                        help="project directory (default: current directory)")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--output", default=None, help="output file (default: stdout)")
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
    parser.add_argument("--include-examples", action="store_true", help="include example and sample directories")
    parser.add_argument("--include-tests", action="store_true", help="include test and fixture directories")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    root = Path(args.paths[0]).resolve() if args.paths else Path.cwd()
    if not root.exists():
        print(f"path does not exist: {root}", file=sys.stderr)
        return 2
    if root.is_file():
        root = root.parent

    now = utcnow()
    host = platform.node() or "local"
    suffix = hashlib.sha256(str(root).encode()).hexdigest()[:4]
    scan_id = f"gaara-{now.strftime('%Y%m%d')}-{suffix}"

    files, scope_skipped = walk(root, args.max_files, args.include_examples, args.include_tests)
    framework, meta = detect_framework(root, files)
    middleware_present = any(
        rel(path, root) in {"middleware.ts", "middleware.js", "middleware.tsx"}
        for path in files)
    analyzed = framework in {"next-app-router", "next-pages-or-unknown"}

    findings: list[dict[str, Any]] = []
    stats = {"route_files": 0, "mutating_routes": 0, "without_auth_reference": 0}
    notes: list[str] = []
    files_read = 0
    files_skipped = 0
    if analyzed:
        route_findings, stats = check_routes(root, files, middleware_present=middleware_present)
        findings.extend(route_findings)
        findings.extend(check_cors(root, files))
        findings.extend(check_headers(root, files, framework))
        findings.extend(check_dangerous_html(root, files))
        findings.extend(check_public_env(root, files))
        files_read = sum(1 for path in files if read_text(path) is not None)
        files_skipped = len(files) - files_read
    else:
        notes.append(
            f"detected dependency set: {meta.get('dependencies_read', 0)} package(s) read "
            f"from package.json; the framework was not identified as supported")

    if not findings and analyzed:
        notes.append("no finding of this check was produced: absence of a match is not "
                     "evidence that the code has no problem")

    limits = {
        "max_files": args.max_files,
        "max_file_bytes": MAX_FILE_BYTES,
        "max_findings": MAX_FINDINGS,
        "line_max": LINE_MAX,
    }
    downgrade_out_of_scope(findings, include_examples=args.include_examples,
                           include_tests=args.include_tests)
    result = build_result(root=root, findings=findings, framework=framework,
                          analyzed=analyzed, stats=stats, files_read=files_read,
                           files_skipped=files_skipped,
                           files_skipped_examples=scope_skipped["files_skipped_examples"],
                           files_skipped_tests=scope_skipped["files_skipped_tests"],
                          middleware_present=middleware_present, notes=notes,
                          limits=limits, now=now, host=host, scan_id=scan_id)

    errors = validate(result)
    if errors:
        print("internal validation failed: " + "; ".join(errors), file=sys.stderr)
        return 1

    output = (json.dumps(result, ensure_ascii=False, indent=2) if args.format == "json"
              else render_markdown(result))
    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    counts = result["summary"]["counts"]
    return 3 if counts["critical"] or counts["high"] else 0


if __name__ == "__main__":
    sys.exit(main())
