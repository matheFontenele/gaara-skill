#!/usr/bin/env python3
"""data_exposure.py — checks whether the database is protected from the browser.

A Supabase project ships its `anon` key to every visitor. That key is not a
secret: it is the intended way for the browser to talk to the database. What
decides whether a table is public is row level security (RLS), and RLS is
disabled by default on a table created with SQL.

That combination — public key, table without RLS — is the most common way a
generated app exposes its whole database, and nothing breaks at runtime, so it
survives every test.

Two checks:

  A. SQL: a table created without `enable row level security`, a policy that
     allows everything (`using (true)`), and explicit `disable row level
     security`.
  B. Client code: a `service_role` key — which bypasses RLS — referenced from a
     file that runs in the browser.

The script only runs when the project looks like Supabase (a `supabase/`
directory, the client library in `package.json`, or `auth.uid()` in SQL).
Without Supabase, "no RLS" is normal and reporting it would be wrong.

It reads files and writes nothing. It cannot see a table created in the
dashboard, a policy changed by hand, or grants made in the Supabase console;
that gap is declared.

Usage:
    python3 data_exposure.py .
    python3 data_exposure.py . --format md
    python3 data_exposure.py . --format json --output /tmp/data.json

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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import log_triage as triage  # noqa: E402

SCHEMA_VERSION = triage.SCHEMA_VERSION
TOOL = "data_exposure"
GAARA_VERSION = "3.15.0"
TOOL_VERSION = "1.0.0"

MAX_FILE_BYTES = 1024 * 1024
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
CODE_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
CLIENT_DIRS = {"app", "pages", "components", "src", "lib", "utils", "hooks"}
INTERNAL_SCHEMAS = {"auth", "storage", "supabase_functions", "realtime", "extensions",
                    "graphql", "graphql_public", "vault", "net", "pgbouncer", "cron",
                    "supabase_migrations"}
EXAMPLE_DIRS = {"examples", "example", "samples", "sample", "demos"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "fixtures", "testdata"}

SEVERITY_RANK = triage.SEVERITY_RANK
SEVERITY_LABEL = triage.SEVERITY_LABEL
CONFIDENCE_RANK = triage.CONFIDENCE_RANK

ALLOWED_CATEGORIES = {"code/data-exposure", "code/insecure-config"}

_IDENT = r'(?:"[^"\n]+"|[A-Za-z_][\w$]*)'
_QUALIFIED = rf"{_IDENT}(?:\s*\.\s*{_IDENT})?"
CREATE_TABLE_RE = re.compile(rf"(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?:only\s+)?({_QUALIFIED})")
ENABLE_RLS_RE = re.compile(
    rf"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({_QUALIFIED})\s+enable\s+row\s+level\s+security")
DISABLE_RLS_RE = re.compile(
    rf"(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({_QUALIFIED})\s+disable\s+row\s+level\s+security")
FORCE_RLS_RE = re.compile(
    rf"(?i)\balter\s+table\s+(?:only\s+)?({_QUALIFIED})\s+force\s+row\s+level\s+security")
POLICY_RE = re.compile(
    r"(?i)\bcreate\s+policy\s+(\"[^\"]+\"|[\w$]+)\s+on\s+"
    rf"({_QUALIFIED})(.*?);", re.S)
PERMISSIVE_RE = re.compile(r"(?i)\b(?:using|with\s+check)\s*\(\s*true\s*\)")
ANON_ROLE_RE = re.compile(r"(?i)\bto\s+(?:anon|public)\b")
SUPABASE_SQL_RE = re.compile(r"(?i)\b(?:auth\.uid\s*\(|auth\.role\s*\(|auth\.jwt\s*\(|storage\.)")
SERVICE_ROLE_RE = re.compile(
    r"(?i)(?:service[_-]?role|SERVICE_ROLE_KEY|serviceRoleKey)")
CLIENT_DIRECTIVE_RE = re.compile(r"(?im)^\s*['\"]use client['\"]")


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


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
        for directory in list(dirs):
            parts = (Path(current) / directory).relative_to(root).parts
            category = ("files_skipped_examples" if any(p.lower() in EXAMPLE_DIRS for p in parts)
                        else "files_skipped_tests" if any(p.lower() in TEST_DIRS for p in parts)
                        else None)
            if category and not ((category.endswith("examples") and include_examples) or
                                 (category.endswith("tests") and include_tests)):
                skipped[category] += sum(len(fs) for _, _, fs in os.walk(Path(current) / directory))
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


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def line_at(text: str, number: int) -> str:
    lines = text.splitlines()
    if 0 < number <= len(lines):
        return lines[number - 1].strip()[:LINE_MAX]
    return ""


def normalize_table(name: str) -> str:
    cleaned = ".".join(part.strip().strip('"') for part in name.split("."))
    cleaned = cleaned.lower()
    if cleaned.startswith("public."):
        return cleaned[len("public."):]
    return cleaned


def evidence_for(root: Path, path: Path, number: int, line: str,
                 *, source_type: str = "code") -> dict[str, Any]:
    return {
        "source": rel(path, root),
        "locator": f"line {number}",
        "excerpt": triage.excerpt(line, EXCERPT_MAX),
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


# ---------------------------------------------------------------- detection

def load_package_json(root: Path) -> dict[str, Any]:
    path = root / "package.json"
    text = read_text(path) if path.is_file() else None
    if not text:
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def dependency_names(root: Path) -> set[str]:
    package = load_package_json(root)
    names: set[str] = set()
    for field in ("dependencies", "devDependencies", "peerDependencies"):
        value = package.get(field)
        if isinstance(value, dict):
            names.update(str(key).lower() for key in value)
    return names


def detect_supabase(root: Path, files: Iterable[Path]) -> tuple[bool, list[str]]:
    """Only a Supabase project has a public key that needs RLS to be safe."""
    signals: list[str] = []
    if (root / "supabase").is_dir():
        signals.append("supabase/ directory")
    names = dependency_names(root)
    if any(name.startswith("@supabase/") or name == "supabase" for name in names):
        signals.append("Supabase client library in package.json")
    for path in files:
        if path.suffix.lower() != ".sql":
            continue
        text = read_text(path) or ""
        if SUPABASE_SQL_RE.search(text):
            signals.append(f"{rel(path, root)} uses the Supabase auth schema")
            break
    return bool(signals), signals


# ---------------------------------------------------------------- checks

def check_sql(root: Path, files: list[Path], *, confidence: str) -> tuple[list[dict[str, Any]], dict[str, int]]:
    findings: list[dict[str, Any]] = []
    created: dict[str, tuple[Path, int, str]] = {}
    enabled: set[str] = set()
    stats = {"sql_files": 0, "tables_created": 0, "tables_without_rls": 0,
             "permissive_policies": 0, "internal_schema_tables": 0}

    for path in files:
        if path.suffix.lower() != ".sql":
            continue
        text = read_text(path)
        if text is None:
            continue
        stats["sql_files"] += 1
        dynamic_names = 0
        for match in CREATE_TABLE_RE.finditer(text):
            raw_name = match.group(1)
            if re.search(r"%(?:\d+\$)?s|\$\{[^}]*\}|\{\{.*?\}\}", raw_name):
                dynamic_names += 1
                continue
            table = normalize_table(raw_name)
            if "." in table and table.split(".", 1)[0] in INTERNAL_SCHEMAS:
                stats["internal_schema_tables"] += 1
            number = line_number(text, match.start())
            created.setdefault(table, (path, number, line_at(text, number)))
            stats["tables_created"] += 1
        stats["dynamic_table_names"] = stats.get("dynamic_table_names", 0) + dynamic_names
        for match in ENABLE_RLS_RE.finditer(text):
            enabled.add(normalize_table(match.group(1)))
        for match in FORCE_RLS_RE.finditer(text):
            # `force` implies `enable` in Postgres; treat it as protected.
            enabled.add(normalize_table(match.group(1)))
        for match in DISABLE_RLS_RE.finditer(text):
            table = normalize_table(match.group(1))
            if "." in table and table.split(".", 1)[0] in INTERNAL_SCHEMAS:
                continue
            number = line_number(text, match.start())
            add(findings,
                title=f"Row level security is explicitly disabled on the {table} table",
                category="code/insecure-config",
                severity="high",
                confidence="high",
                evidence=[evidence_for(root, path, number, line_at(text, number), source_type="code")],
                impact=("The public key that ships to every visitor can read and write this "
                        "table until row level security is enabled again. A migration that "
                        "disables it usually does so to debug and never gets reverted."),
                action="patch",
                command=f"-- re-enable in a new migration, then review the policies\n"
                        f"alter table {table} enable row level security;",
                rollback="the previous migration state can be restored by reverting the new file",
                observations={"table": table},
                not_observed=["no policy was reviewed: enabling RLS without a policy blocks all access"],
            )
        for match in POLICY_RE.finditer(text):
            body = match.group(3)
            if not PERMISSIVE_RE.search(body):
                continue
            if not ANON_ROLE_RE.search(body):
                continue
            table = normalize_table(match.group(2))
            if "." in table and table.split(".", 1)[0] in INTERNAL_SCHEMAS:
                continue
            policy = match.group(1).strip('"')
            number = line_number(text, match.start())
            stats["permissive_policies"] += 1
            add(findings,
                title=f"Policy allows every row of the {table} table to the anonymous public",
                category="code/data-exposure",
                severity="high",
                confidence="high",
                evidence=[evidence_for(root, path, number, line_at(text, number), source_type="code")],
                impact=("The policy grants the anonymous public every row and every column of "
                        "this table, so the public key is enough to read it. A condition that is "
                        "always true is the same as no row level security, with the appearance "
                        "of having it."),
                action="patch",
                command=f"drop policy if exists \"{policy}\" on {table};\n"
                        f"create policy \"{policy}\" on {table} for select to authenticated "
                        f"using (auth.uid() = user_id);",
                rollback="restore the previous policy definition from the migration history",
                observations={"table": table},
                not_observed=["the policy was not tested against a real request"],
            )

    for table, (path, number, line) in sorted(created.items()):
        if "." in table and table.split(".", 1)[0] in INTERNAL_SCHEMAS:
            continue
        if table in enabled:
            continue
        stats["tables_without_rls"] += 1
        add(findings,
            title=f"Table {table} is created without row level security",
            category="code/data-exposure",
            severity="high",
            confidence=confidence,
            evidence=[evidence_for(root, path, number, line, source_type="code")],
            impact=("With Supabase, the key in the browser can query this table directly. "
                    "A table without row level security is readable by anyone who opens the "
                    "site's network tab, unless the table is never exposed through the API."),
            action="patch",
            command=f"alter table {table} enable row level security;\n"
                    f"create policy \"{table}_owner\" on {table} for all to authenticated "
                    f"using (auth.uid() = user_id) with check (auth.uid() = user_id);",
            rollback="disabling row level security again returns the previous state",
            observations={"table": table},
            note=("A table created in the Supabase dashboard does not appear here, and a "
                  "table that no client queries exists unnoticed. Confirm in the Table Editor "
                  "that row level security is enabled, and that the policies restrict rows to "
                  "their owner."),
            not_observed=["RLS was not verified in the running database",
                          "no query was made with the anon key"],
        )
    return findings, stats


def check_client_service_role(root: Path, files: list[Path]) -> tuple[list[dict[str, Any]], int]:
    """A service_role key in browser code bypasses every policy."""
    findings: list[dict[str, Any]] = []
    checked = 0
    for path in files:
        if path.suffix.lower() not in CODE_SUFFIXES:
            continue
        try:
            parts = path.relative_to(root).parts
        except ValueError:
            parts = path.parts
        if parts and parts[0] not in CLIENT_DIRS:
            continue
        text = read_text(path)
        if text is None or not SERVICE_ROLE_RE.search(text):
            continue
        checked += 1
        is_client = bool(CLIENT_DIRECTIVE_RE.search(text)) or (
            path.suffix.lower() in {".tsx", ".jsx"} and "use client" in text[:400])
        if not is_client:
            continue
        number = line_number(text, SERVICE_ROLE_RE.search(text).start())
        add(findings,
            title="A service role key is used in code that runs in the browser",
            category="code/data-exposure",
            severity="high",
            confidence="medium",
            evidence=[evidence_for(root, path, number, line_at(text, number))],
            impact=("The service role key ignores every row level security policy: it reads "
                    "and writes the whole database. From a file marked use client, the value is "
                    "bundled into the JavaScript sent to visitors and the database is "
                    "effectively public."),
            action="investigate",
            note=("The reference may resolve to undefined if the variable is server-only, "
                  "which would break the app instead of exposing it. Check what the value is "
                  "at build time and whether it is prefixed with NEXT_PUBLIC_."),
            observations={"path": rel(path, root)},
            not_observed=["the built bundle was not inspected for the literal key"],
        )
    return findings, checked


# ---------------------------------------------------------------- reporting

def build_result(*, root: Path, findings: list[dict[str, Any]], supabase: bool,
                 signals: list[str], stats: dict[str, int], checked_clients: int,
                  files_read: int, files_skipped: int, files_skipped_examples: int,
                  files_skipped_tests: int, notes: list[str],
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
    if not supabase:
        not_evaluated.append(
            "no Supabase project detected (no supabase/ directory, no @supabase client, "
            "no auth.uid() in SQL): row level security was not evaluated, and on a plain "
            "Postgres app its absence is normal")
        not_evaluated.append(
            "policies, grants and tables created outside the repository were not read")
    else:
        not_evaluated.extend([
            "the running database was not queried: a table created or changed in the "
            "Supabase dashboard does not appear here",
            "policies applied by hand in the console, grants and column-level privileges "
            "were not read",
            "the anon key was not used to attempt a read: exposure is argued from the "
            "schema, not demonstrated",
            "a policy whose condition is always true only for one specific row was not "
            "detected; only a condition written as literally true is matched",
            "storage buckets, edge functions and realtime channels have their own rules "
            "and were not evaluated",
        ])
    not_evaluated.extend(notes)
    if files_skipped_examples:
        not_evaluated.append(
            f"{files_skipped_examples} files in example and sample directories were not read "
            "(--include-examples to include them): a finding there does not describe the deployed application")
    if files_skipped_tests:
        not_evaluated.append(
            f"{files_skipped_tests} files in test directories were not read "
            "(--include-tests to include them): a finding there does not describe the deployed application")
    if stats.get("internal_schema_tables"):
        not_evaluated.append(
            f"{stats['internal_schema_tables']} tables live in schemas the API does not expose; "
            "their RLS was not evaluated")
    if stats.get("dynamic_table_names"):
        not_evaluated.append(f"{stats['dynamic_table_names']} dynamic table name(s) in SQL were not evaluated: the name is built at migration time and RLS cannot be asserted for it")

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
                "no request was made to the database API, so no data was read or written",
            ],
            "coverage": {
                "supabase_detected": supabase,
                "supabase_signals": signals,
                "files_scanned": files_read,
                "files_skipped": files_skipped,
                "files_skipped_examples": files_skipped_examples,
                "files_skipped_tests": files_skipped_tests,
                "dynamic_table_names": stats.get("dynamic_table_names", 0),
                "internal_schema_tables": stats.get("internal_schema_tables", 0),
                "sql_files": stats.get("sql_files", 0),
                "tables_created": stats.get("tables_created", 0),
                "tables_without_rls": stats.get("tables_without_rls", 0),
                "permissive_policies": stats.get("permissive_policies", 0),
                "client_files_with_service_role": checked_clients,
                "not_evaluated": not_evaluated,
            },
        },
    }


def render_markdown(result: dict[str, Any]) -> str:
    scan = result["scan"]
    summary = result["summary"]
    coverage = summary["coverage"]
    lines = [
        f"# Database exposure — {scan['project']}",
        "",
        f"**Verdict:** {summary['verdict']}",
        f"**Findings:** " + " · ".join(
            f"{SEVERITY_LABEL[level].lower()} {count}"
            for level, count in summary["counts"].items()),
        f"**Supabase:** {'yes' if coverage['supabase_detected'] else 'not detected'} · "
        f"**Files read:** {coverage['files_scanned']} · **Skipped examples/tests:** {coverage['files_skipped_examples']}/{coverage['files_skipped_tests']}",
        f"**Tables created in SQL:** {coverage['tables_created']} · "
        f"**Without RLS:** {coverage['tables_without_rls']} · "
        f"**Policies open to everyone:** {coverage['permissive_policies']}",
        "",
        "## What was not checked",
        "",
    ]
    lines += [f"- {item}" for item in coverage["not_evaluated"]]
    lines += ["", "## Findings", ""]
    if not result["findings"]:
        if not coverage["supabase_detected"]:
            lines += [
                "No database check was run, so there is nothing to report here.",
                "",
                "Read the list above as what this scan did **not** do.",
                "",
            ]
        else:
            lines += [
                "No table without row level security was found in the SQL that was read.",
                "",
                "That does not mean the database is protected: see the list above, "
                "especially tables created outside the repository.",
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
            f"- **Suggested fix:** {item['recommendation']['action']} (requires approval)"
            + (f"\n```sql\n{item['recommendation']['command']}\n```"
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
    counts = (result.get("summary") or {}).get("counts") or {}
    if sum(counts.values()) != len(findings):
        errors.append("counts do not match findings")
    gaps = ((result.get("summary") or {}).get("coverage") or {}).get("not_evaluated")
    if not gaps:
        errors.append("coverage declares no gap: the report would read as a clean bill")
    return errors


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check row level security and service_role exposure in a Supabase project.")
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
    supabase, signals = detect_supabase(root, files)

    findings: list[dict[str, Any]] = []
    stats = {"sql_files": 0, "tables_created": 0, "tables_without_rls": 0,
             "permissive_policies": 0}
    checked_clients = 0
    notes: list[str] = []
    files_read = 0
    if supabase:
        confidence = "high" if (root / "supabase").is_dir() or any(
            "Supabase client library" in signal for signal in signals) else "medium"
        sql_findings, stats = check_sql(root, files, confidence=confidence)
        findings.extend(sql_findings)
        client_findings, checked_clients = check_client_service_role(root, files)
        findings.extend(client_findings)
        files_read = sum(1 for path in files if path.suffix.lower() in {".sql"} | CODE_SUFFIXES
                         and read_text(path) is not None)
    else:
        notes.append(
            "detected dependency set: "
            f"{len(dependency_names(root))} package(s) read from package.json")

    limits = {
        "max_files": args.max_files,
        "max_file_bytes": MAX_FILE_BYTES,
        "max_findings": MAX_FINDINGS,
        "line_max": LINE_MAX,
    }
    downgrade_out_of_scope(findings, include_examples=args.include_examples,
                           include_tests=args.include_tests)
    result = build_result(root=root, findings=findings, supabase=supabase, signals=signals,
                          stats=stats, checked_clients=checked_clients,
                          files_read=files_read, files_skipped=len(files) - files_read,
                          files_skipped_examples=scope_skipped["files_skipped_examples"],
                          files_skipped_tests=scope_skipped["files_skipped_tests"],
                          notes=notes, limits=limits, now=now, host=host, scan_id=scan_id)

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
