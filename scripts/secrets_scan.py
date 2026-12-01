#!/usr/bin/env python3
"""secrets_scan.py — finds credentials committed to a repository, never prints them.

A committed key is not an opinion: either the string is in the file or it is not.
This script reads tracked files, matches high-precision credential patterns and
reports `file:line` with the value removed. Nothing is sent anywhere.

Rules it follows:

- the secret is never written to the output, not even partially: the report
  carries a short prefix and a hash, enough to identify the key, useless to use it;
- a placeholder (`changeme`, `your-key`, `xxxx`, `<...>`) is not a finding;
- a public-by-design value is not a finding: the Supabase `anon` key and the
  Firebase web API key ship to the browser on purpose;
- test fixtures, examples and templates are skipped by default and that is declared;
- git history is not scanned in this version and that is declared.

Absence of a match is not proof that no secret is committed: it means this
script did not find one. The report says that in `not_evaluated`.

Usage:
    python3 secrets_scan.py .
    python3 secrets_scan.py . --format md
    python3 secrets_scan.py . --format json --output /tmp/secrets.json
    python3 secrets_scan.py . --all-files --include-tests --include-examples

Exit codes: 0 no finding | 1 error | 2 usage | 3 high or critical finding.
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import log_triage as triage  # noqa: E402

SCHEMA_VERSION = triage.SCHEMA_VERSION
TOOL = "secrets_scan"
GAARA_VERSION = "3.13.0"
TOOL_VERSION = "1.0.0"

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 20000
LINE_MAX = 8000
EXCERPT_MAX = triage.EXCERPT_MAX
# A PEM block keeps its body on the following lines. The lookahead only feeds
# the fingerprint that decides whether two hits are the same secret; it is
# never printed, and it is bounded so an unclosed block cannot swallow a file.
KEY_BLOCK_LOOKAHEAD = 64
KEY_BLOCK_MAX_CHARS = 16384
MAX_FINDINGS = 200

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".next", ".nuxt", ".svelte-kit", ".cache", ".venv",
    "__pycache__", "node_modules", "bower_components", "vendor", "dist", "build",
    "coverage", "target", "site-packages", "venv", "env", ".tox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache",
}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata", "__fixtures__", "e2e", "cypress"}
EXAMPLE_DIRS = {"examples", "example", "samples", "sample", "demos"}
DOC_SUFFIXES = {".md", ".mdx", ".mdoc", ".rst", ".txt"}
TEST_FILE_RE = re.compile(r"(?:^test_.*|.*_test\.\w+|.*\.test\.\w+|.*\.spec\.\w+)$", re.IGNORECASE)
EXAMPLE_FILE_RE = re.compile(
    r"(?:^\.?env\.(?:example|sample|template|dist|defaults)$"
    r"|.*\.(?:example|sample|template|dist)$"
    r"|example|placeholder)", re.IGNORECASE)
SKIP_FILE_RE = re.compile(r"(?:.*\.min\.js$|.*\.map$|.*\.lock$|.*\.svg$)", re.IGNORECASE)

SEVERITY_RANK = triage.SEVERITY_RANK
SEVERITY_LABEL = triage.SEVERITY_LABEL
CONFIDENCE_RANK = triage.CONFIDENCE_RANK

# The categories this script is allowed to emit. Duplicated in validate_report.py
# on purpose; a test fails if the two drift apart.
ALLOWED_CATEGORIES = {"code/secret-committed", "code/insecure-config"}

# High-precision patterns only. A generic "looks random" rule is a separate,
# explicitly low-confidence check: with this audience a false positive costs
# more than a missed key, because it teaches the user to ignore the report.
RULES: list[dict[str, Any]] = [
    {
        "rule": "aws-access-key",
        "label": "AWS access key ID",
        "severity": "high",
        "confidence": "high",
        "pattern": re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        "impact": "Anyone who can read this repository can try this key against AWS. "
                  "The credential stays valid after you delete the line.",
    },
    {
        "rule": "stripe-secret-live",
        "label": "Stripe live secret key",
        "severity": "critical",
        "confidence": "high",
        "pattern": re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b"),
        "impact": "This key can move money and read every customer of the live account. "
                  "Deleting the file does not revoke it.",
    },
    {
        "rule": "stripe-restricted-live",
        "label": "Stripe live restricted key",
        "severity": "high",
        "confidence": "high",
        "pattern": re.compile(r"\brk_live_[0-9A-Za-z]{20,}\b"),
        "impact": "This key acts on the live Stripe account within its granted scopes.",
    },
    {
        "rule": "github-token",
        "label": "GitHub token",
        "severity": "high",
        "confidence": "high",
        "pattern": re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"),
        "impact": "This token can act on GitHub as the account that issued it, "
                  "including reading private repositories.",
    },
    {
        "rule": "slack-token",
        "label": "Slack token",
        "severity": "high",
        "confidence": "high",
        "pattern": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "impact": "This token can read messages and act in the Slack workspace that issued it.",
    },
    {
        "rule": "openai-key",
        "label": "OpenAI-style API key",
        "severity": "high",
        "confidence": "high",
        "pattern": re.compile(r"\bsk-(?:proj-|ant-|or-)?[A-Za-z0-9_-]{32,}\b"),
        "impact": "This key bills the account that owns it; usage is charged until the key is revoked.",
    },
    {
        "rule": "npm-token",
        "label": "npm token",
        "severity": "high",
        "confidence": "high",
        "pattern": re.compile(r"\bnpm_[0-9A-Za-z]{36}\b"),
        "impact": "This token can publish packages under the account that issued it.",
    },
    {
        "rule": "google-api-key",
        "label": "Google API key",
        "severity": "medium",
        "confidence": "medium",
        "pattern": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "impact": "This key bills the Google Cloud project it belongs to. "
                  "A browser Firebase key is public by design and only matters if it lacks restrictions.",
        "note": "Firebase web API keys are shipped to the browser on purpose; "
                "check the key restrictions in the Google Cloud console before treating this as a leak.",
    },
    {
        "rule": "supabase-secret-key", "label": "Supabase secret key",
        "severity": "high", "confidence": "high",
        "pattern": re.compile(r"\bsb_secret_[A-Za-z0-9_-]{16,}\b"),
        "impact": "This key grants server-side access to the Supabase project.",
    },
    {
        "rule": "private-key-block",
        "label": "private key block",
        "severity": "critical",
        "confidence": "high",
        # The header alone is not the secret and not a fingerprint: two
        # different keys share it. Match through the END marker so the span
        # covers the body, and so `value` derives from the material itself.
        # A key that was cut off has no END marker (this is how a truncated
        # copy is committed), so the second alternative takes the rest of the
        # line: the body is still redacted and still identifies the key.
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
            r"(?:.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
            r"|.*)",
            re.S),
        "impact": "Whoever holds this private key can impersonate the server or decrypt "
                  "traffic protected by it. Replacing the file is not enough: the key must be reissued.",
    },
    {
        "rule": "database-uri-with-password",
        "label": "connection string with an inline password",
        "severity": "high",
        "confidence": "high",
        "pattern": re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)"
            r"://[^\s:@/'\"<>]{1,64}:[^\s@/'\"<>]{3,128}@[^\s/'\"<>]+", re.IGNORECASE),
        "impact": "This string contains a working database password. "
                  "Anyone with repository access can connect if the database is reachable.",
    },
]

# Generic assignment: kept apart precisely because it is the noisy one.
GENERIC_ASSIGN_RE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|auth[_-]?token"
    r"|access[_-]?token|private[_-]?key|password|passwd|pwd)\b\s*[:=]\s*"
    r"['\"]([^'\"\s]{12,})['\"]")
JWT_RE = re.compile(r"\beyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\b")
PLACEHOLDER_RE = re.compile(
    r"(?i)(?:changeme|change[-_ ]?me|your[-_ ]|example|placeholder|dummy|sample"
    r"|fake|redacted|todo|fixme|insert[-_ ]?here|not[-_ ]?a[-_ ]?real"
    r"|lorem|xxxx|<[^>]*>|\$\{|\$\(|%\(|process\.env|os\.environ|getenv"
    r"|env\s*\(|\[[A-Za-z][^\]]*\]|\{[a-z][a-z0-9_.-]*\})")
SUPABASE_PUBLIC_KEY_RE = re.compile(r"\bsb_publishable_[A-Za-z0-9_-]{16,}\b")
REFERENCE_RE = re.compile(r"(?i)^(?:ref|key|token|value|secret|password|passwd|pwd)$")
TRIVIAL_VALUES = {"none", "null", "true", "false", "undefined", "secret", "password", "passwd",
                  "changeme", "test", "admin", "root", "123456", "12345678"}
COMPOSE_CREDENTIAL_NAME_RE = re.compile(
    r"(?i)(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_KEY|APP_KEY|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET|DB_PASS)"
)
COMPOSE_DEFAULT_CREDENTIALS = {"dvwa", "p@ssw0rd", "root", "admin", "password", "passwd",
                               "changeme", "123456", "12345678", "secret", "test"}
COMPOSE_ENV_LIST_RE = re.compile(r"^\s*-\s*([A-Za-z_][A-Za-z0-9_]*)=(.*?)\s*$")
COMPOSE_ENV_MAP_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*?)\s*$")
COMPOSE_FILES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}

AWS_KEY_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def fingerprint(value: str) -> str:
    """Stable identifier for a secret without exposing it."""
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def shannon(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def character_classes(value: str) -> int:
    groups = (any(c.islower() for c in value), any(c.isupper() for c in value),
              any(c.isdigit() for c in value), any(not c.isalnum() for c in value))
    return sum(1 for group in groups if group)


def is_placeholder(value: str) -> bool:
    stripped = value.strip().strip("'\"")
    if len(stripped) < 8:
        return True
    if stripped.upper() == AWS_KEY_EXAMPLE:
        return True
    if stripped.lower() in TRIVIAL_VALUES or REFERENCE_RE.match(stripped):
        return True
    if len(set(stripped)) <= 2:
        return True
    if re.fullmatch(r"[xX*.\-_\s]+", stripped):
        return True
    return bool(PLACEHOLDER_RE.search(stripped))


DEMO_DB_USERS = {"user", "username", "foo", "bar", "bob", "test", "demo",
                 "example", "myuser", "youruser", "pqgotest", "mydb"}
DB_PLACEHOLDER_PASSWORDS = {
    "password", "passwd", "pwd", "pass", "secret", "changeme", "change-me",
    "change_me", "example", "dummy", "sample", "test", "123456", "letmein",
    "admin", "root", "foo", "bar", "bob",
}


def normalize_credential(value: str) -> str:
    """Decodes and flattens a URI credential so `p@ssword` compares as `password`."""
    text = unquote(value).lower().translate(str.maketrans({"@": "a"}))
    return re.sub(r"[^a-z0-9]", "", text)


NORMALIZED_DB_PASSWORDS = {normalize_credential(item) for item in DB_PLACEHOLDER_PASSWORDS}
NORMALIZED_DEMO_USERS = {normalize_credential(item) for item in DEMO_DB_USERS}


def is_database_uri_example(value: str) -> bool:
    """Recognize only database URI examples, without weakening other rules."""
    try:
        parsed = urlsplit(value)
        username = parsed.username
        password = parsed.password
        host = parsed.hostname
    except ValueError:
        return False
    if username is None or password is None:
        return False
    username, password = normalize_credential(username), normalize_credential(password)
    if password not in NORMALIZED_DB_PASSWORDS:
        return False
    if username in NORMALIZED_DEMO_USERS:
        return True
    if host is None:
        return False
    host = host.lower().rstrip(".")
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "host", "db", "example.com", "1.2.3.4"}:
        return True
    if host.endswith(".example") or host.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(host)
        return any(address in ipaddress.ip_network(network) for network in
                   ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
    except ValueError:
        return False


def looks_random(value: str) -> bool:
    return shannon(value) >= 3.4 and character_classes(value) >= 2 and not is_placeholder(value)


def clip(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 1] + "…"


def redact_span(line: str, start: int, end: int, label: str) -> str:
    """Removes the secret from the cited line, keeping the surrounding code."""
    safe = f"{line[:start]}[REDACTED:{label}]{line[end:]}"
    return triage.excerpt(safe, EXCERPT_MAX)


# ---------------------------------------------------------------- discovery

def git_files(root: Path) -> tuple[list[Path], set[str]] | None:
    """What git would put in the repository: tracked plus untracked, ignored excluded.

    A freshly generated project has no committed files yet, so `ls-files` alone
    would read nothing. `--others --exclude-standard` adds the files that are
    about to be committed and leaves out what `.gitignore` already protects.
    """
    try:
        cached = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached"],
            capture_output=True, timeout=60, check=False,
        )
        others = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--others", "--exclude-standard"],
            capture_output=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if cached.returncode != 0 or others.returncode != 0:
        return None
    tracked_names = {name for name in cached.stdout.decode("utf-8", "replace").split("\0") if name}
    names = list(tracked_names)
    names += [name for name in others.stdout.decode("utf-8", "replace").split("\0")
              if name and name not in tracked_names]
    return [root / name for name in names], tracked_names


def walk_files(root: Path, max_files: int) -> list[Path]:
    found: list[Path] = []
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".git"))
        for name in sorted(files):
            found.append(Path(current) / name)
            if len(found) >= max_files:
                return found
    return found


def is_test_path(path: Path, root: Path) -> bool:
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        parts = path.parts
    if any(part.lower() in TEST_DIRS for part in parts[:-1]):
        return True
    return bool(TEST_FILE_RE.match(path.name))


def is_example_path(path: Path, root: Path) -> bool:
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        parts = path.parts
    return (any(part.lower() in EXAMPLE_DIRS for part in parts[:-1])
            or bool(EXAMPLE_FILE_RE.match(path.name))
            or path.suffix.lower() in DOC_SUFFIXES)


def select_files(root: Path, *, all_files: bool, include_tests: bool,
                 include_examples: bool, excludes: Sequence[str],
                  max_files: int) -> tuple[list[Path], list[Path], set[str] | None, list[str], int, int]:
    git_view = None if all_files else git_files(root)
    tracked_names: set[str] | None = None
    if git_view is None:
        candidates = walk_files(root, max_files * 4)
    else:
        candidates, tracked_names = git_view
    selected: list[Path] = []
    skipped: list[Path] = []
    notes: list[str] = []
    skipped_tests = 0
    skipped_examples = 0
    for path in candidates:
        if len(selected) >= max_files:
            notes.append(f"file limit reached at {max_files}: the remaining files were not read")
            break
        try:
            relative = path.relative_to(root)
        except ValueError:
            relative = path
        if any(fnmatch.fnmatch(str(relative), pattern) for pattern in excludes):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        if path.name.startswith(".env"):
            # An untracked .env is a configuration risk, not a published secret.
            # `env_checks` reports it without reading the content.
            if tracked_names is None or relative.as_posix() not in tracked_names:
                skipped.append(path)
                continue
        if not include_tests and is_test_path(path, root):
            skipped.append(path)
            skipped_tests += 1
            continue
        if not include_examples and is_example_path(path, root):
            skipped.append(path)
            skipped_examples += 1
            continue
        if SKIP_FILE_RE.match(path.name):
            skipped.append(path)
            continue
        selected.append(path)
    return selected, skipped, tracked_names, notes, skipped_tests, skipped_examples


# ---------------------------------------------------------------- detection

class Hit:
    """One identified secret. The value is kept only in memory, never serialized."""

    __slots__ = ("rule", "label", "severity", "confidence", "path", "line", "column",
                 "excerpt", "value", "note", "occurrences", "locations", "credential_type")

    def __init__(self, *, rule: str, label: str, severity: str, confidence: str,
                 path: Path, line: int, column: int, excerpt: str, value: str,
                 note: str | None, credential_type: str | None = None) -> None:
        self.rule = rule
        self.label = label
        self.severity = severity
        self.confidence = confidence
        self.path = path
        self.line = line
        self.column = column
        self.excerpt = excerpt
        self.value = value
        self.note = note
        self.credential_type = credential_type
        self.occurrences = 1
        self.locations = [f"{path.as_posix()}:{line}"]

    @property
    def key(self) -> tuple[str, str]:
        return self.rule, fingerprint(self.value)


def jwt_claims(value: str) -> tuple[str | None, str | None]:
    """Reads role and issuer claims without validating the JWT."""
    parts = value.split(".")
    if len(parts) != 3:
        return None, None
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload.encode("ascii"))
        data = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None, None
    role = data.get("role") if isinstance(data, dict) else None
    issuer = data.get("iss") if isinstance(data, dict) else None
    return (role if isinstance(role, str) else None,
            issuer if isinstance(issuer, str) else None)


def jwt_role(value: str) -> str | None:
    return jwt_claims(value)[0]


def plausible_key_body(block: str) -> bool:
    """Reject marker-only and prose matches while retaining real PEM material."""
    lines = block.replace("\\r", "\n").replace("\\n", "\n").splitlines()
    marker = re.compile(r"-----BEGIN .*?PRIVATE KEY(?: BLOCK)?-----")
    marker_index = next((i for i, line in enumerate(lines) if marker.search(line)), None)
    if marker_index is None:
        return False
    same_line = marker.sub("", lines[marker_index])
    if len(re.sub(r"[^A-Za-z0-9+/=]", "", same_line)) >= 64:
        return True
    for line in lines[marker_index + 1:]:
        if "-----END" in line:
            break
        body = line.strip().strip("'\",;`")
        if body and len(body) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=]+", body):
            return True
    return False


def private_key_identity(block: str) -> str:
    """Normalizes a key block so one key matches across its encodings.

    The same PEM material is written as `\\r\\n` escapes in one file and real
    newlines in another. Only the base64 body identifies the key, so the
    markers, the whitespace and the escapes are removed before hashing.
    """
    body = re.sub(r"-----BEGIN[^-]*-----|-----END[^-]*-----", " ", block)
    body = re.sub(r"\\[nrt]", "", body)
    body = re.sub(r"[^A-Za-z0-9+/=]", "", body)
    return body or block


def read_key_block(lines: Sequence[str], start: int, first: str) -> str:
    """Returns key material for the fingerprint, never for display.

    A PEM file puts the body on the following lines, so a header-only match
    would give every key of that type the same fingerprint and merge two
    different keys into one finding. The lookahead stops at the END marker or
    after a bounded number of lines and characters.
    """
    if "-----END" in first:
        return first
    parts = [first]
    total = len(first)
    for raw in lines[start + 1:start + 1 + KEY_BLOCK_LOOKAHEAD]:
        parts.append(raw)
        total += len(raw)
        if "-----END" in raw or total >= KEY_BLOCK_MAX_CHARS:
            break
    return "\n".join(parts)


def scan_text(path: Path, text: str, hits: dict[tuple[str, str], Hit],
              *, example: bool) -> dict[str, int]:
    """Matches one file. Returns counters used for the coverage block."""
    stats = {"lines": 0, "jwt_public": 0, "jwt_service": 0}
    parsed_lines = text.splitlines()
    compose_environment_indent: int | None = None
    for index, raw in enumerate(parsed_lines):
        number = index + 1
        if number > 200_000:
            break
        line = raw[:LINE_MAX]
        stats["lines"] += 1
        is_compose = path.name.lower() in COMPOSE_FILES or path.name.lower().endswith((".compose.yml", ".compose.yaml"))
        indent = len(line) - len(line.lstrip())
        if is_compose and re.match(r"^\s*environment\s*:\s*(?:#.*)?$", line):
            compose_environment_indent = indent
            continue
        if is_compose and line.strip() and not line.lstrip().startswith("#") and compose_environment_indent is not None and indent <= compose_environment_indent:
            compose_environment_indent = None
        if is_compose and compose_environment_indent is not None:
            match = COMPOSE_ENV_LIST_RE.match(line) or COMPOSE_ENV_MAP_RE.match(line)
            if match:
                name, value = match.group(1), match.group(2).strip().strip("'\"")
                if (COMPOSE_CREDENTIAL_NAME_RE.search(name) and value and
                        value.lower() not in {"true", "false", "null", "none"} and
                        not PLACEHOLDER_RE.search(value) and not value.startswith(("${", "$("))):
                    default = value.lower() in COMPOSE_DEFAULT_CREDENTIALS
                    excerpt = redact_span(line, match.start(2), match.end(2), name)
                    hit = Hit(rule="compose-default-credential" if default else "compose-literal-credential",
                              label=name, severity="low" if default else "medium",
                              confidence="high" if default else "medium", path=path, line=number,
                              column=match.start(2) + 1, excerpt=excerpt, value=value,
                              note=None, credential_type="default_credential" if default else "generic_credential")
                    _register(hits, hit)
                    # A Compose environment entry is one credential: do not let the
                    # generic assignment rule report the same value a second time.
                    continue
        for public_match in SUPABASE_PUBLIC_KEY_RE.finditer(line):
            stats["jwt_public"] += 1

        for rule in RULES:
            for match in rule["pattern"].finditer(line):
                value = match.group(0)
                if is_placeholder(value):
                    continue
                if (rule["rule"] == "database-uri-with-password"
                        and is_database_uri_example(value)):
                    continue
                if rule["rule"] == "google-api-key" and not looks_random(value):
                    continue
                if rule["rule"] == "private-key-block":
                    block = read_key_block(parsed_lines, index, value)
                    if not plausible_key_body(block):
                        continue
                    value = private_key_identity(block)
                excerpt = redact_span(line, match.start(), match.end(), rule["label"])
                hit = Hit(rule=rule["rule"], label=rule["label"], severity=rule["severity"],
                          confidence=rule["confidence"], path=path, line=number,
                          column=match.start() + 1, excerpt=excerpt, value=value,
                          note=rule.get("note"), credential_type="provider_secret")
                _register(hits, hit)

        for match in JWT_RE.finditer(line):
            value = match.group(0)
            role, issuer = jwt_claims(value)
            if role == "anon":
                stats["jwt_public"] += 1
                continue
            if role != "service_role":
                continue
            stats["jwt_service"] += 1
            demo = issuer == "supabase-demo"
            excerpt = redact_span(line, match.start(), match.end(), "Supabase service_role key")
            hit = Hit(rule="supabase-service-role", label="Supabase service_role key",
                      severity="low" if demo or example else "high",
                      confidence="high" if demo else "medium", path=path, line=number,
                      column=match.start() + 1, excerpt=excerpt, value=value,
                      note=("This is the demo key published in the Supabase documentation: it only works "
                            "against a local stack that uses the default demo secret." if demo else
                            "service_role bypasses row level security. In a server-only .env "
                            "this is expected; in code that ships to the browser it is a leak."),
                      credential_type="provider_secret")
            _register(hits, hit)

        for match in GENERIC_ASSIGN_RE.finditer(line):
            value = match.group(2)
            if value.startswith(("sb_publishable_", "sb_secret_")):
                continue
            if re.fullmatch(r"[a-z][a-z0-9_]*", value):
                continue
            if not looks_random(value):
                continue
            excerpt = redact_span(line, match.start(2), match.end(2), match.group(1))
            hit = Hit(rule="generic-secret", label=f"possible secret assigned to {match.group(1)}",
                      severity="medium", confidence="low", path=path, line=number,
                      column=match.start(2) + 1, excerpt=excerpt, value=value,
                      note="This rule matches a pattern, not a known credential format: "
                            "confirm manually before treating it as a leaked secret.")
            hit.credential_type = "generic_credential"
            _register(hits, hit)

        if example:
            # Examples and documentation are scanned only to keep the count honest;
            # their matches are reported as low confidence in a separate rule id.
            for hit in list(hits.values()):
                if hit.path == path:
                    hit.severity = "low"
                    hit.confidence = "low"
                    hit.note = (hit.note or "") + " Found in test, example or documentation scope."
    return stats


def _register(hits: dict[tuple[str, str], Hit], hit: Hit) -> None:
    existing = hits.get(hit.key)
    if existing is None:
        hits[hit.key] = hit
        return
    existing.occurrences += 1
    if len(existing.locations) < 5:
        existing.locations.append(f"{hit.path.as_posix()}:{hit.line}")


def env_checks(root: Path, *, tracked_names: set[str] | None) -> tuple[list[dict[str, Any]], list[str]]:
    """Reports a `.env` that git can pick up. The content is never read here."""
    findings: list[dict[str, Any]] = []
    notes: list[str] = []
    git_mode = tracked_names is not None
    env_tracked = bool(tracked_names and ".env" in tracked_names)

    def ignored(path: Path) -> bool | None:
        try:
            completed = subprocess.run(
                ["git", "-C", str(root), "check-ignore", "-q", "--", path.name],
                capture_output=True, timeout=30, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if completed.returncode == 0:
            return True
        if completed.returncode == 1:
            return False
        return None

    env_file = root / ".env"
    if env_file.is_file() and not env_tracked:
        state = ignored(env_file) if git_mode else None
        if state is False:
            findings.append(triage.finding(
                title="Local .env file is not ignored by git",
                category="code/insecure-config",
                severity="medium",
                confidence="medium",
                evidence_items=[{
                    "source": ".env",
                    "locator": "working tree",
                    "excerpt": ".env exists in the working tree and .gitignore does not cover it",
                    "redacted": True,
                    "source_type": "code",
                }],
                impact="The next `git add .` can publish every credential in this file. "
                       "The content was not read by this scan and nothing in it was reported.",
                action="patch",
                command="printf '\\n.env\\n' >> .gitignore",
                rollback="remove the added line from .gitignore if it was added by mistake",
                not_observed=["the file content was not read: no value in it was checked"],
            ))
        elif state is None and not git_mode:
            notes.append(".env exists but the directory is not a git repository: ignore status not checked")

    if env_tracked:
        findings.append(triage.finding(
            title="A .env file is tracked by the repository",
            category="code/secret-committed",
            severity="high",
            confidence="high",
            evidence_items=[{
                "source": ".env",
                "locator": "git ls-files --cached",
                "excerpt": ".env is under version control",
                "redacted": True,
                "source_type": "command",
            }],
            impact="Every credential in this file is part of the repository, including "
                   "in clones and forks. Removing it from the last commit does not remove it "
                   "from earlier commits.",
            action="patch",
            command="git rm --cached .env && git commit -m 'stop tracking .env'",
            rollback="git add .env restores tracking if the change was a mistake",
            not_observed=["git history was not rewritten", "no credential was rotated"],
        ))
    return findings, notes


# ---------------------------------------------------------------- reporting

def build_findings(hits: Iterable[Hit]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for hit in sorted(hits, key=lambda h: (SEVERITY_RANK[h.severity],
                                           CONFIDENCE_RANK[h.confidence], h.rule)):
        if len(items) >= MAX_FINDINGS:
            break
        action = "rotate-credential" if hit.confidence == "high" else "investigate"
        observations: dict[str, Any] = {
            "secret_type": hit.label,
            "fingerprint_sha256_12": fingerprint(hit.value),
            "occurrences": hit.occurrences,
            "locations": hit.locations,
            "column": hit.column,
        }
        if hit.credential_type:
            observations["credential_type"] = hit.credential_type
        if hit.rule not in {"private-key-block", "database-uri-with-password", "generic-secret",
                            "compose-literal-credential", "compose-default-credential"}:
            observations["prefix"] = hit.value[:4]
        command = None  # revoking depends on the provider; a guessed command is worse than none
        items.append(triage.finding(
            title=(f"Default credential in a Compose file: {hit.label}" if hit.rule == "compose-default-credential"
                   else f"Literal credential in a Compose file: {hit.label}" if hit.rule == "compose-literal-credential"
                   else f"Committed {hit.label}"),
            category="code/secret-committed",
            severity=hit.severity,
            confidence=hit.confidence,
            evidence_items=[{
                "source": hit.path.as_posix(),
                "locator": f"line {hit.line}",
                "excerpt": hit.excerpt,
                "redacted": True,
                "source_type": "code",
            }],
            impact=("A default/demo credential is declared; it is acceptable only for an isolated local lab and must not be reused in a shared or reachable environment."
                    if hit.rule == "compose-default-credential" else
                    "Anyone with repository access can use this credential if the service is reachable."
                    if hit.rule == "compose-literal-credential" else
                    IMPACTS.get(hit.rule, "A credential was found in the repository. "
                                          "Treat it as leaked until proven otherwise.")),
            action=action,
            rollback=("not reversible by rollback: rotating invalidates the exposed credential. "
                      "The new value must be stored outside the repository, and the old one deleted "
                      "at the provider."),
            command=command,
            observations=observations,
            false_positive_notes=hit.note,
            not_observed=[
                "the credential was not used: no provider was contacted",
                "rotation and revocation were not performed",
                f"git history was not scanned (occurrence count is the working tree only: {hit.occurrences})",
            ],
        ))
    return items


RULE_IMPACT = {
    "supabase-service-role": "This key bypasses row level security: every table it can reach "
                             "is readable and writable. In code that reaches the browser it "
                             "exposes the whole database.",
    "generic-secret": "A value that looks like a credential is assigned in this file. "
                      "If it is real, treat it as leaked; if it is a sample, this is noise.",
}

IMPACTS: dict[str, str] = {rule["rule"]: rule["impact"] for rule in RULES}
IMPACTS.update(RULE_IMPACT)


def build_result(*, root: Path, findings: list[dict[str, Any]], scanned: int,
                 skipped: int, files_skipped_tests: int, files_skipped_examples: int,
                 bytes_read: int, tracked: bool, include_tests: bool,
                 include_examples: bool, notes: list[str], limits: dict[str, Any],
                 now: datetime, host: str, scan_id: str, jwt_public: int) -> dict[str, Any]:
    findings = sorted(findings, key=lambda f: (SEVERITY_RANK[f["severity"]],
                                               CONFIDENCE_RANK[f["confidence"]],
                                               f["title"]))
    for index, item in enumerate(findings, 1):
        item["id"] = f"F-{index:03d}"
    triage.mark_origin(findings)

    counts = {level: 0 for level in ("critical", "high", "medium", "low")}
    for item in findings:
        counts[item["severity"]] += 1
    verdict = "attention" if findings else "stable"

    not_evaluated = [
        "git history was not scanned: a credential removed in a later commit is still in the history",
        "binary files, files above the size limit and ignored directories were not read",
        "no provider was contacted: whether a credential is still active was not verified",
        "absence of a match is not proof that no secret is committed",
    ]
    if files_skipped_tests:
        not_evaluated.append(
            f"{files_skipped_tests} test and fixture files were not read "
            "(--include-tests to read them)")
    if files_skipped_examples:
        not_evaluated.append(
            f"{files_skipped_examples} documentation, example and sample files were not read "
            "(--include-examples to read them); anything committed there is already public, "
            "so read them with that flag before concluding that nothing leaked")
    if not tracked:
        not_evaluated.append("git was not available or the directory is not a repository: "
                             "every reachable file was walked instead of tracked files only")
    if jwt_public:
        not_evaluated.append(
            f"{jwt_public} Supabase anon and publishable key(s) were ignored on purpose: "
            "these keys are public by design")
    not_evaluated.extend(notes)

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
            "verdict": verdict,
            "counts": counts,
            "correlations": [],
            "not_observed": [
                "no usage of any credential was observed: this scan does not read logs",
            ],
            "coverage": {
                "files_scanned": scanned,
                "files_skipped": skipped,
                "files_skipped_tests": files_skipped_tests,
                "files_skipped_examples": files_skipped_examples,
                "bytes_read": bytes_read,
                "tracked_only": tracked,
                "git_history_scanned": False,
                "include_tests": include_tests,
                "include_examples": include_examples,
                "public_keys_ignored": jwt_public,
                "not_evaluated": not_evaluated,
            },
        },
    }


def render_markdown(result: dict[str, Any]) -> str:
    scan = result["scan"]
    summary = result["summary"]
    coverage = summary["coverage"]
    lines = [
        f"# Committed secrets — {scan['project']}",
        "",
        f"**Verdict:** {summary['verdict']}",
        f"**Findings:** " + " · ".join(
            f"{SEVERITY_LABEL[level].lower()} {count}"
            for level, count in summary["counts"].items()),
        f"**Files read:** {coverage['files_scanned']} "
        f"(skipped {coverage['files_skipped']})",
        "",
        "## What was not checked",
        "",
    ]
    lines += [f"- {item}" for item in coverage["not_evaluated"]]
    lines += ["", "## Findings", ""]
    if not result["findings"]:
        lines += [
            "No credential matched the patterns of this scan.",
            "",
            "That is not a statement that the repository is clean: see the list above.",
            "",
        ]
    for item in result["findings"]:
        rec = item["recommendation"]
        lines += [
            f"### [{SEVERITY_LABEL[item['severity']]}] {item['title']} ({item['id']})",
            "",
            f"- **Confidence:** {item['confidence']}",
            f"- **Where:** `{item['evidence'][0]['source']}` "
            f"{item['evidence'][0]['locator']}",
            f"- **Line, with the value removed:** `{item['evidence'][0]['excerpt']}`",
            f"- **Why it matters:** {item['impact']}",
            f"- **What to do:** {rec['action']} (requires approval)"
            + (f" — `{rec['command']}`" if rec.get("command") else ""),
        ]
        observations = item.get("observations") or {}
        if observations.get("fingerprint_sha256_12"):
            prefix = observations.get("prefix")
            identity = f"hash `{observations['fingerprint_sha256_12']}`"
            if prefix:
                identity = f"prefix `{prefix}`, " + identity
            lines.append(
                f"- **How to identify it without exposing it:** {identity}, "
                f"{observations.get('occurrences', 1)} occurrence(s)")
        if item.get("false_positive_notes"):
            lines.append(f"- **Before acting:** {item['false_positive_notes']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def validate(result: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if result.get("schema_version") != SCHEMA_VERSION:
        errors.append("invalid schema_version")
    findings = result.get("findings") or []
    if not isinstance(findings, list):
        return ["findings is not a list"]
    for item in findings:
        if item.get("category") not in ALLOWED_CATEGORIES:
            errors.append(f"{item.get('id')}: category outside the list")
        if item.get("origin") != "script":
            errors.append(f"{item.get('id')}: missing origin")
        if not item.get("evidence"):
            errors.append(f"{item.get('id')}: no evidence")
    counts = result.get("summary", {}).get("counts", {})
    if sum(counts.values()) != len(findings):
        errors.append("counts do not match findings")
    return errors


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Find credentials committed to a repository without printing them.")
    parser.add_argument("paths", nargs="*", default=["."],
                        help="repository to scan (default: current directory)")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--output", default=None, help="output file (default: stdout)")
    parser.add_argument("--all-files", action="store_true",
                        help="walk every file instead of using git ls-files")
    parser.add_argument("--include-tests", action="store_true",
                        help="also read test and fixture files")
    parser.add_argument("--include-examples", action="store_true",
                        help="also read .env.example, samples and documentation")
    parser.add_argument("--exclude", action="append", default=[],
                        help="glob to skip, relative to the repository root")
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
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

    limits = {
        "max_files": args.max_files,
        "max_file_bytes": MAX_FILE_BYTES,
        "max_findings": MAX_FINDINGS,
        "line_max": LINE_MAX,
    }

    selected, skipped, tracked_names, notes, skipped_tests, skipped_examples = select_files(
        root, all_files=args.all_files, include_tests=args.include_tests,
        include_examples=args.include_examples, excludes=args.exclude,
        max_files=args.max_files,
    )

    hits: dict[tuple[str, str], Hit] = {}
    bytes_read = 0
    scanned = 0
    jwt_public = 0
    for path in selected:
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            notes.append(f"{path.name}: above the size limit, not read")
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            notes.append(f"{path.name}: could not be read")
            continue
        if b"\0" in raw[:8192]:
            skipped.append(path)
            continue
        text = raw.decode("utf-8", "replace")
        try:
            relative = path.relative_to(root)
        except ValueError:
            relative = path
        stats = scan_text(relative, text, hits,
                          example=is_example_path(path, root) or is_test_path(path, root))
        jwt_public += stats["jwt_public"]
        bytes_read += len(raw)
        scanned += 1

    findings, env_notes = env_checks(root, tracked_names=tracked_names)
    notes.extend(env_notes)
    findings.extend(build_findings(list(hits.values())))
    if len(hits) > MAX_FINDINGS:
        notes.append(f"finding list truncated at {MAX_FINDINGS}")
    result = build_result(root=root, findings=findings, scanned=scanned,
                          skipped=len(skipped), files_skipped_tests=skipped_tests,
                          files_skipped_examples=skipped_examples, bytes_read=bytes_read,
                          tracked=tracked_names is not None,
                          include_tests=args.include_tests,
                          include_examples=args.include_examples, notes=notes,
                          limits=limits, now=now, host=host, scan_id=scan_id,
                          jwt_public=jwt_public)

    errors = validate(result)
    if errors:
        print("internal validation failed: " + "; ".join(errors), file=sys.stderr)
        return 1

    output = json.dumps(result, ensure_ascii=False, indent=2) if args.format == "json" \
        else render_markdown(result)
    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    counts = result["summary"]["counts"]
    return 3 if counts["critical"] or counts["high"] else 0


if __name__ == "__main__":
    sys.exit(main())
