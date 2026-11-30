#!/usr/bin/env python3
"""php_audit.py — read-only static audit of PHP code.

Looks for dangerous patterns (execution, inclusion, SQL, upload, secrets) and
PHP 5/7 incompatibilities for PHP 8. Emits JSON in the contract of
references/finding-schema.md or Markdown for human reading.

Read-only. It does not run the analyzed code, install anything or
change permissions. The analysis is lexical: it does not follow flow between files.
To tell a tracked .env from a local one it runs the local, read-only git ls-files;
when git is unavailable or the path is not a repository, the git state is reported
as unknown instead of being guessed.

Usage:
    ./php_audit.py /var/www/app
    ./php_audit.py app/ --format md --output /tmp/php-audit.md
    ./php_audit.py app/ --include-vendor

Exit codes:
    0  ran, no high/critical finding
    1  execution error
    2  incorrect usage
    3  ran and found a high or critical finding
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

# Reuses redaction and validation from log_triage: a single output contract.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import log_triage as triage  # noqa: E402

SCHEMA_VERSION = triage.SCHEMA_VERSION
TOOL = "php_audit"
MIGRATION_CATEGORY = "legacy/migration-blocker"
EXCERPT_MAX = triage.EXCERPT_MAX
SEVERITY_RANK = triage.SEVERITY_RANK
SEVERITY_LABEL = triage.SEVERITY_LABEL
CONFIDENCE_RANK = triage.CONFIDENCE_RANK
REDACTION_ENABLED = True

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 5000
PHP_SUFFIXES = {".php", ".phtml", ".phps", ".inc", ".php3", ".php4", ".php5", ".php7", ".php8"}
KEY_SUFFIXES = {".pem", ".key"}
SPECIAL_NAMES = {"composer.json", "Dockerfile", ".php-version", ".tool-versions"}
SKIP_DIRS_ALWAYS = {".git", ".hg", ".svn", "__pycache__"}
SKIP_DIRS_DEFAULT = {"vendor", "node_modules", "bower_components"}

SECRET_NAME_RE = re.compile(
    r"(?i)(?:^|[_-])(pass|password|passwd|pwd|secret|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|client[_-]?secret|db[_-]?pass|app[_-]?key)(?:$|[_-])"
)
PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:|changeme|change[-_ ]?me|your[-_ ].*|example.*|sample.*|todo|fixme|"
    r"x{3,}|\*{3,}|<.*>|null|none|test|dummy|placeholder|secret|password|pass|"
    r"somerandomstring\w*|testtest\w*|secret[_\-][a-z_\-]*password\w*|"
    r"\.{3,}|-+)$"
)
PASSWORD_SEGMENTS = {"pass", "password", "passwd", "pwd"}
# A credential is a value, not a category. PHPExcel ships 22 constants such as
# `const TOKEN_SUBTYPE_RANGE = 1;`, which a name-only rule reads as tokens.
MIN_CREDENTIAL_LEN = 12
MIN_PASSWORD_LEN = 4
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
REQUEST_RE = r"\$_(?:POST|GET|REQUEST|COOKIE|SERVER)"

# (regex with an "fn" group, version in which it was removed)
REMOVED_FUNCTIONS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?P<fn>mysql_[a-z_]+)\s*\(", re.I), "7.0"),
    (re.compile(r"\b(?P<fn>ereg(?:i)?(?:_replace)?)\s*\(", re.I), "7.0"),
    (re.compile(r"\b(?P<fn>spliti?|sql_regcase)\s*\(", re.I), "7.0"),
    (re.compile(r"\b(?P<fn>call_user_method(?:_array)?)\s*\(", re.I), "7.0"),
    (re.compile(r"\b(?P<fn>set_socket_blocking)\s*\(", re.I), "7.0"),
    (re.compile(r"\b(?P<fn>set_magic_quotes_runtime)\s*\(", re.I), "7.0"),
    (re.compile(r"\b(?P<fn>mcrypt_[a-z_]+)\s*\(", re.I), "7.2"),
    (re.compile(r"\b(?P<fn>each)\s*\(", re.I), "8.0"),
    (re.compile(r"\b(?P<fn>create_function)\s*\(", re.I), "8.0"),
    (re.compile(r"\b(?P<fn>get_magic_quotes_gpc|get_magic_quotes_runtime)\s*\(", re.I), "8.0"),
    (re.compile(r"\b(?P<fn>money_format)\s*\(", re.I), "8.0"),
    (re.compile(r"\b(?P<fn>hebrevc|convert_cyr_string|ezmlm_hash)\s*\(", re.I), "8.0"),
    (re.compile(r"\b(?P<fn>fgetss)\s*\(", re.I), "8.0"),
    (re.compile(r"\b(?P<fn>image2wbmp|png2wbmp|jpeg2wbmp)\s*\(", re.I), "8.0"),
    (re.compile(r"\b(?P<fn>ldap_sort|read_exif_data)\s*\(", re.I), "8.0"),
    (re.compile(r"\b(?P<fn>gmp_random)\s*\(", re.I), "8.0"),
    (re.compile(r"\bfunction\s+(?P<fn>__autoload)\s*\(", re.I), "8.0"),
    (re.compile(r"(?P<fn>\$HTTP_RAW_POST_DATA)\b"), "7.0"),
]

CURLY_OFFSET_RE = re.compile(r"(?P<fn>\$[A-Za-z_]\w*)\s*\{[^}\n]*\}")
RCE_RE = re.compile(
    rf"\b(?P<fn>eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)"
    rf"\s*\([^;]{{0,300}}{REQUEST_RE}", re.I | re.S
)
CREATE_FUNCTION_RE = re.compile(
    rf"\b(?P<fn>create_function)\s*\([^;]{{0,300}}{REQUEST_RE}", re.I | re.S
)
INCLUDE_RE = re.compile(
    rf"\b(?P<fn>include_once|include|require_once|require)\s*\(?\s*[^;]{{0,150}}{REQUEST_RE}",
    re.I | re.S,
)
UNSERIALIZE_RE = re.compile(
    rf"\b(?P<fn>unserialize)\s*\(\s*[^;]{{0,150}}{REQUEST_RE}", re.I | re.S
)
EXTRACT_RE = re.compile(rf"\b(?P<fn>extract)\s*\(\s*{REQUEST_RE}", re.I | re.S)
SQL_RE = re.compile(
    rf"\b(?P<fn>mysql_query|mysqli_query|pg_query|sqlite_query|->query)"
    rf"\s*\([^;]{{0,500}}{REQUEST_RE}", re.I | re.S
)
UPLOAD_RE = re.compile(
    r"\b(?P<fn>move_uploaded_file|copy)\s*\([^;]{0,500}\$_FILES", re.I | re.S
)
WEAK_HASH_RE = re.compile(r"\b(?P<fn>md5|sha1)\s*\(\s*\$(?P<var>[A-Za-z_]\w*)", re.I)


@dataclass
class Draft:
    key: tuple[Any, ...]
    path: str
    title: str
    category: str
    severity: str
    confidence: str
    impact: str
    action: str
    command: str | None = None
    rollback: str | None = None
    false_positive_notes: str = ""
    not_observed: list[str] = field(default_factory=list)
    observations: dict[str, Any] = field(default_factory=dict)
    lines: list[int] = field(default_factory=list)
    excerpts: dict[int, str] = field(default_factory=dict)
    locator_override: str | None = None


# ----------------------------------------------------------------- PHP lexer

def lex_php(text: str) -> tuple[str, list[tuple[str, int]]]:
    """Masks comments and strings, preserving length and line breaks.

    Returns (masked_code, strings). The masked code allows searching for
    real calls without matching text inside a comment or string. The strings
    are used for secrets and for the /e modifier of preg_replace.
    """
    n = len(text)
    out = list(text)
    strings: list[tuple[str, int]] = []
    i = 0
    line = 1

    def blank(start: int, end: int) -> None:
        nonlocal line
        for pos in range(start, min(end, n)):
            if text[pos] == "\n":
                line += 1
            else:
                out[pos] = " "

    while i < n:
        ch = text[i]

        if ch == "\n":
            line += 1
            i += 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i)
            if end < 0:
                end = n
            blank(i, end)
            i = end
            continue

        if ch == "#" and not (i + 1 < n and text[i + 1] == "["):
            end = text.find("\n", i)
            if end < 0:
                end = n
            blank(i, end)
            i = end
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            blank(i, end)
            i = end
            continue

        if ch in ("'", '"', "`"):
            quote = ch
            start_line = line
            j = i + 1
            buf: list[str] = []
            while j < n:
                current = text[j]
                if current == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    if text[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if current == quote:
                    j += 1
                    break
                if current == "\n":
                    line += 1
                buf.append(current)
                j += 1
            blank(i, j)
            strings.append(("".join(buf), start_line))
            i = j
            continue

        if text.startswith("<<<", i):
            match = re.match(r"<<<[ \t]*(['\"]?)([A-Za-z_]\w*)\1\r?\n", text[i:])
            if match:
                label = match.group(2)
                start = i + match.end()
                start_line = line + 1
                closing = re.compile(r"^[ \t]*" + re.escape(label) + r";?[ \t]*$", re.M)
                found = closing.search(text, start)
                end = found.end() if found else n
                content = text[start:found.start()] if found else text[start:]
                strings.append((content, start_line))
                blank(i, end)
                i = end
                continue

        i += 1

    return "".join(out), strings


def line_of(masked: str, pos: int) -> int:
    return masked.count("\n", 0, pos) + 1


def line_text(lines: list[str], number: int) -> str:
    if 1 <= number <= len(lines):
        return lines[number - 1]
    return ""


# ------------------------------------------------- taint (initial, same file)
#
# The direct patterns above only see a superglobal that sits inside the sink
# call. Real code assigns first: `$id = $_REQUEST['id'];` then
# `"SELECT ... '$id'"`. This pass follows that single hop, inside one file.
# It is deliberately conservative: one variable at a time, statement order,
# a fixed sanitizer list, and no cross-file or cross-function flow. A tainted
# value that is never used in a sink produces nothing.

_TAINT_SOURCE_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|ENV)\b"
                              r"|php://input", re.I)
# $_SERVER is mostly server-derived. Only the keys that carry client input are
# sources. PHP_SELF, PATH_INFO and SCRIPT_NAME depend on the server and on the
# vhost configuration; treating them as request data flags every setup script.
_SERVER_KEY_RE = re.compile(
    r"\$_SERVER\s*\[\s*['\"](?:HTTP_[A-Z_]+|QUERY_STRING|REQUEST_URI)['\"]",
    re.I,
)
_EXPR_RE = re.compile(r"\$[A-Za-z_]\w*(?:\s*\[[^\]]*\])?")
# A numeric guard (`is_numeric`, `ctype_digit`, an int/float filter) on the exact
# expression makes the value safe in a command and in a numeric SQL comparison.
_GUARD_RE = re.compile(
    r"\b(?:is_numeric|ctype_digit)\s*\(\s*(\$[A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*\)"
    r"|filter_var\s*\(\s*(\$[A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*,"
    r"\s*FILTER_VALIDATE_(?:INT|FLOAT|INTEGER)\b",
    re.I,
)
# preg_match('/^\d+$/', $id) is the same guard written as a regex.
_PREG_GUARD_RE = re.compile(
    r"preg_match\s*\(\s*(['\"])(?P<pattern>[^'\"]*)\1\s*,"
    r"\s*(?P<expr>\$[A-Za-z_]\w*(?:\s*\[[^\]]*\])?)",
    re.I,
)
_NUMERIC_PATTERN_RE = re.compile(r"\^.*(?:\\d|\[0-9\]).*\$")
_SANITIZER_APPLIED_RE = re.compile(
    r"\b(?:intval|floatval|doubleval|basename|escapeshellarg|escapeshellcmd|"
    r"htmlspecialchars|htmlentities|strip_tags|mysqli_real_escape_string|"
    r"pg_escape_string|real_escape_string|rawurlencode|urlencode|addcslashes)"
    r"\s*\((?:[^()]|\([^()]*\))*\)"
    r"|\(\s*(?:int|float|bool)\s*\)\s*\$[A-Za-z_]\w*",
    re.I,
)
_VAR_RE = re.compile(r"\$[A-Za-z_]\w*")
_ASSIGN_RE = re.compile(r"(?<![\w$])\$([A-Za-z_]\w*)\s*=(?!=)")
_APPEND_ASSIGN_RE = re.compile(r"(?<![\w$])\$([A-Za-z_]\w*)\s*\.=")
_FUNCTION_START_RE = re.compile(
    r"^\s*(?:abstract\s+|final\s+)?(?:public\s+|private\s+|protected\s+|static\s+)*"
    r"function\b",
    re.I,
)
_SQL_SINK_RE = re.compile(
    r"(?<![\w$])(?:mysql_query|mysqli_query|pg_query|sqlite_query)\s*\("
    r"|->\s*(?:query|exec)\s*\(",
    re.I,
)
_SHELL_SINK_RE = re.compile(
    r"(?<![\w$])(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|eval|assert)\s*\(",
    re.I,
)
_INCLUDE_SINK_RE = re.compile(
    r"(?<![\w$])(?:include_once|include|require_once|require)\b\s*\(?", re.I)


def php_statements(text: str) -> list[tuple[int, str]]:
    """Split PHP text into statements, keeping literals and dropping comments.

    A semicolon inside a string does not end a statement. Positions are not
    needed here because each statement is masked again before matching.
    """
    statements: list[tuple[int, str]] = []
    buf: list[str] = []
    started = False
    line = 1
    start_line = 1
    i, n = 0, len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                if text[i + 1] == "\n":
                    line += 1
                i += 2
                continue
            if ch == "\n":
                line += 1
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"', "`"):
            if not started:
                start_line, started = line, True
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if ch == "#" and not (i + 1 < n and text[i + 1] == "["):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            line += text.count("\n", i, end)
            i = end
            continue
        if text.startswith("<<<", i):
            # Heredoc bodies are skipped: their interpolation is not tracked.
            match = re.match(r"<<<[ \t]*(['\"]?)([A-Za-z_]\w*)\1\r?\n", text[i:])
            if match:
                closing = re.compile(r"^[ \t]*" + re.escape(match.group(2)) + r";?[ \t]*$", re.M)
                found = closing.search(text, i + match.end())
                end = found.end() if found else n
                line += text.count("\n", i, end)
                i = end
                continue
        if ch == "\n":
            line += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ";":
            statement = "".join(buf).strip()
            if statement:
                statements.append((start_line, statement))
            buf, started = [], False
            i += 1
            continue
        if not started and not ch.isspace():
            start_line, started = line, True
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        statements.append((start_line, tail))
    return statements


def php_variables(fragment: str) -> set[str]:
    """Variables a fragment can read. Single-quoted text does not interpolate."""
    found: set[str] = set()
    i, n = 0, len(fragment)
    quote = ""
    while i < n:
        ch = fragment[i]
        if quote == "'":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                quote = ""
            i += 1
            continue
        if quote in ('"', "`"):
            match = _VAR_RE.match(fragment, i)
            if match:
                found.add(match.group(0))
                i = match.end()
                continue
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        match = _VAR_RE.match(fragment, i)
        if match:
            found.add(match.group(0))
            i = match.end()
            continue
        i += 1
    return found


def _normalize_expression(expr: str) -> str:
    return re.sub(r"\s+", "", expr)


def guarded_expressions(text: str) -> set[str]:
    """Expressions the file validates as numeric before use."""
    guarded: set[str] = set()
    for match in _GUARD_RE.finditer(text):
        expression = match.group(1) or match.group(2)
        if expression:
            guarded.add(_normalize_expression(expression))
    for match in _PREG_GUARD_RE.finditer(text):
        if _NUMERIC_PATTERN_RE.search(match.group("pattern")):
            guarded.add(_normalize_expression(match.group("expr")))
    return guarded


def _blank_guarded(text: str, guarded: set[str]) -> str:
    def replace(match: re.Match[str]) -> str:
        if _normalize_expression(match.group(0)) in guarded:
            return " " * len(match.group(0))
        return match.group(0)

    return _EXPR_RE.sub(replace, text)


def taint_expression(expr: str, tainted: set[str], guarded: set[str] | None = None) -> bool:
    """Whether an expression carries request data after the known sanitizers."""
    cleaned = _SANITIZER_APPLIED_RE.sub(" ", expr)
    if guarded:
        cleaned = _blank_guarded(cleaned, guarded)
    if _TAINT_SOURCE_RE.search(cleaned) or _SERVER_KEY_RE.search(cleaned):
        return True
    return bool(php_variables(cleaned) & tainted)


def call_arguments(code: str, open_index: int) -> str:
    """Text between the parentheses of a call, starting at its opening one."""
    depth = 0
    start = open_index + 1
    quote = ""
    i = open_index
    while i < len(code):
        ch = code[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[start:i]
        i += 1
    return code[start:]


def taint_flows(text: str) -> list[dict[str, object]]:
    """Follow request data from an assignment to a SQL, shell or include sink.

    Statements are processed in textual order. Control structures are not
    modeled: a value assigned inside a branch is treated as assigned, which
    can only add a flow, never hide one.
    """
    tainted: set[str] = set()
    origin: dict[str, int] = {}
    roots: dict[str, tuple[str, int]] = {}
    flows: list[dict[str, object]] = []
    guarded = guarded_expressions(text)
    for line, statement in php_statements(text):
        statement = re.sub(r"<\?php|<\?=|\?>|<\?", " ", statement)
        masked, _ = lex_php(statement)
        if _FUNCTION_START_RE.match(masked):
            tainted.clear()
            origin.clear()
            continue
        events: list[tuple[int, str, str]] = []
        for kind, pattern in (("sql", _SQL_SINK_RE), ("rce", _SHELL_SINK_RE),
                              ("include", _INCLUDE_SINK_RE)):
            events.extend((match.start(), "sink", kind) for match in pattern.finditer(masked))
        events.extend((match.start(), "append", match.group(1))
                      for match in _APPEND_ASSIGN_RE.finditer(masked))
        events.extend((match.start(), "assign", match.group(1))
                      for match in _ASSIGN_RE.finditer(masked))
        events.sort()
        for position, action, detail in events:
            if action in ("assign", "append"):
                pattern = _ASSIGN_RE if action == "assign" else _APPEND_ASSIGN_RE
                match = pattern.match(masked, position)
                if match is None:
                    continue
                following = next((pos for pos, _, _ in events if pos > position), len(statement))
                rhs = statement[match.end():following]
                name = "$" + detail
                number = line + masked[:position].count("\n")
                if taint_expression(rhs, tainted, guarded):
                    inherited = sorted(php_variables(
                        _blank_guarded(_SANITIZER_APPLIED_RE.sub(" ", rhs), guarded)) & tainted)
                    tainted.add(name)
                    if action == "assign" or name not in origin:
                        origin[name] = number
                    roots[name] = roots.get(inherited[0], (inherited[0], origin.get(inherited[0], number))) \
                        if inherited else (name, number)
                elif action == "assign":
                    tainted.discard(name)
                    origin.pop(name, None)
                    roots.pop(name, None)
                continue
            sink_match = next((found for found in (
                pattern.match(masked, position)
                for pattern in (_SQL_SINK_RE, _SHELL_SINK_RE, _INCLUDE_SINK_RE)
            ) if found is not None), None)
            if sink_match is None:
                continue
            if masked[sink_match.end() - 1] == "(":
                argument = call_arguments(statement, sink_match.end() - 1)
            else:
                tail = re.match(r"\s*\(", masked[sink_match.end():])
                argument = (call_arguments(statement, sink_match.end() + tail.end() - 1)
                            if tail else statement[sink_match.end():])
            if not taint_expression(argument, tainted, guarded):
                continue
            cleaned = _blank_guarded(_SANITIZER_APPLIED_RE.sub(" ", argument), guarded)
            sources = php_variables(cleaned) & tainted
            variable = sorted(sources)[0] if sources else ""
            root = roots.get(variable, (variable, origin.get(variable, 0)))
            flows.append({
                "kind": detail,
                "sink": sink_match.group(0).strip(),
                "line": line + masked[:position].count("\n"),
                "argument": argument.strip(),
                "variable": root[0],
                "via": variable,
                "origin_line": root[1],
            })
    return flows


# ---------------------------------------------------------------- heuristics

def safe_excerpt(text: str, limit: int = 300) -> str:
    return triage.excerpt(text, limit=min(limit, EXCERPT_MAX))


def name_segments(name: str) -> list[str]:
    clean = name.strip().lstrip("$")
    # dbPassword/dbPass are also common names; split camelCase before the test.
    clean = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", clean)
    return [segment for segment in re.split(r"[_-]+", clean) if segment]


def is_secret_name(name: str) -> bool:
    clean = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.strip().lstrip("$"))
    for match in SECRET_NAME_RE.finditer(clean):
        trailing = [segment for segment in re.split(r"[_-]+", clean[match.end():]) if segment]
        # A keyword with two or more segments after it names a category, not a
        # value: `token_subtype_range` is a constant, `db_password` is a secret.
        if len(trailing) >= 2:
            continue
        return True
    return False


def is_password_name(name: str) -> bool:
    segments = name_segments(name)
    return bool(segments) and segments[-1].lower() in PASSWORD_SEGMENTS


def is_credential_value(name: str, value: str) -> bool:
    """Whether a literal is long and distinctive enough to be a credential.

    The name alone is not enough: a length floor is what separates a token from
    an index or a boolean, and 22 of the 24 "literal credentials" in one legacy
    tree were integer constants. A password is allowed to be short and numeric,
    because a hard-coded default such as `1234` is a real — and weak — finding.
    """
    clean = value.strip()
    if any(char.isspace() for char in value):
        return False
    if len(clean) < MIN_PASSWORD_LEN:
        return False
    if is_password_name(name):
        return True
    if len(clean) < MIN_CREDENTIAL_LEN or clean.isdigit():
        return False
    return True


def is_placeholder(value: str) -> bool:
    clean = value.strip().strip("'\"")
    if not clean:
        return True
    if clean.startswith(("${", "{{", "<%", "%(")):
        return True
    return bool(PLACEHOLDER_RE.fullmatch(clean))


def secret_excerpt(raw: str, value: str) -> str:
    if REDACTION_ENABLED and value:
        return safe_excerpt(raw.replace(value, "[REDACTED]"))
    return safe_excerpt(raw)


def iso_from_timestamp(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_constraint(constraint: str) -> tuple[str, str] | None:
    """Classifies a composer constraint. Conservative heuristic.

    It only flags EOL when the constraint excludes PHP 8 (upper bound < 8)
    or pins a 5.x/7.x series. `>=7.4` alone is not flagged, since it allows 8.
    """
    value = constraint.strip().lower()
    if not value:
        return None

    exact = re.fullmatch(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", value)
    if exact:
        major = int(exact.group(1))
        if major == 5:
            return ("critical", exact.group(0).lstrip("v"))
        if major == 7:
            return ("high", exact.group(0).lstrip("v"))
        return None

    # If the constraint explicitly offers PHP 8, do not treat it as a
    # 5/7-only runtime. E.g. "^7.4 || ^8.0" allows 8 and is not EOL by itself.
    if re.search(r"(?:\|\||\^|~|>=)\s*8(?:\.\d+)?", value):
        return None

    upper_below_8 = bool(
        re.search(r"(?:<|<=)\s*8(?:\.0)?(?:\D|$)", value)
        or re.search(r"(?:<|<=)\s*[5-7](?:\.|$|\D)", value)
        or re.search(r"(?:\^|~)\s*[5-7](?:\.|$)", value)
        or re.search(r"\b[5-7]\.\d+\.\*", value)
    )
    if not upper_below_8:
        return None

    five = re.search(r"(?<![\d.])5(?:\.\d+)?", value)
    seven = re.search(r"(?<![\d.])7(?:\.\d+)?", value)
    if five:
        return ("critical", five.group(0))
    if seven:
        return ("high", seven.group(0))
    return None


def version_severity(major: int, minor: int | None = None) -> str | None:
    if major == 5:
        return "critical"
    if major == 7:
        return "high"
    return None


GIT_TIMEOUT = 10


def _run_git(arguments: list[str], directory: Path) -> str | None:
    """Run one read-only local git query; None when git cannot answer.

    Only queries that read the index are used: nothing is added, committed,
    checked out or fetched, and no network is involved. A missing git binary,
    a path outside a work tree or a failed command all mean "cannot say", which
    is reported as unknown rather than as untracked.
    """
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    try:
        proc = subprocess.run(
            ["git", "-C", str(directory), *arguments],
            capture_output=True, text=True, timeout=GIT_TIMEOUT, env=env, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


class Auditor:
    def __init__(self, *, include_vendor: bool = False, max_file_bytes: int = MAX_FILE_BYTES,
                 max_files: int = MAX_FILES) -> None:
        self.include_vendor = include_vendor
        self.max_file_bytes = max_file_bytes
        self.max_files = max_files
        self.drafts: dict[tuple[Any, ...], Draft] = {}
        self.artifacts: dict[str, dict[str, Any]] = {}
        self.security_covered: set[tuple[str, str, int]] = set()
        self.secret_values: set[str] = set()
        self.limits: dict[str, Any] = {
            "bytes_read": 0,
            "lines_read": 0,
            "files_scanned": 0,
            "files_skipped": 0,
            "truncated": False,
            "max_file_bytes": max_file_bytes,
        }
        self.php_files = 0
        self.config_files = 0
        self.skipped_large = 0
        self.skipped_vendor = False
        self.read_errors: list[str] = []
        self.files_seen = 0
        self.git_roots: dict[Path, Path | None] = {}

    # ------------------------------------------------------------- registro

    def record(self, *, key: tuple[Any, ...], path: str, line: int, excerpt: str,
               title: str, category: str, severity: str, confidence: str,
               impact: str, action: str, command: str | None = None,
               rollback: str | None = None, false_positive_notes: str = "",
               not_observed: Iterable[str] = (),
               observations: dict[str, Any] | None = None,
               locator_override: str | None = None) -> None:
        current = self.drafts.get(key)
        if current is None:
            current = Draft(
                key=key,
                path=path,
                title=title,
                category=category,
                severity=severity,
                confidence=confidence,
                impact=impact,
                action=action,
                command=command,
                rollback=rollback,
                false_positive_notes=false_positive_notes,
                not_observed=list(dict.fromkeys(not_observed)),
                observations=dict(observations or {}),
                locator_override=locator_override,
            )
            self.drafts[key] = current
        else:
            if SEVERITY_RANK[severity] < SEVERITY_RANK[current.severity]:
                current.severity = severity
            if CONFIDENCE_RANK[confidence] < CONFIDENCE_RANK[current.confidence]:
                current.confidence = confidence
            for note in not_observed:
                if note not in current.not_observed:
                    current.not_observed.append(note)
            if observations:
                for obs_key, obs_value in observations.items():
                    if isinstance(obs_value, list):
                        existing = current.observations.setdefault(obs_key, [])
                        for entry in obs_value:
                            if entry not in existing:
                                existing.append(entry)
                    else:
                        current.observations.setdefault(obs_key, obs_value)

        if line not in current.lines:
            current.lines.append(line)
            current.excerpts[line] = excerpt

    def add_eol(self, path: str, line: int, raw: str, version: str,
                reason: str, severity: str) -> None:
        self.record(
            key=(path, "eol"),
            path=path,
            line=line,
            excerpt=safe_excerpt(raw),
            title=f"PHP {version} runtime out of support",
            category="legacy/eol-runtime",
            severity=severity,
            confidence="high",
            impact=("Runtime without security fixes. New flaws receive no patch; "
                    "the exposure depends on containment and migration."),
            action="migrate",
            rollback=("Keep the current runtime until the migration is validated; revert the deploy "
                      "if there is a regression."),
            false_positive_notes=("The constraint may be broader than the real runtime; "
                                  "confirm the effective version with phpquery/php-fpm -i."),
            not_observed=["the effective runtime version on the server was not queried"],
            observations={"versions": [version], "signals": [{"version": version, "reason": reason, "line": line}]},
        )

    # ------------------------------------------------------------------- scan

    def scan(self, roots: list[Path]) -> None:
        for root in roots:
            if root.is_file():
                self._scan_file(root.resolve())
            elif root.is_dir():
                self._walk(root.resolve())
            else:
                self.read_errors.append(f"path not found: {root}")

    def _walk(self, root: Path) -> None:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            kept: list[str] = []
            for name in sorted(dirnames):
                if name in SKIP_DIRS_ALWAYS:
                    continue
                if not self.include_vendor and name in SKIP_DIRS_DEFAULT:
                    self.skipped_vendor = True
                    continue
                kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames):
                if self.files_seen >= self.max_files:
                    self.limits["truncated"] = True
                    return
                path = Path(dirpath) / name
                if path.is_symlink() or not path.is_file():
                    continue
                if self._kind(path) is None:
                    continue
                self.files_seen += 1
                self._scan_file(path)

    def _kind(self, path: Path) -> str | None:
        name = path.name
        if name == "composer.json":
            return "composer"
        if name == "Dockerfile" or name.startswith("Dockerfile."):
            return "dockerfile"
        if name == ".php-version":
            return "php-version"
        if name == ".tool-versions":
            return "tool-versions"
        if name == ".env" or name.startswith(".env."):
            return "env"
        if path.suffix.lower() in PHP_SUFFIXES:
            return "php"
        if path.suffix.lower() in KEY_SUFFIXES:
            return "key"
        return None

    def _scan_file(self, path: Path) -> None:
        try:
            raw_bytes = path.read_bytes()
        except OSError as exc:
            self.read_errors.append(f"{path}: {exc}")
            self.limits["files_skipped"] += 1
            return
        if len(raw_bytes) > self.max_file_bytes:
            self.skipped_large += 1
            self.limits["files_skipped"] += 1
            return
        if b"\x00" in raw_bytes[:8192]:
            self.limits["files_skipped"] += 1
            return

        kind = self._kind(path)
        if kind is None:
            return
        text = raw_bytes.decode("utf-8", errors="replace")
        path_str = str(path)
        self.limits["bytes_read"] += len(raw_bytes)
        self.limits["lines_read"] += text.count("\n") + (0 if text.endswith("\n") else 1)
        self.limits["files_scanned"] += 1
        if kind == "php":
            self.php_files += 1
        else:
            self.config_files += 1

        stat_result = path.stat()
        self.artifacts[path_str] = {
            "path": path_str,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "bytes": str(len(raw_bytes)),
            "mtime": iso_from_timestamp(stat_result.st_mtime),
        }

        lines = text.splitlines()
        if kind == "php":
            self._scan_php(path_str, text, lines)
        elif kind == "composer":
            self._scan_composer(path_str, text, lines)
        elif kind == "dockerfile":
            self._scan_dockerfile(path_str, text, lines)
        elif kind == "php-version":
            self._scan_php_version(path_str, text, lines)
        elif kind == "tool-versions":
            self._scan_tool_versions(path_str, text, lines)
        elif kind == "env":
            self._scan_env(path_str, text, lines, path)
        self._scan_private_key(path_str, text, lines)

    # ------------------------------------------------------------- PHP

    def _scan_php(self, path: str, text: str, lines: list[str]) -> None:
        masked, strings = lex_php(text)
        masked_lines = masked.splitlines()

        # Execution and inclusion controlled by the request.
        for pattern, sink_kind in ((RCE_RE, "rce"), (CREATE_FUNCTION_RE, "rce")):
            for match in pattern.finditer(masked):
                fn = match.group("fn").lower()
                number = line_of(masked, match.start())
                self.security_covered.add((path, fn, number))
                self.record(
                    key=(path, "rce", fn),
                    path=path,
                    line=number,
                    excerpt=safe_excerpt(line_text(lines, number)),
                    title=f"Request-controlled execution: {fn}",
                    category="code/rce",
                    severity="critical",
                    confidence="high",
                    impact=("Request input reaches an execution sink; if the flow is reachable by an attacker "
                            "and not otherwise constrained, it can lead to code or command execution on the server; "
                            "reachability and authentication were not verified."),
                    action="escalate",
                    false_positive_notes=("Frameworks and templates may call eval in a "
                                          "controlled way; confirm that the flow really comes from the request."),
                    not_observed=["the flow between the input and the sink was not followed",
                                  "reachability and authentication were not verified"],
                    observations={"sink": fn, "occurrences": 1},
                )

        for match in INCLUDE_RE.finditer(masked):
            fn = match.group("fn").lower()
            number = line_of(masked, match.start())
            self.security_covered.add((path, fn, number))
            self.record(
                key=(path, "injection", "file-include"),
                path=path,
                line=number,
                excerpt=safe_excerpt(line_text(lines, number)),
                title="Request-controlled file inclusion",
                category="code/injection",
                severity="high",
                confidence="high",
                impact=("Request-controlled file path; it may allow local/remote "
                        "file inclusion and code execution."),
                action="investigate",
                false_positive_notes="Confirm whether the path goes through an allowlist before the include.",
                not_observed=["the path allowlist was not assessed"],
                observations={"sink": fn, "occurrences": 1},
            )

        for match in UNSERIALIZE_RE.finditer(masked):
            number = line_of(masked, match.start())
            self.record(
                key=(path, "rce", "unserialize"),
                path=path,
                line=number,
                excerpt=safe_excerpt(line_text(lines, number)),
                title="Deserialization of request-controlled data",
                category="code/rce",
                severity="high",
                confidence="high",
                impact=("User-controlled data is deserialized; it may allow object "
                        "injection and code execution, depending on the loaded classes."),
                action="investigate",
                false_positive_notes=("If the value is validated/signed before unserialize, "
                                      "the risk is lower."),
                not_observed=["the loaded classes and their magic methods were not analyzed"],
                observations={"sink": "unserialize", "occurrences": 1},
            )

        for match in EXTRACT_RE.finditer(masked):
            number = line_of(masked, match.start())
            self.record(
                key=(path, "injection", "extract"),
                path=path,
                line=number,
                excerpt=safe_excerpt(line_text(lines, number)),
                title="Request variables extracted into scope",
                category="code/injection",
                severity="high",
                confidence="high",
                impact=("Request keys become variables; they can overwrite configuration and "
                        "ease inclusion or execution."),
                action="investigate",
                false_positive_notes="If there is an explicit key allowlist, the risk is lower.",
                not_observed=["the scope and the overwritten variables were not tracked"],
                observations={"sink": "extract", "occurrences": 1},
            )

        for match in SQL_RE.finditer(masked):
            fn = match.group("fn").lower()
            number = line_of(masked, match.start())
            self.security_covered.add((path, fn, number))
            self.record(
                key=(path, "injection", "sql", fn),
                path=path,
                line=number,
                excerpt=safe_excerpt(line_text(lines, number)),
                title=f"SQL query concatenated with request input: {fn}",
                category="code/injection",
                severity="high",
                confidence="medium",
                impact=("Request input is concatenated into a SQL query; it may allow "
                        "reading or changing the database."
                        + (" `mysql_*` was also removed in PHP 7 and blocks the migration."
                           if fn.startswith("mysql_") else "")),
                action="investigate",
                false_positive_notes=("If the variable already went through a prepared statement or a trusted "
                                      "escape, the finding may be a false positive."),
                not_observed=["the full flow and escaping in other layers were not followed"],
                observations={"sink": fn, "occurrences": 1,
                              **({"removed_in": "7.0"} if fn.startswith("mysql_") else {})},
            )

        for match in UPLOAD_RE.finditer(masked):
            fn = match.group("fn").lower()
            number = line_of(masked, match.start())
            severity = "high" if fn == "move_uploaded_file" else "medium"
            self.record(
                key=(path, "upload", fn),
                path=path,
                line=number,
                excerpt=safe_excerpt(line_text(lines, number)),
                title="File upload without visible validation",
                category="code/upload",
                severity=severity,
                confidence="medium",
                impact=("The upload name/content reaches the destination; if the directory allows "
                        "execution, it can become a webshell."),
                action="investigate",
                false_positive_notes=("The extension/MIME may be validated in another file or on the "
                                      "server; confirm before treating it as exploitable."),
                not_observed=["the extension/MIME validation and the directory permissions were not assessed"],
                observations={"sink": fn, "occurrences": 1},
            )

        self._scan_taint(path, text, lines)

    # preg_replace with /e: the modifier lives in the string, not in the masked code.
        for value, string_line in strings:
            if not self._preg_replace_e(value):
                continue
            window = range(max(1, string_line - 4), string_line + 1)
            if not any("preg_replace" in masked_lines[n - 1] for n in window if 1 <= n <= len(masked_lines)):
                continue
            self.record(
                key=(path, "rce", "preg_replace_e"),
                path=path,
                line=string_line,
                excerpt=safe_excerpt(line_text(lines, string_line)),
                title="preg_replace with the /e modifier",
                category="code/rce",
                severity="high",
                confidence="high",
                impact=("The /e modifier runs the result as code in old PHP; "
                        "controlled input can become remote execution. It was removed in PHP 7."),
                action="investigate",
                false_positive_notes="Confirm whether the pattern or the replacement comes from external input.",
                not_observed=["the origin of the pattern and of the replacement was not traced"],
                observations={"sink": "preg_replace /e", "occurrences": 1},
            )

        # Removed functions: migration. It does not duplicate a line already handled as RCE/SQLi.
        for pattern, removed_in in REMOVED_FUNCTIONS:
            for match in pattern.finditer(masked):
                fn = match.group("fn")
                number = line_of(masked, match.start())
                if (path, fn.lower(), number) in self.security_covered:
                    continue
                line = line_text(lines, number)
                # Do not confuse a call with a declaration of a function of the same
                # name or a method of the same name. `__autoload` is a declaration by nature.
                if fn != "__autoload":
                    if re.search(rf"\bfunction\s+{re.escape(fn)}\s*\(", line, re.I):
                        continue
                    if re.search(rf"(?:->|::)\s*{re.escape(fn)}\s*\(", line, re.I):
                        continue
                self.record(
                    key=(path, "migration", fn.lower()),
                    path=path,
                    line=number,
                    excerpt=safe_excerpt(line),
                    title=f"Function removed in PHP {removed_in}: {fn}",
                    category="legacy/migration-blocker",
                    severity="low",
                    confidence="high",
                    impact=(f"`{fn}` was removed in PHP {removed_in}. This is migration work, "
                            "not a vulnerability: the file cannot run on a supported PHP "
                            "version until it is rewritten, which is why the runtime stays "
                            "on an unsupported one."),
                    action="investigate",
                    false_positive_notes=("The occurrence may be in dead code; it still blocks "
                                          "the migration if the file is loaded."),
                    not_observed=["the execution path to that function was not followed"],
                    observations={"symbol": fn, "removed_in": removed_in, "occurrences": 1},
                )

        for match in CURLY_OFFSET_RE.finditer(masked):
            fn = match.group("fn")
            number = line_of(masked, match.start())
            self.record(
                key=(path, "migration", "curly-offset"),
                path=path,
                line=number,
                excerpt=safe_excerpt(line_text(lines, number)),
                title="Curly-brace offset access removed in PHP 8",
                category="legacy/migration-blocker",
                severity="low",
                confidence="high",
                impact=("The `$var{0}` syntax was removed in PHP 8; use `$var[0]` before "
                        "migrating. This is migration work, not a vulnerability."),
                action="investigate",
                false_positive_notes="Confirm that the line is loaded code and not a commented-out snippet.",
                not_observed=["the syntax was detected by a lexical pattern, without a full parser"],
                observations={"symbol": "curly-offset", "removed_in": "8.0", "occurrences": 1},
            )

        # Fast hash on a password.
        for match in WEAK_HASH_RE.finditer(masked):
            var = match.group("var")
            if not is_secret_name(var):
                continue
            number = line_of(masked, match.start())
            fn = match.group("fn").lower()
            hibp = fn == "sha1" and bool(re.search(r"pwnedpasswords|haveibeenpwned", text, re.I))
            if hibp:
                title = "Fast hash used in a password lookup: sha1 (HIBP k-anonymity)"
                severity = "low"
                impact = ("The digest is used for the HIBP k-anonymity range query, not to store the password, "
                          "and the fast hash is correct for that protocol; the residual risk is logging the digest "
                          "or the password at debug level; verify the configured log level.")
                notes = ("This is not a false positive in the algorithm sense; check debug logging of the digest "
                         "or password.")
                not_observed = ["the production log level and persistence were not verified"]
            else:
                title = f"Fast hash used on a password: {fn}"
                severity = "medium"
                impact = ("Fast hash without an adequate salt; leaked passwords can be cracked "
                          "quickly. Prefer password_hash/password_verify.")
                notes = ("Confirm the context: a fast hash is correct when it is a lookup, not storage "
                         "(HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the "
                         "digested value is written to a log at debug level.")
                not_observed = ["the storage and the password policy were not assessed"]
            self.record(
                key=(path, "secrets", "weak-hash", fn),
                path=path,
                line=number,
                excerpt=safe_excerpt(line_text(lines, number)),
                title=title,
                category="posture/secrets",
                severity=severity,
                confidence="high",
                impact=impact,
                action="investigate",
                false_positive_notes=notes,
                not_observed=not_observed,
                observations={"algorithm": fn, "variable": var, "occurrences": 1},
            )

        # Literal secrets in PHP.
        self._scan_php_secrets(path, lines, masked_lines)

        self._scan_private_key(path, text, lines)

    def _scan_taint(self, path: str, text: str, lines: list[str]) -> None:
        """Report request data that reaches a sink through an assigned variable."""
        for flow in taint_flows(text):
            kind = str(flow["kind"])
            sink = str(flow["sink"]).rstrip("( ").strip().lower()
            number = int(flow["line"])
            if (path, sink, number) in self.security_covered:
                continue
            origin_line = int(flow["origin_line"] or 0)
            variable = str(flow["variable"] or "")
            if kind == "sql":
                severity, category, action = "high", "code/injection", "investigate"
                title = f"SQL query built from request data through a variable: {sink}"
                impact = ("A variable that receives request data is concatenated into a SQL query; "
                          "it may allow reading or changing the database.")
            elif kind == "rce":
                severity, category, action = "critical", "code/rce", "escalate"
                title = f"Request data reaches an execution sink through a variable: {sink}"
                impact = ("A variable that receives request data reaches an execution sink; if the flow is reachable "
                          "by an attacker and not otherwise constrained, it can lead to code or command execution "
                          "on the server; reachability and authentication were not verified.")
            else:
                severity, category, action = "high", "code/injection", "investigate"
                title = "Request data reaches a file include through a variable"
                impact = ("A variable that receives request data is used as an include path; "
                          "it may allow local/remote file inclusion and code execution.")
            self.record(
                key=(path, "taint", kind, sink),
                path=path,
                line=number,
                excerpt=safe_excerpt(line_text(lines, number)),
                title=title,
                category=category,
                severity=severity,
                confidence="medium",
                impact=impact,
                action=action,
                false_positive_notes=("The flow is followed only inside this file, with a fixed list of "
                                      "sanitizers (intval, (int), basename, escapeshellarg, "
                                      "htmlspecialchars, mysqli_real_escape_string and similar). A custom "
                                      "validator, a prepared statement or a framework helper is not "
                                      "recognized and lowers the risk."),
                not_observed=["function returns, includes and framework helpers were not followed"] +
                    (["reachability and authentication were not verified"] if kind == "rce" else []),
                observations={"sink": sink, "variable": variable,
                              "source_line": origin_line,
                              **({"via": str(flow["via"])}
                                 if flow.get("via") and flow.get("via") != variable else {}),
                              "occurrences": 1},
            )
            if origin_line and origin_line != number:
                self.record(
                    key=(path, "taint", kind, sink),
                    path=path,
                    line=origin_line,
                    excerpt=safe_excerpt(line_text(lines, origin_line)),
                    title=title,
                    category=category,
                    severity=severity,
                    confidence="medium",
                    impact=impact,
                    action=action,
                )


    @staticmethod
    def _preg_replace_e(value: str) -> bool:
        match = re.match(r"^([^A-Za-z0-9\s]).*\1([a-zA-Z]*)$", value, re.S)
        return bool(match and "e" in match.group(2).lower())

    def _scan_php_secrets(self, path: str, lines: list[str], masked_lines: list[str]) -> None:
        assignment_single = re.compile(
            r"\$(?P<name>[A-Za-z_]\w*)\s*=\s*'(?P<value>(?:\\.|[^'\\])*)'"
        )
        assignment_double = re.compile(
            r'\$(?P<name>[A-Za-z_]\w*)\s*=\s*"(?P<value>(?:\\.|[^"\\])*)"'
        )
        define_single = re.compile(
            r"\bdefine\s*\(\s*'(?P<name>[A-Za-z_]\w*)'\s*,\s*'(?P<value>(?:\\.|[^'\\])*)'"
        )
        define_double = re.compile(
            r'\bdefine\s*\(\s*"(?P<name>[A-Za-z_]\w*)"\s*,\s*"(?P<value>(?:\\.|[^"\\])*)"'
        )
        const_single = re.compile(
            r"\bconst\s+(?P<name>[A-Za-z_]\w*)\s*=\s*'(?P<value>(?:\\.|[^'\\])*)'"
        )
        const_double = re.compile(
            r'\bconst\s+(?P<name>[A-Za-z_]\w*)\s*=\s*"(?P<value>(?:\\.|[^"\\])*)"'
        )
        connect_single = re.compile(
            r"\b(?:mysql|mysqli)_connect\s*\([^;\n]*?,\s*[^,;\n]+,\s*"
            r"'(?P<value>(?:\\.|[^'\\])*)'"
        )
        connect_double = re.compile(
            r'\b(?:mysql|mysqli)_connect\s*\([^;\n]*?,\s*[^,;\n]+,\s*'
            r'"(?P<value>(?:\\.|[^"\\])*)"'
        )

        for index, raw in enumerate(lines):
            masked = masked_lines[index] if index < len(masked_lines) else ""
            candidates: list[tuple[str, str, str]] = []

            for pattern, require in (
                (assignment_single, "$"),
                (assignment_double, "$"),
                (define_single, "define"),
                (define_double, "define"),
                (const_single, "const"),
                (const_double, "const"),
            ):
                for match in pattern.finditer(raw):
                    name = match.group("name")
                    if require == "$":
                        if f"${name}" not in masked:
                            continue
                    elif require not in masked:
                        continue
                    candidates.append((name, match.group("value"), raw))

            for pattern in (connect_single, connect_double):
                for match in pattern.finditer(raw):
                    if "mysql" not in masked:
                        continue
                    candidates.append(("db_password", match.group("value"), raw))

            for name, value, raw_line in candidates:
                if not is_secret_name(name):
                    continue
                if is_placeholder(value) or (raw_line.count("$") and value.startswith("$")):
                    continue
                if not is_credential_value(name, value):
                    continue
                if '"' in raw_line and "$" in value:
                    continue
                self.secret_values.add(value)
                self.record(
                    key=(path, "secrets", name.lower()),
                    path=path,
                    line=index + 1,
                    excerpt=secret_excerpt(raw_line, value),
                    title=f"Literal credential in the code: {name}",
                    category="posture/secrets",
                    severity="high",
                    confidence="high",
                    impact=("Credential readable in the code/repository; anyone with access to the code "
                            "can use it to authenticate to the service."),
                    action="rotate-credential",
                    rollback=("Keep the old credential active until the new one is validated; "
                              "revoke the new one if the integration fails."),
                    false_positive_notes=("The value may be an unrecognized placeholder or "
                                          "an already revoked credential."),
                    not_observed=["the value was not tested against the service"],
                    observations={"name": name, "occurrences": 1},
                )

    def _scan_private_key(self, path: str, text: str, lines: list[str]) -> None:
        match = PRIVATE_KEY_RE.search(text)
        if not match:
            return
        number = line_of(text, match.start())
        self.record(
            key=(path, "secrets", "private-key"),
            path=path,
            line=number,
            excerpt="-----BEGIN ... PRIVATE KEY----- [content omitted]",
            title="Private key in the repository",
            category="posture/secrets",
            severity="critical",
            confidence="high",
            impact=("Private key accessible along with the code; it allows impersonating the service "
                    "or decrypting traffic, depending on how the key is used."),
            action="rotate-credential",
            rollback=("Keep the old key in use until the new one is validated; revoke the new one "
                      "if the integration fails."),
            false_positive_notes="Confirm whether it is a production key and not test material.",
            not_observed=["the scope and the systems that trust this key were not verified"],
            observations={"name": "private-key", "occurrences": 1},
        )

    # -------------------------------------------------------------- configuration

    def _scan_composer(self, path: str, text: str, lines: list[str]) -> None:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            self.read_errors.append(f"{path}: invalid JSON on line {exc.lineno}")
            return
        if not isinstance(data, dict):
            return

        require = data.get("require")
        if isinstance(require, dict):
            constraint = require.get("php")
            if isinstance(constraint, str):
                classified = classify_constraint(constraint)
                if classified:
                    severity, version = classified
                    number = self._find_line(lines, '"php"', 1)
                    self.add_eol(path, number, line_text(lines, number), version,
                                 "composer require.php constraint", severity)

        platform = data.get("config", {}).get("platform", {}) if isinstance(data.get("config"), dict) else {}
        if isinstance(platform, dict):
            exact = platform.get("php")
            if isinstance(exact, str):
                match = re.match(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", exact.strip())
                if match:
                    severity = version_severity(int(match.group(1)))
                    if severity:
                        number = self._find_line_after(lines, '"platform"', '"php"', 1)
                        self.add_eol(path, number, line_text(lines, number),
                                     match.group(0).lstrip("v"),
                                     "composer config.platform.php", severity)

    def _scan_dockerfile(self, path: str, text: str, lines: list[str]) -> None:
        for index, raw in enumerate(lines, 1):
            from_match = re.search(r"\bphp:(\d+)(?:\.(\d+))?", raw, re.I)
            if from_match and raw.lstrip().upper().startswith("FROM"):
                major = int(from_match.group(1))
                severity = version_severity(major)
                if severity:
                    version = from_match.group(0).split(":", 1)[1]
                    self.add_eol(path, index, raw, version, "Dockerfile base image", severity)

            arg_match = re.match(r"\s*ARG\s+PHP_VERSION=(\d+)(?:\.(\d+))?", raw, re.I)
            if arg_match:
                severity = version_severity(int(arg_match.group(1)))
                if severity:
                    self.add_eol(path, index, raw, arg_match.group(1),
                                 "Dockerfile ARG PHP_VERSION", severity)

            env_match = re.match(r"\s*(?:ENV|ARG)\s+([A-Za-z_]\w*)\s*=\s*(.+?)\s*$", raw)
            if env_match:
                name, value = env_match.group(1), env_match.group(2).strip().strip("'\"")
                if (is_secret_name(name) and not is_placeholder(value)
                        and not value.startswith("$") and is_credential_value(name, value)):
                    self.secret_values.add(value)
                    self.record(
                        key=(path, "secrets", name.lower()),
                        path=path,
                        line=index,
                        excerpt=secret_excerpt(raw, value),
                        title=f"Literal credential in the Dockerfile: {name}",
                        category="posture/secrets",
                        severity="high",
                        confidence="high",
                        impact=("Credential readable in the image/repository; any access to the "
                                "image or the Dockerfile allows using it."),
                        action="rotate-credential",
                        rollback=("Keep the old credential active until the new one is validated; "
                                  "revoke the new one if the integration fails."),
                        false_positive_notes="The value may be an unrecognized placeholder.",
                        not_observed=["the value was not tested against the service"],
                        observations={"name": name, "occurrences": 1},
                    )

    def _scan_php_version(self, path: str, text: str, lines: list[str]) -> None:
        for index, raw in enumerate(lines, 1):
            value = raw.strip()
            if not value or value.startswith("#"):
                continue
            match = re.match(r"v?(\d+)(?:\.(\d+))?", value)
            if not match:
                continue
            severity = version_severity(int(match.group(1)))
            if severity:
                self.add_eol(path, index, raw, match.group(0).lstrip("v"),
                             ".php-version file", severity)
            return

    def _scan_tool_versions(self, path: str, text: str, lines: list[str]) -> None:
        for index, raw in enumerate(lines, 1):
            match = re.match(r"\s*php\s+v?(\d+)(?:\.(\d+))?", raw, re.I)
            if not match:
                continue
            severity = version_severity(int(match.group(1)))
            if severity:
                self.add_eol(path, index, raw, match.group(1),
                             ".tool-versions file", severity)

    def _tracked_by_git(self, file_path: Path) -> bool | None:
        """True/False when git can answer, None when it cannot.

        A tracked environment file is a committed credential: it left the
        machine with every clone. A local, untracked one is an exposure that
        stops at this host. Guessing either way would misstate the blast radius,
        so "cannot say" stays unknown.
        """
        directory = file_path.parent.resolve()
        if directory not in self.git_roots:
            top = _run_git(["rev-parse", "--show-toplevel"], directory)
            root = Path(top.strip()) if top and top.strip() else None
            self.git_roots[directory] = root.resolve() if root is not None else None
        root = self.git_roots[directory]
        if root is None:
            return None
        try:
            relative = file_path.resolve().relative_to(root)
        except ValueError:
            return None
        listing = _run_git(["ls-files", "-z", "--", relative.as_posix()], root)
        if listing is None:
            return None
        return bool(listing.strip("\0"))

    def _scan_env(self, path: str, text: str, lines: list[str], file_path: Path) -> None:
        tracked = self._tracked_by_git(file_path)
        for index, raw in enumerate(lines, 1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = re.match(r"(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$", raw)
            if not match:
                continue
            name, value = match.group(1), match.group(2).strip().strip("'\"")
            if (is_secret_name(name) and not is_placeholder(value)
                    and not value.startswith("$") and is_credential_value(name, value)):
                self.secret_values.add(value)
                if tracked is True:
                    title = f"Literal credential in the tracked environment file: {name}"
                    severity = "high"
                    impact = ("Credential committed to the repository; anyone with read access "
                              "to the repository, its history or any clone can use it.")
                    not_observed = [
                        "the value was not tested against the service",
                        "the value stays in the commit history unless that history is rewritten",
                    ]
                elif tracked is False:
                    title = f"Literal credential in the local environment file: {name}"
                    severity = "medium"
                    impact = ("Credential readable in a local environment file that is not "
                              "tracked by git; exposure requires access to this file on this "
                              "machine or to its backups.")
                    not_observed = [
                        "the value was not tested against the service",
                        "an earlier commit may still contain the value; git history was not checked",
                    ]
                else:
                    title = f"Literal credential in the environment file: {name}"
                    severity = "high"
                    impact = ("Credential readable in the environment file; any access to the "
                              "file or the repository allows using it.")
                    not_observed = [
                        "the value was not tested against the service",
                        "whether the file is tracked by git was not determined (git is "
                        "unavailable or this path is not inside a repository)",
                    ]
                self.record(
                    key=(path, "secrets", name.lower()),
                    path=path,
                    line=index,
                    excerpt=secret_excerpt(raw, value),
                    title=title,
                    category="posture/secrets",
                    severity=severity,
                    confidence="high",
                    impact=impact,
                    action="rotate-credential",
                    rollback=("Keep the old credential active until the new one is validated; "
                              "revoke the new one if the integration fails."),
                    false_positive_notes="The value may be an unrecognized placeholder.",
                    not_observed=not_observed,
                    observations={"name": name, "occurrences": 1,
                                  "tracked": "unknown" if tracked is None else tracked},
                )

        if file_path.name == ".env":
            try:
                mode = stat.S_IMODE(file_path.stat().st_mode)
            except OSError:
                return
            if mode & 0o077:
                self.record(
                    key=(path, "permissions", "env"),
                    path=path,
                    line=1,
                    excerpt=f"mode {oct(mode)}; recommended 0600",
                    title=".env file readable by group or others",
                    category="posture/permissions",
                    severity="medium",
                    confidence="high",
                    impact=("Unprivileged local users can read the credentials from the "
                            "environment file."),
                    action="investigate",
                    false_positive_notes="Confirm the owner, group and ACLs before changing the mode.",
                    not_observed=["ACLs and the file owner were not assessed"],
                    observations={"mode": oct(mode)},
                    locator_override="file permissions",
                )

    @staticmethod
    def _find_line(lines: list[str], needle: str, default: int) -> int:
        for index, raw in enumerate(lines, 1):
            if needle in raw:
                return index
        return default

    @staticmethod
    def _find_line_after(lines: list[str], first: str, second: str, default: int) -> int:
        start = 0
        for index, raw in enumerate(lines, 1):
            if first in raw:
                start = index
                break
        if start:
            for index in range(start, len(lines) + 1):
                if second in lines[index - 1]:
                    return index
        return default

    # ------------------------------------------------------------------- result

    def finalize(self, *, roots: list[str], now: datetime, host: str,
                 scan_id: str) -> dict[str, Any]:
        ordered = sorted(
            self.drafts.values(),
            key=lambda d: (SEVERITY_RANK[d.severity], CONFIDENCE_RANK[d.confidence],
                           d.path, d.title),
        )
        if REDACTION_ENABLED:
            # A secret value may appear on another line (e.g. the mysql_connect
            # argument also cited in the migration finding). After collecting
            # every value, remove them from any excerpt.
            for draft in ordered:
                for number, text in draft.excerpts.items():
                    for value in sorted(self.secret_values, key=lambda item: (len(item), item), reverse=True):
                        text = text.replace(f"'{value}'", "'[REDACTED]'")
                        text = text.replace(f'"{value}"', '"[REDACTED]"')
                        if len(value) >= 4 and value in text:
                            text = text.replace(value, "[REDACTED]")
                    draft.excerpts[number] = text
        findings: list[dict[str, Any]] = []
        for index, draft in enumerate(ordered, 1):
            # Private key material is never printed, not even with --redact off.
            redacted = True if (
                draft.category == "posture/secrets"
                and draft.observations.get("name") == "private-key"
            ) else REDACTION_ENABLED
            if draft.locator_override:
                evidence = [{
                    "source": draft.path,
                    "locator": draft.locator_override,
                    "excerpt": draft.excerpts.get(1, ""),
                    "redacted": redacted,
                    "source_type": "code",
                }]
            else:
                lines = sorted(draft.lines)
                evidence = [{
                    "source": draft.path,
                    "locator": f"line {number}",
                    "excerpt": draft.excerpts.get(number, ""),
                    "redacted": redacted,
                    "source_type": "code",
                } for number in lines[:3]]
                if not evidence:
                    evidence = [{
                        "source": draft.path,
                        "locator": "file",
                        "excerpt": "",
                        "redacted": redacted,
                        "source_type": "code",
                    }]

            observations = dict(draft.observations)
            if len(draft.lines) > 1:
                observations["lines"] = sorted(draft.lines)
                # In a taint finding the second line is the source of the data,
                # not a second occurrence of the sink.
                if "occurrences" in observations and "taint" not in draft.key:
                    observations["occurrences"] = len(draft.lines)
            recommendation: dict[str, Any] = {
                "action": draft.action,
                "requires_approval": draft.action not in triage.NO_APPROVAL_ACTIONS,
            }
            if draft.command:
                recommendation["command"] = draft.command
            if draft.rollback:
                recommendation["rollback"] = draft.rollback

            item: dict[str, Any] = {
                "id": f"F-{index:03d}",
                "title": draft.title,
                "category": draft.category,
                "severity": draft.severity,
                "confidence": draft.confidence,
                "evidence": evidence,
                "impact": draft.impact,
                "recommendation": recommendation,
                "false_positive_notes": draft.false_positive_notes,
                "not_observed": list(dict.fromkeys(draft.not_observed)),
                "observations": observations,
            }
            findings.append(item)

        counts = {level: 0 for level in ("critical", "high", "medium", "low")}
        for item in findings:
            counts[item["severity"]] += 1
        verdict = "incident" if counts["critical"] else "attention" if counts["high"] or counts["medium"] else "stable"

        # Migration blockers are counted with the findings because the contract
        # requires every finding in the counts. They are not vulnerabilities, so
        # the summary also reports them apart: the headline quotes security
        # counts, not a total that is 99% compatibility work.
        security = [item for item in findings if item["category"] != MIGRATION_CATEGORY]
        migration = [item for item in findings if item["category"] == MIGRATION_CATEGORY]
        security_counts = {level: 0 for level in ("critical", "high", "medium", "low")}
        for item in security:
            security_counts[item["severity"]] += 1
        symbols: dict[str, dict[str, Any]] = {}
        for item in migration:
            symbol = str(item["observations"].get("symbol") or "unknown")
            entry = symbols.setdefault(symbol, {
                "occurrences": 0,
                "files": set(),
                "removed_in": item["observations"].get("removed_in"),
            })
            entry["occurrences"] += int(item["observations"].get("occurrences", 1))
            entry["files"].add(item["evidence"][0]["source"])
        migration_work = {
            "occurrences": sum(entry["occurrences"] for entry in symbols.values()),
            "files": len({source for entry in symbols.values() for source in entry["files"]}),
            "symbols": {
                symbol: {
                    "occurrences": entry["occurrences"],
                    "files": len(entry["files"]),
                    "removed_in": entry["removed_in"],
                }
                for symbol, entry in sorted(symbols.items())
            },
        }

        grouped: dict[str, list[str]] = {}
        for item in security:
            grouped.setdefault(item["evidence"][0]["source"], []).append(item["id"])
        correlations = [
            {"key": source, "findings": ids,
             "note": f"{len(ids)} findings in the same file"}
            for source, ids in sorted(grouped.items()) if len(ids) >= 2
        ]

        notes: list[str] = [
            "lexical and pattern analysis: it does not run the code or follow flow between files",
            "it does not assess business logic, access control, server configuration or transitive dependencies",
        ]
        if self.skipped_vendor:
            notes.append("vendor/ and node_modules were ignored; use --include-vendor to audit installed dependencies")
        if self.skipped_large:
            notes.append(f"{self.skipped_large} file(s) above {self.max_file_bytes} bytes were ignored")
        if self.limits["truncated"]:
            notes.append(f"limit of {self.max_files} files reached; the scan was truncated")
        if not self.php_files:
            notes.append("no PHP file was found in the given paths")
        if not any(item["category"] == "legacy/eol-runtime" for item in findings):
            notes.append("effective runtime version not confirmed; run php -i / php-fpm -i on the "
                         "server, and runtime_check.py for the declared version and its CVEs")
        notes.extend(self.read_errors)
        notes = list(dict.fromkeys(notes))

        artifact_map = {
            source: self.artifacts[source]
            for item in findings for source in {ev["source"] for ev in item["evidence"]}
            if source in self.artifacts
        }
        triage.mark_origin(findings)

        result: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "scan": {
                "id": scan_id,
                "tool": TOOL,
                "host": host,
                "started_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "finished_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "window": {
                    "from": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "to": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
                "sources": roots,
                "limits": {
                    **self.limits,
                    "php_files": self.php_files,
                    "config_files": self.config_files,
                },
                "artifacts": sorted(artifact_map.values(), key=lambda item: item["path"]),
            },
            "findings": findings,
            "summary": {
                "verdict": verdict,
                "counts": counts,
                "security_counts": security_counts,
                "migration_work": migration_work,
                "correlations": correlations,
                "not_observed": notes,
            },
        }
        return result


# ---------------------------------------------------------------- Markdown

def render_markdown(result: dict[str, Any]) -> str:
    scan = result["scan"]
    summary = result["summary"]
    counts = summary["counts"]
    total = sum(counts.values())
    security = [item for item in result["findings"] if item["category"] != MIGRATION_CATEGORY]
    migration = [item for item in result["findings"] if item["category"] == MIGRATION_CATEGORY]
    security_counts = summary.get("security_counts") or counts
    migration_work = summary.get("migration_work") or {}
    lines = [
        f"# PHP code audit — {scan['host']}",
        "",
        f"**Verdict:** {summary['verdict']}",
        f"**When:** {scan['started_at']}",
        f"**Sources:** {', '.join(scan['sources'])}",
        f"**Files:** {scan['limits']['php_files']} PHP, "
        f"{scan['limits']['config_files']} configuration; "
        f"{scan['limits']['lines_read']} lines read",
        f"**Security findings:** " + " · ".join(
            f"{SEVERITY_LABEL[level].lower()} {security_counts[level]}"
            for level in ("critical", "high", "medium", "low")
        ),
        "",
    ]
    if migration_work.get("occurrences"):
        lines.insert(-1, f"**Migration work:** {migration_work['occurrences']} construct(s) "
                         f"removed from PHP, in {migration_work['files']} file(s) — not "
                         f"vulnerabilities, listed in the last section")
    if total == 0:
        lines += ["No signal found in the known patterns. This is not a security certification.", ""]
    else:
        critical = [item["title"] for item in security if item["severity"] == "critical"]
        headline = critical[0] if critical else security[0]["title"] if security else migration[0]["title"]
        lines += [f"**In one sentence:** {len(security)} security finding(s); the most severe is "
                  f"“{headline}”."]
        if migration_work.get("occurrences"):
            lines += [f"Migrating off this runtime is a separate project: "
                      f"{migration_work['occurrences']} construct(s) in "
                      f"{migration_work['files']} file(s) have to be rewritten first."]
        lines += [""]

    lines += ["## Findings", ""]
    for item in security:
        lines += [
            f"### [{SEVERITY_LABEL[item['severity']]}] {item['title']} ({item['id']})",
            "",
            f"- **Category:** `{item['category']}`",
            f"- **Confidence:** {item['confidence']}",
            "- **Evidence:**",
        ]
        for evidence in item["evidence"]:
            lines.append(f"  - `{evidence['source']}` {evidence['locator']}: `{evidence['excerpt']}`")
        lines += [f"- **Impact:** {item['impact']}"]
        action = item["recommendation"]["action"]
        suffix = " (requires your approval; nothing was changed)" if item["recommendation"].get("requires_approval") else ""
        lines.append(f"- **Recommendation:** {action}{suffix}")
        if item.get("false_positive_notes"):
            lines.append(f"- **False positive:** {item['false_positive_notes']}")
        for note in item.get("not_observed", []):
            lines.append(f"- **Not observed:** {note}")
        lines.append("")

    if migration:
        lines += [
            "## Migration work (not a vulnerability)",
            "",
            "These constructs were removed from PHP. They say how large the migration is, "
            "not what is exploitable today, so they are kept out of the security counts. "
            "Every occurrence stays in the JSON under `legacy/migration-blocker`.",
            "",
            "| Construct | Removed in | Occurrences | Files |",
            "|---|---|---:|---:|",
        ]
        for symbol, entry in migration_work.get("symbols", {}).items():
            lines.append(f"| `{symbol}` | {entry.get('removed_in') or '—'} | "
                         f"{entry['occurrences']} | {entry['files']} |")
        lines.append("")

    if summary["correlations"]:
        lines += ["## Correlation", ""]
        for correlation in summary["correlations"]:
            lines.append(f"- `{correlation['key']}`: {', '.join(correlation['findings'])} — {correlation['note']}")
        lines.append("")

    lines += ["## Not observed", ""] + [f"- {note}" for note in summary["not_observed"]] + [""]
    lines += ["> Read-only audit. No file was changed.", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------- CLI

def parse_now(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only static audit of PHP code.",
        epilog="Example: ./php_audit.py /var/www/app --format md --output /tmp/php-audit.md",
    )
    parser.add_argument("paths", nargs="*", type=Path, default=[Path(".")],
                        help="PHP/config directories or files (default: .)")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--output", type=Path, help="output file (default: stdout)")
    parser.add_argument("--include-vendor", action="store_true",
                        help="includes vendor/, node_modules/ and bower_components/")
    parser.add_argument("--max-file-bytes", type=int, default=MAX_FILE_BYTES)
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
    parser.add_argument("--now", help="fixes the scan instant (ISO 8601), useful for reproducibility")
    parser.add_argument("--host", default="", help="host identifier")
    parser.add_argument("--scan-id", help="scan ID (default: gaara-YYYYMMDD-0001)")
    parser.add_argument("--redact", choices=("on", "off"), default="on")
    parser.add_argument("--redact-off-reason", help="mandatory justification for --redact off")
    args = parser.parse_args(argv)

    if args.max_file_bytes <= 0 or args.max_files <= 0:
        print("error: limits must be positive", file=sys.stderr)
        return 2
    if args.redact == "off" and not args.redact_off_reason:
        print("error: --redact off requires --redact-off-reason", file=sys.stderr)
        return 2
    if args.redact == "off":
        global REDACTION_ENABLED
        REDACTION_ENABLED = False
        triage.REDACTION_ENABLED = False
        triage.redact = lambda text: triage.sanitize(text.replace("\r", " ").replace("\n", " "))  # noqa: E731
        print("warning: redaction disabled; do not share the output", file=sys.stderr)

    try:
        now = parse_now(args.now)
    except ValueError:
        print(f"error: invalid --now: {args.now}", file=sys.stderr)
        return 2

    missing = [path for path in args.paths if not path.exists()]
    if missing:
        for path in missing:
            print(f"error: path not found: {path}", file=sys.stderr)
        return 1

    auditor = Auditor(
        include_vendor=args.include_vendor,
        max_file_bytes=args.max_file_bytes,
        max_files=args.max_files,
    )
    auditor.scan(args.paths)
    host = args.host or platform.node() or "unknown"
    scan_id = args.scan_id or f"gaara-{now.strftime('%Y%m%d')}-0001"
    result = auditor.finalize(
        roots=[str(path.resolve()) for path in args.paths],
        now=now,
        host=host,
        scan_id=scan_id,
    )

    errors = triage.validate(result)
    if errors:
        for error in errors:
            print(f"schema: {error}", file=sys.stderr)
        return 1

    output = render_markdown(result) if args.format == "md" else json.dumps(
        result, ensure_ascii=False, indent=2, sort_keys=False
    )
    if args.output:
        try:
            args.output.write_text(output + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error writing {args.output}: {exc}", file=sys.stderr)
            return 1
    else:
        print(output)

    high = result["summary"]["counts"]["critical"] + result["summary"]["counts"]["high"]
    return 3 if high else 0


if __name__ == "__main__":
    sys.exit(main())
