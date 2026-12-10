#!/usr/bin/env python3
"""deps_audit.py — dependency inventory and correlation with known vulnerabilities.

Two independent phases:

  A. Inventory (offline, deterministic)
     Reads lockfiles/manifests, builds the dependency list and reports what it
     could not read. It never downloads anything and never changes the project.

  B. Correlation (network, only with --online)
     Queries OSV.dev (per-package affectation), CISA KEV (active exploitation),
     EPSS (probability) and NVD (official CVSS, optional enrichment).

Read-only. No update command is executed: the script emits the
recommendation with command and rollback, and execution depends on approval.

Usage:
    ./deps_audit.py .
    ./deps_audit.py . --format md
    ./deps_audit.py . --stack                     # offline technology map
    ./deps_audit.py . --online
    ./deps_audit.py . --online --refresh          # ignore the cache (new advisories)
    ./deps_audit.py . --online --nvd off --cache-dir ~/.cache/gaara
    ./deps_audit.py . --online --offline            # uses only the cache
    ./deps_audit.py . --format cyclonedx --output sbom.cdx.json
    ./deps_audit.py . --format sarif --output results.sarif
    ./deps_audit.py --compare before.json after.json --format md
    ./deps_audit.py --list-parsers

Exit codes:
    0  ran, no high/critical finding
    1  execution error
    2  incorrect usage
    3  ran and found a high or critical finding

Output contract: references/finding-schema.md (schema_version 1.4).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import finding_classify as fc  # noqa: E402

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

SCHEMA_VERSION = "1.4"
SCRIPT_ORIGIN = "script"
GAARA_VERSION = "3.15.0"
TOOL = "deps_audit"
USER_AGENT = f"gaara-deps-audit/{GAARA_VERSION} (+https://github.com/matheFontenele/gaara-skill)"
EXCERPT_MAX = 500
MAX_FILES = 20000
HTTP_TIMEOUT = 20
MAX_FINDINGS_DEFAULT = 200
MAX_NVD_DEFAULT = 20
EPSS_THRESHOLD_DEFAULT = 0.1

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"

TTL_OSV = timedelta(hours=24)
TTL_NVD = timedelta(hours=24)
TTL_KEV = timedelta(days=7)
TTL_EPSS = timedelta(hours=12)

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
ACTIONS = {
    "none", "monitor", "investigate", "escalate",
    "ban", "unban", "isolate", "patch", "migrate", "rotate-credential",
}
NO_APPROVAL_ACTIONS = {"none", "monitor", "investigate", "escalate"}

# Prefixes accepted by the closed list of schema 1.1.
SUPPLY_CHAIN_CATEGORIES = {
    "supply-chain/known-vulnerability",
    "supply-chain/inventory-gap",
    "supply-chain/unpinned-dependency",
    "supply-chain/docker-base-image",
    "supply-chain/os-package",
    "supply-chain/image-vulnerability",
}
CVE_CATEGORY_RE = re.compile(r"^cve/cve-\d{4}-\d{4,}$", re.IGNORECASE)

PRUNE_DIRS = {
    ".git", ".hg", ".svn", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "node_modules", "bower_components", "vendor", "dist", "build", "target",
    "coverage", "__pycache__", "site-packages", ".venv", "venv", "env",
    ".next", ".nuxt", ".svelte-kit", ".terraform", "Pods",
}

# internal ecosystem -> OSV ecosystem
OSV_ECOSYSTEM = {
    "packagist": "Packagist",
    "npm": "npm",
    "pypi": "PyPI",
    "go": "Go",
    "crates": "crates.io",
    "rubygems": "RubyGems",
    "maven": "Maven",
    "nuget": "NuGet",
    "debian": "Debian",
    "ubuntu": "Ubuntu",
    "alpine": "Alpine",
}

LABEL_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}


# ------------------------------------------------------------------- helpers


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_TAG_RE = re.compile(r"<[^>]{1,200}>")
_WS_RE = re.compile(r"\s+")


def clean_text(value: str, limit: int = EXCERPT_MAX) -> str:
    """Neutralizes hostile advisory content before citing it.

    An advisory is untrusted data: it can contain terminal escapes, HTML or an
    instruction aimed at the model. Here we only remove what is active; the
    remaining text is cited, never interpreted as a command.
    """
    text = _ANSI_RE.sub("", value or "")
    text = _CONTROL_RE.sub(" ", text)
    text = _TAG_RE.sub(" ", text)
    text = _WS_RE.sub(" ", text).strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def locate_line(text: str, needle: str, start: int = 0) -> int:
    index = text.find(needle, start)
    if index < 0:
        return 0
    return text.count("\n", 0, index) + 1


# --------------------------------------------------------------------- model


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    source: str
    line: int = 0
    scope: str = "runtime"
    pinned: bool = True
    confidence: str = "high"

    @property
    def key(self) -> tuple[str, str]:
        return (self.ecosystem, self.name.lower())


@dataclass
class Manifest:
    path: str
    fmt: str
    parsed: bool
    packages: int = 0
    reason: str = ""


@dataclass
class Inventory:
    packages: list[Package] = field(default_factory=list)
    manifests: list[Manifest] = field(default_factory=list)
    unpinned: list[Package] = field(default_factory=list)
    docker_images: list[Package] = field(default_factory=list)
    unresolved_manifests: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ranges_resolved_by_workspace_lock: int = 0

    def add(self, package: Package) -> None:
        if package.pinned and package.version:
            self.packages.append(package)
        else:
            self.unpinned.append(package)


@dataclass
class SourceMeta:
    name: str
    url: str
    retrieved_at: str | None = None
    stale: bool = False
    cached: bool = False
    error: str | None = None


@dataclass
class Hit:
    package: Package
    osv_id: str
    cve_id: str | None
    summary: str
    fixed: str | None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_source: str | None = None
    severity_label: str | None = None
    kev: bool = False
    epss: float | None = None
    published: str | None = None
    references: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)


class SourceError(RuntimeError):
    """Failure while querying an external source."""


# ---------------------------------------------------------------- cache/http


def cache_key(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:40]


def cache_path(cache_dir: Path, url: str) -> Path:
    return cache_dir / f"{cache_key(url)}.json"


def cache_store(cache_dir: Path, url: str, body: Any, fetched_at: datetime | None = None) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_path(cache_dir, url)
    payload = {
        "url": url,
        "fetched_at": iso(fetched_at or utcnow()),
        "body": body,
    }
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    tmp.replace(target)
    return target


def cache_load(cache_dir: Path, url: str, ttl: timedelta, now: datetime) -> tuple[Any, datetime, bool] | None:
    target = cache_path(cache_dir, url)
    if not target.is_file():
        return None
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
        fetched_at = datetime.fromisoformat(payload["fetched_at"].replace("Z", "+00:00"))
        stale = (now - fetched_at) > ttl
        return payload["body"], fetched_at, stale
    except (ValueError, KeyError, json.JSONDecodeError):
        return None


def http_json(url: str, *, cache_dir: Path, ttl: timedelta, offline: bool,
              refresh: bool, headers: dict[str, str] | None = None,
              timeout: int = HTTP_TIMEOUT) -> tuple[Any, SourceMeta]:
    now = utcnow()
    if not refresh:
        cached = cache_load(cache_dir, url, ttl, now)
        if cached is not None:
            body, fetched_at, stale = cached
            if offline or not stale:
                return body, SourceMeta(
                    name=url, url=url, retrieved_at=iso(fetched_at),
                    stale=stale, cached=True,
                )

    if offline:
        cached = cache_load(cache_dir, url, ttl, now)
        if cached is None:
            raise SourceError(f"offline: no cache for {url}")
        body, fetched_at, stale = cached
        return body, SourceMeta(name=url, url=url, retrieved_at=iso(fetched_at),
                                stale=True, cached=True)

    request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:  # pragma: no cover - rede
        raise SourceError(f"HTTP {exc.code} em {url}") from exc
    except (urllib.error.URLError, socket.timeout, OSError) as exc:  # pragma: no cover - rede
        raise SourceError(f"network failure at {url}: {exc}") from exc

    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:  # pragma: no cover - rede
        raise SourceError(f"non-JSON response at {url}") from exc

    cache_store(cache_dir, url, body, now)
    return body, SourceMeta(name=url, url=url, retrieved_at=iso(now))


# ---------------------------------------------------------------- parsers
#
# Each parser returns (packages, failure_reason). A failure is never silent:
# the manifest enters the report as inventory-gap.


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def parse_composer_lock(path: Path) -> list[Package]:
    text = _read(path)
    data = json.loads(text)
    packages: list[Package] = []
    for section, scope in (("packages", "runtime"), ("packages-dev", "dev")):
        for item in data.get(section) or []:
            name = str(item.get("name", "")).strip()
            version = str(item.get("version", "")).strip()
            if not name or not version:
                continue
            line = locate_line(text, f'"{name}"')
            packages.append(Package("packagist", name, version.lstrip("v"), str(path),
                                    line, scope, True, "high"))
    return packages


def parse_composer_json(path: Path) -> list[Package]:
    text = _read(path)
    data = json.loads(text)
    packages: list[Package] = []
    for section, scope in (("require", "runtime"), ("require-dev", "dev")):
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        for name, constraint in block.items():
            if name in {"php", "ext-*"} or str(name).startswith("ext-"):
                continue
            line = locate_line(text, f'"{name}"')
            packages.append(Package("packagist", str(name), str(constraint), str(path),
                                    line, scope, False, "low"))
    return packages


def parse_package_json(path: Path) -> list[Package]:
    text = _read(path)
    data = json.loads(text)
    packages: list[Package] = []
    for section, scope in (("dependencies", "runtime"),
                           ("optionalDependencies", "runtime"),
                           ("devDependencies", "dev")):
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        for name, version in block.items():
            local_prefixes = ("workspace:", "file:", "link:", "portal:")
            if not isinstance(version, str) or version.startswith(local_prefixes):
                continue
            line = locate_line(text, f'"{name}"')
            packages.append(Package("npm", str(name), version, str(path), line,
                                    scope, False, "low"))
    return packages


def parse_package_lock(path: Path) -> list[Package]:
    text = _read(path)
    data = json.loads(text)
    packages: list[Package] = []
    entries = data.get("packages")
    if isinstance(entries, dict):
        for location, info in entries.items():
            if not isinstance(info, dict) or not location:
                continue
            name = str(info.get("name") or location.split("node_modules/")[-1])
            version = str(info.get("version") or "")
            if not name or not version:
                continue
            scope = "dev" if info.get("dev") else "runtime"
            line = locate_line(text, f'"{location}"')
            packages.append(Package("npm", name, version, str(path), line, scope, True, "high"))
        return packages

    def walk(deps: dict[str, Any], scope: str) -> None:
        for name, info in deps.items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("version") or "")
            if version:
                line = locate_line(text, f'"{name}"')
                packages.append(Package("npm", str(name), version, str(path), line,
                                        scope, True, "high"))
            nested = info.get("dependencies")
            if isinstance(nested, dict):
                walk(nested, scope)

    walk(data.get("dependencies") or {}, "runtime")
    return packages


@dataclass
class NpmWorkspaces:
    """What an npm lockfile says it resolves for the workspaces it declares."""

    members: set[str] = field(default_factory=set)
    resolved: dict[str, set[str]] = field(default_factory=dict)


def parse_package_lock_workspaces(path: Path) -> NpmWorkspaces:
    """Read the workspace members and their resolved names from package-lock.json.

    An npm workspace keeps its ranges (^1.2) in the member directory, while the
    lockfile that resolves them usually lives at the repository root. Reading
    the lock alone cannot tell which ranges it satisfies, and reading the
    member alone cannot tell the installed version. The lock records both, so
    the two are correlated here instead of being reported as unresolved.
    """
    data = json.loads(_read(path))
    entries = data.get("packages")
    result = NpmWorkspaces()
    if not isinstance(entries, dict):
        return result
    root_entry = entries.get("")
    root_entry = root_entry if isinstance(root_entry, dict) else {}
    patterns = root_entry.get("workspaces") or []
    if isinstance(patterns, dict):
        patterns = patterns.get("packages") or []
    patterns = [str(p).strip().rstrip("/") for p in patterns if isinstance(p, str)]
    patterns = [p for p in patterns if p]
    if not patterns:
        return result
    # npm records each workspace member as a key without node_modules in it
    for location in entries:
        if not isinstance(location, str) or not location:
            continue
        if location.startswith("node_modules/") or "/node_modules/" in location:
            continue
        if any(location == pattern or fnmatch.fnmatchcase(location, pattern)
               for pattern in patterns):
            result.members.add(location)
            result.resolved.setdefault(location, set())
    if not result.members:
        return result
    for location, info in entries.items():
        if not isinstance(location, str) or not isinstance(info, dict):
            continue
        if not info.get("version"):
            continue
        if location.startswith("node_modules/"):
            directory, name = "", location[len("node_modules/"):]
        elif "/node_modules/" in location:
            directory, _, name = location.partition("/node_modules/")
        else:
            continue
        if directory and directory not in result.members:
            continue
        result.resolved.setdefault(directory, set()).add(name)
    return result


_YARN_V1_HEADER = re.compile(r"^([^\s#].*):\s*$")
_YARN_V1_VERSION = re.compile(r'^\s+version\s+"?([^"\s]+)"?\s*$')
_YARN_BERRY_VERSION = re.compile(r"^\s+version:\s*\"?([^\"\s]+)\"?\s*$")


def parse_yarn_lock(path: Path) -> list[Package]:
    packages: list[Package] = []
    current: str | None = None
    current_line = 0
    for number, raw in enumerate(_read(path).splitlines(), 1):
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        header = _YARN_V1_HEADER.match(line)
        if header and not line.startswith(" "):
            spec = header.group(1).split(",")[0].strip().strip('"')
            if "@" in spec:
                name, _, _range = spec.rpartition("@")
                current = name or spec
                current_line = number
                continue
        if current:
            match = _YARN_V1_VERSION.match(line) or _YARN_BERRY_VERSION.match(line)
            if match:
                packages.append(Package("npm", current, match.group(1), str(path),
                                        current_line, "runtime", True, "high"))
                current = None
    return packages


_PNPM_KEY = re.compile(r"^  '?(?:/)?(?P<name>(?:@[^/@]+/)?[^@'\s]+)@(?P<version>[^:'\s(]+)")


def parse_pnpm_lock(path: Path) -> list[Package]:
    packages: list[Package] = []
    in_packages = False
    for number, raw in enumerate(_read(path).splitlines(), 1):
        if re.match(r"^(packages|snapshots):\s*$", raw):
            in_packages = True
            continue
        if in_packages and raw and not raw.startswith(" "):
            in_packages = False
        if not in_packages:
            continue
        match = _PNPM_KEY.match(raw)
        if match:
            packages.append(Package("npm", match.group("name"), match.group("version"),
                                    str(path), number, "runtime", True, "high"))
    return packages


def parse_pnpm_importers(path: Path) -> dict[str, set[str]]:
    """Read resolved dependency names per pnpm workspace importer."""
    importers: dict[str, set[str]] = {}
    active = False
    project: str | None = None
    section = False
    dependency: str | None = None
    for raw in _read(path).splitlines():
        if raw == "importers:":
            active = True
            continue
        if not active:
            continue
        if raw and not raw.startswith(" "):
            break
        match = re.match(r"^ {2}([^ :][^:]*):\s*$", raw)
        if match:
            project = match.group(1).strip().strip("'\"")
            importers.setdefault(project, set())
            section = False
            continue
        match = re.match(r"^ {4}([^ :][^:]*):\s*$", raw)
        if match:
            section = match.group(1) in {"dependencies", "devDependencies", "optionalDependencies"}
            continue
        match = re.match(r"^ {6}('?[^:']+'?|[^:]+):\s*$", raw)
        if match and project is not None and section:
            dependency = match.group(1).strip().strip("'\"")
            continue
        match = re.match(r"^ {8}version:\s*['\"]?([^'\"\s]+)", raw)
        if match and project is not None and section and dependency and match.group(1):
            importers[project].add(dependency)
            dependency = None
    return importers


_REQ_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;#]+)")
_REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")


def canonical_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(path: Path) -> list[Package]:
    packages: list[Package] = []
    for number, raw in enumerate(_read(path).splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()
        pinned = _REQ_PIN.match(line)
        if pinned:
            packages.append(Package("pypi", canonical_pypi(pinned.group(1)),
                                    pinned.group(2), str(path), number, "runtime", True, "high"))
            continue
        named = _REQ_NAME.match(line)
        if named:
            packages.append(Package("pypi", canonical_pypi(named.group(1)),
                                    named.group(2) or "*", str(path), number,
                                    "runtime", False, "low"))
    return packages


def _toml_packages(path: Path, ecosystem: str) -> list[Package]:
    if tomllib is None:
        raise ValueError("no TOML parser available; install `tomli` on Python 3.10")
    data = tomllib.loads(_read(path))
    text = _read(path)
    packages: list[Package] = []
    for item in data.get("package") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        version = str(item.get("version", "")).strip()
        if not name or not version:
            continue
        line = locate_line(text, f'name = "{name}"')
        packages.append(Package(ecosystem, name, version, str(path), line, "runtime", True, "high"))
    return packages


def parse_poetry_lock(path: Path) -> list[Package]:
    return _toml_packages(path, "pypi")


def parse_cargo_lock(path: Path) -> list[Package]:
    return _toml_packages(path, "crates")


def parse_pipfile_lock(path: Path) -> list[Package]:
    text = _read(path)
    data = json.loads(text)
    packages: list[Package] = []
    for section, scope in (("default", "runtime"), ("develop", "dev")):
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        for name, info in block.items():
            version = ""
            if isinstance(info, dict):
                version = str(info.get("version", "")).strip()
            version = version.lstrip("=")
            if not version:
                continue
            line = locate_line(text, f'"{name}"')
            packages.append(Package("pypi", canonical_pypi(str(name)), version, str(path),
                                    line, scope, True, "high"))
    return packages


def parse_go_mod(path: Path) -> list[Package]:
    lines = _read(path).splitlines()
    requirements: dict[str, tuple[str, int]] = {}
    replacements: dict[str, tuple[str, str | None]] = {}
    block = None
    for number, raw in enumerate(lines, 1):
        line = raw.split('//', 1)[0].strip()
        if not line:
            continue
        if line.startswith(('require (', 'replace (')):
            block = line.split()[0]
            continue
        if line == ')':
            block = None
            continue
        directive = block or (line.split()[0] if line.split() else '')
        content = line[len(directive):].strip() if not block else line
        if directive == 'require':
            parts = content.split()
            if len(parts) >= 2 and parts[0] != 'go':
                requirements[parts[0]] = (parts[1], number)
        elif directive == 'replace' and '=>' in content:
            left, right = (part.strip() for part in content.split('=>', 1))
            source = left.split()[0]
            target = right.split()
            replacements[source] = (target[0], target[1] if len(target) > 1 else None)
    packages = []
    for module, (version, number) in requirements.items():
        target = replacements.get(module)
        if target and (target[0].startswith('./') or target[0].startswith('../')):
            continue
        name, replacement_version = target if target else (module, None)
        packages.append(Package('go', name, replacement_version or version, str(path), number, 'runtime', True, 'high'))
    return packages


def go_mod_local_replacements(path: Path) -> list[str]:
    notes = []
    block = False
    for raw in _read(path).splitlines():
        line = raw.split('//', 1)[0].strip()
        if line.startswith('replace ('):
            block = True
            continue
        if block and line == ')':
            block = False
            continue
        if line.startswith('replace '):
            line = line[len('replace '):]
        elif not block:
            continue
        if '=>' not in line:
            continue
        left, right = (part.strip() for part in line.split('=>', 1))
        module = left.split()[0] if left else ''
        target = right.split()[0] if right else ''
        if module and (target.startswith('./') or target.startswith('../')):
            note = f"{module} replaced by a local path, so its code is not identifiable here"
            if note not in notes:
                notes.append(note)
    return notes


def parse_go_sum(path: Path) -> list[Package]:
    seen: set[tuple[str, str]] = set()
    packages: list[Package] = []
    for number, raw in enumerate(_read(path).splitlines(), 1):
        parts = raw.split()
        if len(parts) < 2:
            continue
        module, version = parts[0], parts[1]
        if module.endswith("/go.mod"):
            module = module[: -len("/go.mod")]
        if version.endswith("/go.mod"):
            version = version[: -len("/go.mod")]
        key = (module, version)
        if key in seen:
            continue
        seen.add(key)
        packages.append(Package("go", module, version, str(path), number, "runtime", True, "high"))
    return packages


_GEM_SPEC = re.compile(r"^ {4}([A-Za-z0-9_.@+-]+) \(([^)]+)\)\s*$")
_GEM_PLATFORM = re.compile(
    r"^(?P<version>\d[^-]*)-(?:x86_64|arm64|aarch64|universal|x64|java|"
    r"mingw32|mingw-ucrt|mswin32|mswin64|ruby|linux|darwin|windows)[\w.-]*$"
)


def parse_gemfile_lock(path: Path) -> list[Package]:
    packages: list[Package] = []
    in_specs = False
    for number, raw in enumerate(_read(path).splitlines(), 1):
        if raw.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and raw and not raw.startswith(" "):
            in_specs = False
        if not in_specs:
            continue
        match = _GEM_SPEC.match(raw)
        if match:
            version = match.group(2)
            platform = _GEM_PLATFORM.match(version)
            if platform:
                version = platform.group("version")
            packages.append(Package("rubygems", match.group(1), version,
                                    str(path), number, "runtime", True, "high"))
    return packages


def parse_gradle_lockfile(path: Path) -> list[Package]:
    packages: list[Package] = []
    for number, raw in enumerate(_read(path).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        coordinate = line.split("=", 1)[0]
        parts = coordinate.split(":")
        if len(parts) < 3:
            continue
        packages.append(Package("maven", f"{parts[0]}:{parts[1]}", parts[2],
                                str(path), number, "runtime", True, "high"))
    return packages


def parse_pom(path: Path) -> list[Package]:
    text = _read(path)
    root = ET.fromstring(text)
    namespace = ""
    if root.tag.startswith("{"):
        namespace = root.tag.split("}", 1)[0] + "}"

    def strip(tag: str) -> str:
        return tag[len(namespace):] if namespace and tag.startswith(namespace) else tag

    def children(node: ET.Element, name: str) -> list[ET.Element]:
        return [child for child in list(node) if strip(child.tag) == name]

    properties: dict[str, str] = {}
    for node in root.iter():
        if strip(node.tag) == "properties":
            for child in list(node):
                properties[strip(child.tag)] = (child.text or "").strip()

    def resolve(value: str) -> str:
        match = re.fullmatch(r"\$\{([^}]+)\}", value.strip())
        if match:
            return properties.get(match.group(1), value.strip())
        return value.strip()

    def fields_of(node: ET.Element) -> dict[str, str]:
        return {strip(child.tag): (child.text or "").strip() for child in list(node)}

    # Managed versions (dependencyManagement/BOM) are not dependencies by themselves:
    # using them as inventory would create a false positive. They only serve to resolve
    # the version of a declared dependency without <version>.
    managed: dict[tuple[str, str], str] = {}
    for node in root.iter():
        if strip(node.tag) != "dependencyManagement":
            continue
        for block in children(node, "dependencies"):
            for dep in children(block, "dependency"):
                fields = fields_of(dep)
                group = resolve(fields.get("groupId", ""))
                artifact = resolve(fields.get("artifactId", ""))
                version = resolve(fields.get("version", ""))
                if group and artifact and version and not version.startswith("$"):
                    managed[(group, artifact)] = version

    # Only project and profile <dependencies>. Plugin and build are not
    # runtime dependencies of the application.
    containers: list[ET.Element] = [root]
    for profiles in children(root, "profiles"):
        containers.extend(children(profiles, "profile"))

    packages: list[Package] = []
    for container in containers:
        for block in children(container, "dependencies"):
            for dep in children(block, "dependency"):
                fields = fields_of(dep)
                group = resolve(fields.get("groupId", ""))
                artifact = resolve(fields.get("artifactId", ""))
                version = resolve(fields.get("version", ""))
                if not group or not artifact:
                    continue
                if not version:
                    version = managed.get((group, artifact), "")
                name = f"{group}:{artifact}"
                line = locate_line(text, artifact)
                pinned = bool(version) and not version.startswith("$")
                packages.append(Package("maven", name, version or "*", str(path), line,
                                        "runtime", pinned, "high" if pinned else "low"))
    return packages


def parse_nuget_lock(path: Path) -> list[Package]:
    text = _read(path)
    data = json.loads(text)
    packages: list[Package] = []
    for framework, block in (data.get("dependencies") or {}).items():
        if not isinstance(block, dict):
            continue
        for name, info in block.items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("resolved") or "")
            if not version:
                continue
            scope = "dev" if str(info.get("type", "")).lower() == "transitive" else "runtime"
            line = locate_line(text, f'"{name}"')
            packages.append(Package("nuget", str(name), version, str(path), line,
                                    scope, True, "high"))
    return packages


_DOCKER_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE)


def parse_dockerfile(path: Path) -> list[Package]:
    images: list[Package] = []
    for number, raw in enumerate(_read(path).splitlines(), 1):
        match = _DOCKER_FROM.match(raw)
        if not match:
            continue
        image = match.group(1)
        if image.lower() == "scratch":
            continue
        digest = ""
        if "@" in image:
            image, _, digest = image.partition("@")
        # registry with a port (registry:5000/app) has no tag
        head, separator, tail = image.rpartition(":")
        if separator and "/" not in tail:
            name, version = head, tail
        else:
            name, version = image, "latest"
        if digest:
            images.append(Package("docker", name, f"{version}@{digest}", str(path),
                                  number, "runtime", True, "medium"))
        else:
            images.append(Package("docker", name, version, str(path), number,
                                  "runtime", version != "latest", "low"))
    return images


PARSERS: dict[str, tuple[str, Callable[[Path], list[Package]]]] = {
    "package.json": ("package.json", parse_package_json),
    "composer.lock": ("composer.lock", parse_composer_lock),
    "composer.json": ("composer.json", parse_composer_json),
    "package-lock.json": ("package-lock.json", parse_package_lock),
    "npm-shrinkwrap.json": ("package-lock.json", parse_package_lock),
    "yarn.lock": ("yarn.lock", parse_yarn_lock),
    "pnpm-lock.yaml": ("pnpm-lock.yaml", parse_pnpm_lock),
    "requirements.txt": ("requirements.txt", parse_requirements),
    "constraints.txt": ("requirements.txt", parse_requirements),
    "poetry.lock": ("poetry.lock", parse_poetry_lock),
    "Pipfile.lock": ("Pipfile.lock", parse_pipfile_lock),
    "go.sum": ("go.sum", parse_go_sum),
    "go.mod": ("go.mod", parse_go_mod),
    "Cargo.lock": ("Cargo.lock", parse_cargo_lock),
    "Gemfile.lock": ("Gemfile.lock", parse_gemfile_lock),
    "gradle.lockfile": ("gradle.lockfile", parse_gradle_lockfile),
    "pom.xml": ("pom.xml", parse_pom),
    "packages.lock.json": ("packages.lock.json", parse_nuget_lock),
    "Dockerfile": ("Dockerfile", parse_dockerfile),
}

UNRESOLVED_MANIFESTS = {"pyproject.toml", "Gemfile", "build.gradle", "build.gradle.kts", "setup.py"}


EXAMPLE_DIRS = {"examples", "example", "samples", "sample", "demos"}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "fixtures", "testdata"}


def out_of_scope_source(source: str) -> bool:
    """Whether a manifest belongs to an explicitly excluded project area."""
    return any(part.lower() in EXAMPLE_DIRS or part.lower() in TEST_DIRS
               for part in Path(source).parts[:-1])


def discover(root: Path, extra_ignore: Sequence[str], max_files: int,
             include_examples: bool = False, include_tests: bool = False
             ) -> tuple[list[Path], int, int]:
    found: list[Path] = []
    skipped_examples = 0
    skipped_tests = 0
    ignore = set(extra_ignore)
    for current, dirs, files in os.walk(root):
        relative_parts = Path(current).relative_to(root).parts
        example_path = any(part.lower() in EXAMPLE_DIRS for part in relative_parts)
        test_path = any(part.lower() in TEST_DIRS for part in relative_parts)
        excluded = ((not include_examples and example_path)
                    or (not include_tests and test_path))
        if excluded:
            count = 0
            for _subdir, _subdirs, subtree_files in os.walk(current):
                _subdirs[:] = [d for d in _subdirs if d not in PRUNE_DIRS and d not in ignore
                               and not d.startswith(".git")]
                count += sum(1 for name in subtree_files if name in PARSERS
                             or (name.startswith("Dockerfile") and name not in PARSERS))
            if not include_examples and example_path:
                skipped_examples += count
            elif not include_tests and test_path:
                skipped_tests += count
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in PRUNE_DIRS and d not in ignore
                         and not d.startswith(".git"))
        for name in sorted(files):
            candidate = name
            if (candidate in PARSERS or candidate in UNRESOLVED_MANIFESTS
                    or candidate.endswith(".csproj")
                    or (candidate.startswith("Dockerfile") and candidate not in PARSERS)):
                found.append(Path(current) / candidate)
                if len(found) >= max_files:
                    return found, skipped_examples, skipped_tests
    return found, skipped_examples, skipped_tests


def build_inventory(root: Path, paths: Iterable[Path]) -> Inventory:
    inventory = Inventory()
    seen: set[tuple[str, str, str, str]] = set()
    for path in paths:
        parser_entry = PARSERS.get(path.name)
        if path.name in UNRESOLVED_MANIFESTS or path.name.endswith(".csproj"):
            inventory.unresolved_manifests.append(_display(path, root))
            continue
        if parser_entry is None and path.name.startswith("Dockerfile"):
            parser_entry = ("Dockerfile", parse_dockerfile)
        if parser_entry is None:
            continue
        fmt, parser = parser_entry
        display = _display(path, root)
        if fmt == "go.mod":
            inventory.notes.extend(note for note in go_mod_local_replacements(path)
                                    if note not in inventory.notes)
        try:
            packages = parser(path)
        except Exception as exc:  # parser incompleto = cobertura declarada
            inventory.manifests.append(Manifest(display, fmt, False,
                                                reason=f"{type(exc).__name__}: {exc}"))
            continue
        if fmt == "Dockerfile":
            inventory.docker_images.extend(packages)
            inventory.manifests.append(Manifest(display, fmt, True, len(packages)))
            continue
        if fmt == "go.sum" and path.with_name("go.mod").is_file():
            inventory.manifests.append(Manifest(display, fmt, True, 0))
            continue
        if fmt == "go.sum" and not path.with_name("go.mod").is_file():
            inventory.notes.append("go.sum without go.mod: every recorded version was inventoried, including versions no longer in the build")
        for package in packages:
            package = Package(package.ecosystem, package.name, package.version,
                              display, package.line, package.scope,
                              package.pinned, package.confidence)
            identity = (package.ecosystem, package.name.lower(),
                        package.version, package.source)
            if identity in seen:
                continue
            seen.add(identity)
            inventory.add(package)
        inventory.manifests.append(Manifest(display, fmt, True, len(packages)))

    # composer.json holds ranges (^1.2), not installed versions. When the
    # sibling composer.lock exists, it is the resolved source and the range is not an
    # "unversioned" dependency. Only the package that the lock does not cover
    # remains a gap (for example, a newly added dependency).
    go_mod_dirs = {str(Path(m.path).parent) for m in inventory.manifests if m.fmt == "go.mod"}
    if go_mod_dirs:
        inventory.packages = [p for p in inventory.packages if not (Path(p.source).name == "go.sum" and str(Path(p.source).parent) in go_mod_dirs)]
    locked = {
        (str(Path(p.source).parent), p.ecosystem, p.name.lower())
        for p in inventory.packages
        if Path(p.source).name in {"composer.lock", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
    }
    if locked:
        inventory.unpinned = [
            p for p in inventory.unpinned
            if not (
                Path(p.source).name in {"composer.json", "package.json"}
                and (str(Path(p.source).parent), p.ecosystem, p.name.lower()) in locked
            )
        ]
    pnpm_locks = {Path(m.path).parent.as_posix(): parse_pnpm_importers(root / m.path)
                  for m in inventory.manifests if m.fmt == "pnpm-lock.yaml" and m.parsed}
    npm_locks = {Path(m.path).parent.as_posix(): parse_package_lock_workspaces(root / m.path)
                 for m in inventory.manifests if m.fmt == "package-lock.json" and m.parsed}
    npm_locks = {key: lock for key, lock in npm_locks.items() if lock.members}
    remaining = []
    for package in inventory.unpinned:
        source = Path(package.source)
        if source.name != "package.json":
            remaining.append(package)
            continue
        directory = source.parent
        resolved = False
        while True:
            lock_dir = directory.as_posix()
            if lock_dir in pnpm_locks:
                project = source.parent.relative_to(directory).as_posix() or "."
                if package.name in pnpm_locks[lock_dir].get(project, set()):
                    resolved = True
                    break
            npm_lock = npm_locks.get(lock_dir)
            if npm_lock is not None:
                member = source.parent.relative_to(directory).as_posix()
                if member in npm_lock.members and package.name in (
                        npm_lock.resolved.get("", set()) | npm_lock.resolved.get(member, set())):
                    resolved = True
                    break
            if directory == Path(".") or directory == root:
                break
            directory = directory.parent
        if resolved:
            inventory.ranges_resolved_by_workspace_lock += 1
        else:
            remaining.append(package)
    inventory.unpinned = remaining
    return inventory


def _display(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def git_commit(root: Path) -> str | None:
    """Best-effort read of the scanned tree's commit, so a report is reproducible."""
    try:
        out = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=10, check=False)
    except (subprocess.SubprocessError, OSError):
        return None
    commit = out.stdout.strip()
    if out.returncode != 0 or not re.fullmatch(r"[0-9a-f]{7,64}", commit):
        return None
    return commit


def os_packages() -> list[Package]:
    """Pacotes da distro, somente leitura. Best-effort: cobertura varia."""
    packages: list[Package] = []
    if shutil.which("dpkg-query"):
        try:
            out = subprocess.run(
                ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n"],
                capture_output=True, text=True, timeout=30, check=False,
            ).stdout
        except (subprocess.SubprocessError, OSError):
            out = ""
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 3 or "installed" not in parts[2]:
                continue
            packages.append(Package("debian" if _distro_id() != "ubuntu" else "ubuntu",
                                    parts[0], parts[1], "dpkg-query", 0,
                                    "runtime", True, "medium"))
        return packages
    if shutil.which("rpm"):
        try:
            out = subprocess.run(
                ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
                capture_output=True, text=True, timeout=30, check=False,
            ).stdout
        except (subprocess.SubprocessError, OSError):
            out = ""
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) != 2:
                continue
            packages.append(Package("rpm", parts[0], parts[1], "rpm -qa", 0,
                                    "runtime", True, "low"))
    return packages


def _distro_id() -> str:
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("ID="):
                return line.split("=", 1)[1].strip().strip('"').lower()
    except OSError:
        pass
    return ""


def _distro_version() -> str:
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("VERSION_ID="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return ""


def osv_ecosystem(package: Package) -> str | None:
    base = OSV_ECOSYSTEM.get(package.ecosystem)
    if base is None:
        return None
    if package.ecosystem in {"debian", "ubuntu", "alpine"}:
        version = _distro_version()
        if not version:
            return None
        if package.ecosystem == "ubuntu":
            return f"Ubuntu:{version}:LTS"
        if package.ecosystem == "alpine":
            return f"Alpine:v{version}"
        return f"Debian:{version.split('.')[0]}"
    return base


# ---------------------------------------------------------------- CVSS


def cvss_v3_base_score(vector: str) -> float | None:
    """Calcula o base score de CVSS v3.0/3.1 a partir do vetor.

    Implemented so classification does not depend on an external service:
    OSV delivers the vector, not the number.
    """
    if not vector.startswith("CVSS:3"):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            key, value = part.split(":", 1)
            metrics[key] = value

    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(metrics.get("AV", ""))
    ac = {"L": 0.77, "H": 0.44}.get(metrics.get("AC", ""))
    ui = {"N": 0.85, "R": 0.62}.get(metrics.get("UI", ""))
    scope_changed = metrics.get("S") == "C"
    if None in (av, ac, ui):
        return None

    pr_map = {
        False: {"N": 0.85, "L": 0.62, "H": 0.27},
        True: {"N": 0.85, "L": 0.68, "H": 0.5},
    }
    pr = pr_map[scope_changed].get(metrics.get("PR", ""))
    if pr is None:
        return None

    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    try:
        c, i, a = cia[metrics["C"]], cia[metrics["I"]], cia[metrics["A"]]
    except KeyError:
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope_changed:
        raw = min(1.08 * (impact + exploitability), 10.0)
    else:
        raw = min(impact + exploitability, 10.0)

    import math
    return math.ceil(round(raw * 10, 6)) / 10


def cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


# ------------------------------------------------------------------ sources


def osv_payload(packages: list[Package]) -> tuple[list[dict[str, Any]], list[Package]]:
    """Builds the OSV queries and keeps the package↔result index."""
    queries: list[dict[str, Any]] = []
    index: list[Package] = []
    for package in packages:
        ecosystem = osv_ecosystem(package)
        if ecosystem is None:
            continue
        queries.append({"package": {"name": package.name, "ecosystem": ecosystem},
                        "version": package.version})
        index.append(package)
    return queries, index


def osv_cache_url(payload: dict[str, Any]) -> str:
    """Chave de cache do POST: URL + hash do corpo."""
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]
    return f"{OSV_BATCH_URL}#{digest}"


def osv_vuln_url(vuln_id: str) -> str:
    """Endpoint OSV que retorna o registro completo de um advisory."""
    return OSV_VULN_URL + urllib.parse.quote(vuln_id, safe="")


def epss_cache_url(cve_ids: Sequence[str]) -> str:
    return f"{EPSS_URL}?cve={','.join(urllib.parse.quote(c) for c in cve_ids)}"


def nvd_cache_url(cve_id: str) -> str:
    return f"{NVD_CVE_URL}?cveId={urllib.parse.quote(cve_id)}"


def osv_query(packages: list[Package], *, cache_dir: Path, offline: bool,
              refresh: bool) -> tuple[list[dict[str, Any]], SourceMeta, list[Package], list[str]]:
    queries, index = osv_payload(packages)

    bodies: list[dict[str, Any]] = []
    meta = SourceMeta(name="OSV.dev", url=OSV_BATCH_URL)
    chunk = 200
    for start in range(0, len(queries), chunk):
        payload = {"queries": queries[start:start + chunk]}
        body = _post_json(OSV_BATCH_URL, payload,
                          cache_url=osv_cache_url(payload),
                          cache_dir=cache_dir, ttl=TTL_OSV,
                          offline=offline, refresh=refresh)
        bodies.extend(body.get("results") or [])
        meta.retrieved_at = body.get("_gaara_retrieved_at", meta.retrieved_at)
        if body.get("_gaara_stale"):
            meta.stale = True

    # /querybatch intentionally returns only {id, modified}. Fetch full OSV
    # records so severity, aliases, affected ranges, and fixed versions are not
    # silently lost. IDs are deduplicated across package results and cached by
    # the existing HTTP cache.
    details_by_id: dict[str, dict[str, Any]] = {}
    detail_errors: list[str] = []
    for result in bodies:
        for vuln in result.get("vulns") or []:
            if not isinstance(vuln, dict) or isinstance(vuln.get("affected"), list):
                continue
            vuln_id = str(vuln.get("id") or "")
            if not vuln_id:
                detail_errors.append("an advisory returned by OSV came without an identifier")
                continue
            if vuln_id in details_by_id:
                continue
            try:
                detail, detail_meta = http_json(
                    osv_vuln_url(vuln_id), cache_dir=cache_dir / "osv",
                    ttl=TTL_OSV, offline=offline, refresh=refresh,
                )
                if not isinstance(detail, dict) or not isinstance(detail.get("affected"), list):
                    raise SourceError(f"incomplete OSV record for {vuln_id}")
                details_by_id[vuln_id] = detail
                if detail_meta.retrieved_at:
                    meta.retrieved_at = detail_meta.retrieved_at
                meta.stale = meta.stale or detail_meta.stale
            except SourceError as exc:
                detail_errors.append(
                    f"OSV advisory details for {vuln_id} unavailable; "
                    f"severity/fixed range not assessed ({exc})"
                )

    hydrated: list[dict[str, Any]] = []
    for result in bodies:
        enriched = dict(result)
        enriched_vulns: list[dict[str, Any]] = []
        for vuln in result.get("vulns") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("id") or "")
            enriched_vulns.append(details_by_id.get(vuln_id, vuln))
        enriched["vulns"] = enriched_vulns
        hydrated.append(enriched)
    return hydrated, meta, index, detail_errors


def _post_json(url: str, payload: dict[str, Any], *, cache_url: str,
               cache_dir: Path, ttl: timedelta, offline: bool,
               refresh: bool) -> dict[str, Any]:
    """POST with cache keyed by URL + body (OSV accepts GET only for a simple query)."""
    key_dir = cache_dir / "osv"
    now = utcnow()
    if not refresh:
        cached = cache_load(key_dir, cache_url, ttl, now)
        if cached is not None:
            body, fetched_at, stale = cached
            if offline or not stale:
                body = dict(body)
                body["_gaara_retrieved_at"] = iso(fetched_at)
                body["_gaara_stale"] = stale
                return body
    if offline:
        cached = cache_load(key_dir, cache_url, ttl, now)
        if cached is None:
            raise SourceError(f"offline: no cache for {url}")
        body, fetched_at, _ = cached
        body = dict(body)
        body["_gaara_retrieved_at"] = iso(fetched_at)
        body["_gaara_stale"] = True
        return body

    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            body = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, socket.timeout,
            OSError, json.JSONDecodeError) as exc:  # pragma: no cover - rede
        raise SourceError(f"failed to query {url}: {exc}") from exc
    cache_store(key_dir, cache_url, body, now)
    body["_gaara_retrieved_at"] = iso(now)
    body["_gaara_stale"] = False
    return body


def kev_ids(*, cache_dir: Path, offline: bool, refresh: bool) -> tuple[set[str], SourceMeta]:
    body, meta = http_json(KEV_URL, cache_dir=cache_dir / "kev", ttl=TTL_KEV,
                           offline=offline, refresh=refresh)
    meta.name = "CISA KEV"
    ids = {str(item.get("cveID")) for item in body.get("vulnerabilities") or []}
    return ids, meta


def epss_scores(cve_ids: Sequence[str], *, cache_dir: Path, offline: bool,
                refresh: bool) -> tuple[dict[str, float], SourceMeta]:
    scores: dict[str, float] = {}
    meta = SourceMeta(name="EPSS (FIRST)", url=EPSS_URL)
    unique = sorted(set(cve_ids))
    for start in range(0, len(unique), 100):
        chunk = unique[start:start + 100]
        url = epss_cache_url(chunk)
        body, source = http_json(url, cache_dir=cache_dir / "epss", ttl=TTL_EPSS,
                                 offline=offline, refresh=refresh)
        meta.retrieved_at = source.retrieved_at
        meta.stale = meta.stale or source.stale
        for item in body.get("data") or []:
            try:
                scores[str(item["cve"])] = float(item["epss"])
            except (KeyError, TypeError, ValueError):
                continue
    return scores, meta


def nvd_lookup(cve_id: str, *, cache_dir: Path, offline: bool, refresh: bool,
               api_key: str | None) -> tuple[dict[str, Any] | None, SourceMeta]:
    url = nvd_cache_url(cve_id)
    headers = {"apiKey": api_key} if api_key else None
    body, meta = http_json(url, cache_dir=cache_dir / "nvd", ttl=TTL_NVD,
                           offline=offline, refresh=refresh, headers=headers)
    meta.name = "NVD"
    items = body.get("vulnerabilities") or []
    if not items:
        return None, meta
    return items[0].get("cve") or None, meta


def nvd_metrics(cve: dict[str, Any]) -> tuple[float | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        for entry in entries:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score), str(data.get("vectorString") or "")
    return None, None


# ----------------------------------------------------------- correlation


def _same_package(ours: str, theirs: str) -> bool:
    """Compares the inventory name with the name used by the advisory.

    Maven uses `group:artifact` in the inventory and `artifact` in OSV; Composer and Go
    use the full name. Comparison by equality or by a suffix separated by `:`/`/`.
    """
    a, b = ours.lower(), theirs.lower()
    if not b:
        return False
    return a == b or a.endswith(":" + b) or a.endswith("/" + b)


def _release_tuple(value: Any) -> tuple[int, ...] | None:
    """Parse only plain numeric releases; ambiguous versions are not guessed."""
    text = str(value or "").strip()
    if text[:1].lower() == "v":
        text = text[1:]
    if not re.fullmatch(r"\d+(?:\.\d+)*", text):
        return None
    try:
        return tuple(int(part) for part in text.split("."))
    except ValueError:  # pragma: no cover - guarded by the regex
        return None


def _release_cmp(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a = left + (0,) * (width - len(left))
    b = right + (0,) * (width - len(right))
    return (a > b) - (a < b)


def extract_fixed(affected: dict[str, Any], installed_version: str | None = None) -> str | None:
    """Return a fix only from the affected range containing the installed version.

    OSV records can contain several maintained release lines for one package.
    Choosing the lexically greatest or last `fixed` event can suggest a
    downgrade (for example 1.30.3 for an installed 5.x release). If a version
    cannot be compared safely, leave the fix unspecified for human review.
    """
    installed = _release_tuple(installed_version) if installed_version else None
    if installed is None:
        return None

    fixes: list[tuple[tuple[int, ...], str]] = []
    for item in affected.get("ranges") or []:
        if item.get("type") not in {"ECOSYSTEM", "SEMVER"}:
            continue
        introduced: tuple[int, ...] | None = (0,)
        for event in item.get("events") or []:
            if event.get("introduced") is not None:
                introduced = _release_tuple(event.get("introduced"))
                continue
            fixed_value = event.get("fixed")
            if fixed_value is not None:
                fixed_tuple = _release_tuple(fixed_value)
                if (introduced is not None and fixed_tuple is not None
                        and _release_cmp(installed, introduced) >= 0
                        and _release_cmp(installed, fixed_tuple) < 0):
                    fixes.append((fixed_tuple, str(fixed_value)))
                introduced = None
                continue
            if event.get("last_affected") is not None:
                # The version is known affected, but this range gives no fixed release.
                introduced = None

    if not fixes:
        return None
    fixes.sort(key=lambda entry: entry[0])
    return fixes[0][1]


def parse_osv_vuln(vuln: dict[str, Any], package: Package) -> Hit:
    aliases = [str(a) for a in vuln.get("aliases") or []]
    osv_id = str(vuln.get("id", ""))
    cve_id = next((a for a in aliases if a.upper().startswith("CVE-")), None)
    if cve_id is None and osv_id.upper().startswith("CVE-"):
        cve_id = osv_id

    cvss_score: float | None = None
    cvss_vector: str | None = None
    for entry in vuln.get("severity") or []:
        vector = str(entry.get("score") or "")
        score = cvss_v3_base_score(vector)
        if score is not None:
            cvss_score, cvss_vector = score, vector
            break

    label = None
    for block in ("database_specific", "ecosystem_specific"):
        data = vuln.get(block) or {}
        if isinstance(data, dict) and data.get("severity"):
            label = str(data["severity"]).upper()
            break

    fixed = None
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        name = str(affected.get("package", {}).get("name", ""))
        if not _same_package(package.name, name):
            continue
        fixed = extract_fixed(affected, package.version) or fixed

    references = [str(r.get("url")) for r in vuln.get("references") or []
                  if isinstance(r, dict) and r.get("url")]

    return Hit(
        package=package,
        osv_id=osv_id,
        cve_id=cve_id,
        summary=clean_text(str(vuln.get("summary") or vuln.get("details") or cve_id or osv_id), 220),
        fixed=fixed,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cvss_source="OSV/CVSS" if cvss_score is not None else None,
        severity_label=label,
        published=str(vuln.get("published") or ""),
        references=references[:5],
        aliases=aliases,
    )


def hit_severity(hit: Hit, *, internet_exposed: bool, epss_threshold: float) -> tuple[str, list[str]]:
    rationale: list[str] = []
    if hit.cvss_score is not None:
        severity = cvss_to_severity(hit.cvss_score)
        rationale.append(f"CVSS {hit.cvss_score:.1f} ({hit.cvss_source})")
    elif hit.severity_label and hit.severity_label in LABEL_SEVERITY:
        severity = LABEL_SEVERITY[hit.severity_label]
        rationale.append(f"source label: {hit.severity_label}")
    else:
        severity = "medium"
        rationale.append("no CVSS in the source; conservative severity")

    if hit.kev and severity != "critical":
        severity = SEVERITY_ORDER[min(SEVERITY_ORDER.index(severity) + 1, 3)]
        rationale.append("+1 level: CISA KEV (actively exploited)")
    if (internet_exposed and hit.epss is not None and hit.epss >= epss_threshold
            and severity != "critical"):
        severity = SEVERITY_ORDER[min(SEVERITY_ORDER.index(severity) + 1, 3)]
        rationale.append(f"+1 level: EPSS {hit.epss:.2f} with internet exposure")
    return severity, rationale


def hit_confidence(hit: Hit) -> str:
    if hit.package.confidence == "low" or not hit.package.pinned:
        return "low"
    if hit.package.source in {"dpkg-query", "rpm -qa"}:
        return "medium"
    return "high"


def update_command(package: Package, fixed: str | None) -> str | None:
    if not fixed or "<" in fixed or ">" in fixed or "fixed" in fixed.lower():
        return None
    target = fixed
    if package.ecosystem == "packagist":
        return f"composer require {package.name}:{target} --with-all-dependencies"
    if package.ecosystem == "npm":
        return f"npm install {package.name}@{target}"
    if package.ecosystem == "pypi":
        return f"python3 -m pip install \"{package.name}>={target}\""
    if package.ecosystem == "go":
        return f"go get {package.name}@{target}"
    if package.ecosystem == "crates":
        return f"cargo update -p {package.name} --precise {target}"
    if package.ecosystem == "rubygems":
        return f"bundle update {package.name} --conservative"
    if package.ecosystem in {"debian", "ubuntu"}:
        return f"apt-get install --only-upgrade {package.name}"
    if package.ecosystem == "alpine":
        return f"apk add --upgrade {package.name}"
    if package.ecosystem == "rpm":
        return f"dnf upgrade {package.name}"
    return None


def _major_version(version: str | None) -> int | None:
    parsed = _release_tuple(version) if version else None
    return parsed[0] if parsed else None


def hit_finding(hit: Hit, *, internet_exposed: bool, epss_threshold: float,
                retrieved_at: str | None) -> dict[str, Any]:
    severity, rationale = hit_severity(hit, internet_exposed=internet_exposed,
                                       epss_threshold=epss_threshold)
    package = hit.package
    fixed = hit.fixed
    installed_major = _major_version(package.version)
    fixed_major = _major_version(fixed)
    major_jump = (installed_major is not None and fixed_major is not None
                  and installed_major != fixed_major)
    command = update_command(package, fixed) if not major_jump else None
    rollback = (f"revert {package.source} to {package.name} {package.version} "
                f"(git checkout -- {package.source})")
    identifier = hit.cve_id or hit.osv_id
    category = (f"cve/{hit.cve_id.lower()}" if hit.cve_id
                else "supply-chain/known-vulnerability")

    impact_parts = [hit.summary.rstrip(".") + "."]
    if fixed:
        impact_parts.append(f"Fixed in {fixed}.")
        if major_jump:
            impact_parts.append(
                "The available fix changes the major version; treat it as a planned "
                "upgrade, with testing and rollback."
            )
    else:
        impact_parts.append("The source does not state a fixed version.")
    if hit.kev:
        impact_parts.append("Active exploitation confirmed in the CISA KEV catalog.")

    evidence = [{
        "source": f"OSV {hit.osv_id}",
        "locator": f"{package.source}:{package.line or 1}",
        "excerpt": clean_text(f"{package.name} {package.version} — {hit.summary}"),
        "redacted": True,
        "source_type": "api",
        "url": f"https://osv.dev/vulnerability/{hit.osv_id}",
        "retrieved_at": retrieved_at,
    }]
    if hit.references:
        evidence.append({
            "source": "advisory",
            "locator": identifier,
            "excerpt": clean_text(hit.references[0]),
            "redacted": True,
            "source_type": "advisory",
            "url": hit.references[0],
            "retrieved_at": retrieved_at,
        })

    observations: dict[str, Any] = {
        "package": package.name,
        "installed": package.version,
        "ecosystem": package.ecosystem,
        "fixed_versions": fixed,
        "cvss": hit.cvss_score,
        "cvss_vector": hit.cvss_vector,
        "kev": hit.kev,
        "epss": hit.epss,
        "published": hit.published or None,
        "severity_rationale": rationale,
        "aliases": hit.aliases[:5],
        "manifests": hit.manifests,
    }

    recommendation: dict[str, Any] = {
        "action": "investigate" if major_jump or not fixed else "patch",
        "target": f"{package.name}@{fixed}" if fixed else package.name,
        "rollback": rollback,
        "requires_approval": bool(fixed) and not major_jump,
    }
    if command:
        recommendation["command"] = command
    if major_jump:
        recommendation["note"] = (
            "The fix requires a major version jump; validate compatibility "
            "and an upgrade plan before executing."
        )

    return {
        "title": f"{identifier} in {package.name} {package.version}",
        "category": category,
        "severity": severity,
        "confidence": hit_confidence(hit),
        "frameworks": ["OWASP-A03:2025"],
        "evidence": evidence,
        "impact": " ".join(impact_parts),
        "recommendation": recommendation,
        "observations": observations,
        "false_positive_notes": (
            "OSV matches package+version; if the lockfile does not reflect the deploy, "
            "the production version may differ."
        ) + (
            " The package is declared in an example or test manifest, which is not part "
            "of the deployed application; it was inventoried only because "
            "--include-examples or --include-tests was given."
            if out_of_scope_source(package.source) else ""
        ),
        "not_observed": ([
            "the major version upgrade was not tested; confirm compatibility in the official advisory"
        ] if major_jump else ([
            "could not determine a fixed version compatible with the installed version; confirm the range in the official advisory"
        ] if not fixed else [])),
    }


def inventory_findings(inventory: Inventory, root: Path,
                       scanned_images: set[str] | None = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    failed = [m for m in inventory.manifests if not m.parsed]
    if failed:
        findings.append({
            "title": f"{len(failed)} manifest(s) could not be read",
            "category": "supply-chain/inventory-gap",
            "severity": "medium",
            "confidence": "high",
            "frameworks": ["OWASP-A03:2025"],
            "evidence": [{
                "source": m.path,
                "locator": m.fmt,
                "excerpt": clean_text(m.reason or "parser unavailable"),
                "redacted": True,
                "source_type": "code",
            } for m in failed[:3]],
            "impact": ("Dependencies in those files were not assessed. "
                       "Absence of a finding there does not mean absence of risk."),
            "recommendation": {
                "action": "investigate",
                "command": "python3 scripts/deps_audit.py --list-parsers",
                "requires_approval": False,
            },
            "observations": {"manifests": [m.path for m in failed]},
            "not_observed": ["the dependencies of those manifests stayed out of the correlation"],
        })

    if not inventory.manifests and not inventory.unresolved_manifests:
        findings.append({
            "title": "No dependency manifest found",
            "category": "supply-chain/inventory-gap",
            "severity": "medium",
            "confidence": "high",
            "evidence": [{
                "source": str(root),
                "locator": "manifest scan",
                "excerpt": "no recognized lockfile or manifest",
                "redacted": True,
                "source_type": "command",
            }],
            "impact": ("Without an inventory there is no way to say whether the project uses "
                       "a vulnerable component. The correct answer is 'not assessed'."),
            "recommendation": {"action": "investigate", "requires_approval": False},
            "not_observed": ["all dependencies"],
        })

    if inventory.unpinned:
        total = len(inventory.unpinned)
        findings.append({
            "title": f"{total} dependency(ies) without a resolved version",
            "category": "supply-chain/unpinned-dependency",
            "severity": "medium" if total >= 3 else "low",
            "confidence": "high",
            "frameworks": ["OWASP-A03:2025"],
            "evidence": [{
                "source": p.source,
                "locator": f"line {p.line}" if p.line else "manifest",
                "excerpt": clean_text(f"{p.name} {p.version}"),
                "redacted": True,
                "source_type": "code",
            } for p in inventory.unpinned[:3]],
            "impact": ("Without a resolved version there is no CVE correlation, and two "
                       "installs of the same commit can differ."),
            "recommendation": {
                "action": "investigate",
                "command": "generate a lockfile and commit it (composer install / npm install / pip-compile)",
                "requires_approval": False,
            },
            "observations": {"total": total},
            "not_observed": ["CVEs for those dependencies"],
        })

    unscanned = [i for i in inventory.docker_images
                 if f"{i.name}:{i.version}" not in (scanned_images or set())]
    if unscanned:
        findings.append({
            "title": f"{len(unscanned)} Docker image(s) without a layer scan",
            "category": "supply-chain/docker-base-image",
            "severity": "low",
            "confidence": "high",
            "frameworks": ["OWASP-A03:2025"],
            "evidence": [{
                "source": image.source,
                "locator": f"line {image.line}",
                "excerpt": clean_text(f"FROM {image.name}:{image.version}"),
                "redacted": True,
                "source_type": "code",
            } for image in unscanned[:3]],
            "impact": ("The image operating system was not assessed. "
                       "Packages inside the image may be vulnerable."),
            "recommendation": {
                "action": "investigate",
                "command": (f"trivy image --severity HIGH,CRITICAL "
                            f"{unscanned[0].name}:{unscanned[0].version}  "
                            f"# external tool, not included; repeat for each image in observations.images"),
                "requires_approval": False,
            },
            "observations": {"images": [f"{i.name}:{i.version}" for i in unscanned]},
            "not_observed": ["CVEs of packages inside the image"],
        })
    return findings


def trivy_image_findings(images: list[Package], trivy_path: str,
                         timeout: int) -> tuple[list[dict[str, Any]], set[str], list[str]]:
    findings: list[dict[str, Any]] = []
    scanned: set[str] = set()
    notes: list[str] = []
    seen: set[tuple[str, str, str, str]] = set()
    severity_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    for image in images:
        ref = f"{image.name}:{image.version}"
        try:
            result = subprocess.run([trivy_path, "image", "--quiet", "--format", "json",
                                     "--severity", "HIGH,CRITICAL", ref],
                                    capture_output=True, text=True, timeout=timeout)
            if result.returncode:
                raise RuntimeError(f"exit status {result.returncode}")
            data = json.loads(result.stdout)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError, RuntimeError) as exc:
            notes.append(f"Trivy did not run for {ref}: {exc}")
            continue
        scanned.add(ref)
        for result_entry in data.get("Results") or []:
            for vuln in result_entry.get("Vulnerabilities") or []:
                vuln_id = vuln.get("VulnerabilityID")
                package, installed = vuln.get("PkgName"), vuln.get("InstalledVersion")
                if not (vuln_id and package and installed):
                    # A malformed entry must not abort an otherwise good scan.
                    continue
                identity = (ref, vuln_id, package, installed)
                if identity in seen:
                    continue
                seen.add(identity)
                sev = str(vuln.get("Severity", "")).upper()
                fixed = vuln.get("FixedVersion", "")
                findings.append({
                    "category": "supply-chain/image-vulnerability", "confidence": "high",
                    "severity": severity_map.get(sev, "medium"),
                    "title": f"{ref}: {vuln_id} in {package} {installed}",
                    "impact": "A package inside the container image is reported vulnerable; the host is exposed if the image runs with that package",
                    "evidence": [{"source_type": "command", "source": f"trivy image {ref}",
                                  "locator": vuln_id,
                                  "excerpt": f"{package} {installed} -> {fixed or 'no fixed version'}", "redacted": True}],
                    "recommendation": {"action": "patch", "command": f"trivy image --severity HIGH,CRITICAL {ref}",
                                       "requires_approval": True, "rollback": "redeploy the previous image digest"},
                    "observations": {"image": ref, "package": package, "installed": installed,
                                     "fixed": fixed, "cve": vuln_id, "severity": sev},
                    "not_observed": ["the image was not run; the finding comes from the scanner metadata"],
                })
    return findings, scanned, notes


# ------------------------------------------------------------------ result


def inventory_records(inventory: Inventory) -> list[dict[str, Any]]:
    """Resolved versions for SBOM export and later comparison."""
    grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for package in inventory.packages + inventory.docker_images:
        kind = "container" if package.ecosystem == "docker" else "library"
        key = (kind, package.ecosystem, package.name.lower(), package.version)
        record = grouped.setdefault(key, {
            "type": kind,
            "ecosystem": package.ecosystem,
            "name": package.name,
            "version": package.version,
            "scope": package.scope,
            "pinned": package.pinned,
            "sources": [],
        })
        if package.scope == "runtime":
            record["scope"] = "runtime"
        if package.source not in record["sources"]:
            record["sources"].append(package.source)
    return sorted(grouped.values(), key=lambda r: (
        r["ecosystem"], r["name"].lower(), r["version"], r["type"]
    ))


# A manifest names a package; a technology can be a package or a mode. This map
# only labels what is already in the inventory. RSC is the exception worth
# naming: `react` alone is a client library, and an RSC advisory does not apply
# to it — the mode is decided by the presence of `react-server-dom-*`.
STACK_TECHNOLOGIES: dict[str, dict[str, tuple[str, str]]] = {
    "packagist": {
        "laravel/framework": ("Laravel", "backend framework"),
        "symfony/framework-bundle": ("Symfony", "backend framework"),
        "symfony/http-kernel": ("Symfony HttpKernel", "backend component"),
        "guzzlehttp/guzzle": ("Guzzle", "HTTP client"),
        "league/commonmark": ("CommonMark", "library"),
        "phpoffice/phpspreadsheet": ("PhpSpreadsheet", "library"),
        "nesbot/carbon": ("Carbon", "library"),
    },
    "npm": {
        "next": ("Next.js", "frontend framework"),
        "react": ("React", "frontend library"),
        "react-dom": ("React DOM", "frontend library"),
        "react-server-dom-webpack": ("React Server Components", "RSC runtime"),
        "react-server-dom-parcel": ("React Server Components", "RSC runtime"),
        "react-server-dom-turbopack": ("React Server Components", "RSC runtime"),
        "vue": ("Vue", "frontend framework"),
        "nuxt": ("Nuxt", "frontend framework"),
        "@angular/core": ("Angular", "frontend framework"),
        "svelte": ("Svelte", "frontend framework"),
        "@sveltejs/kit": ("SvelteKit", "frontend framework"),
        "astro": ("Astro", "frontend framework"),
        "vite": ("Vite", "build tool"),
        "react-scripts": ("Create React App", "build tool"),
        "webpack": ("webpack", "build tool"),
        "typescript": ("TypeScript", "language tool"),
    },
}

PACKAGE_MANAGER_FORMATS = {
    "composer.json": "Composer (PHP)",
    "composer.lock": "Composer (PHP)",
    "package.json": "npm (Node.js)",
    "package-lock.json": "npm (Node.js)",
    "npm-shrinkwrap.json": "npm (Node.js)",
    "yarn.lock": "Yarn (Node.js)",
    "pnpm-lock.yaml": "pnpm (Node.js)",
    "requirements.txt": "pip (Python)",
    "constraints.txt": "pip (Python)",
    "poetry.lock": "Poetry (Python)",
    "Pipfile.lock": "Pipenv (Python)",
    "go.mod": "Go modules",
    "Cargo.lock": "Cargo (Rust)",
    "Gemfile.lock": "Bundler (Ruby)",
    "pom.xml": "Maven (Java)",
    "gradle.lockfile": "Gradle (Java)",
    "packages.lock.json": "NuGet (.NET)",
    "Dockerfile": "Docker",
}


def stack_records(inventory: Inventory, root: Path) -> dict[str, Any]:
    """Offline technology map: frameworks, rendering mode, containers and
    package managers. It lists what the manifests name; it does not query an
    advisory and does not turn a package into a finding."""
    technologies: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for package in inventory.packages:
        name_role = STACK_TECHNOLOGIES.get(package.ecosystem, {}).get(package.name.lower())
        if name_role is None:
            continue
        identity = (package.ecosystem, package.name.lower(), package.version)
        if identity in seen:
            continue
        seen.add(identity)
        technologies.append({
            "technology": name_role[0],
            "package": package.name,
            "version": package.version,
            "role": name_role[1],
            "ecosystem": package.ecosystem,
            "scope": package.scope,
            "source": _display(Path(package.source), root),
            "line": package.line,
        })

    npm = {p.name.lower() for p in inventory.packages if p.ecosystem == "npm"}
    rsc = sorted(n for n in npm if n.startswith("react-server-dom-"))
    if rsc:
        rendering = {
            "mode": "rsc",
            "packages": rsc,
            "detail": ("React Server Components runtime in the dependency graph: "
                       "RSC advisories apply to these packages; query them."),
        }
    elif "next" in npm:
        rendering = {
            "mode": "next",
            "packages": ["next"],
            "detail": ("Next.js is present. RSC depends on the router and the React "
                       "version; verify the app router and react-server-dom-* before "
                       "treating an RSC advisory as applicable."),
        }
    elif "react" in npm or "react-dom" in npm:
        rendering = {
            "mode": "client",
            "packages": sorted(n for n in npm if n in {"react", "react-dom"}),
            "detail": ("React in a client bundle: no react-server-dom-* package in the "
                       "graph, so RSC advisories are not applicable to this dependency "
                       "set. Confirm there is no server rendering layer outside the manifests."),
        }
    else:
        rendering = {"mode": "none", "packages": [],
                     "detail": "No React/Next.js signal in the manifests."}

    package_managers = sorted({
        PACKAGE_MANAGER_FORMATS[m.fmt]
        for m in inventory.manifests
        if m.fmt in PACKAGE_MANAGER_FORMATS
    })
    containers = [{
        "image": p.name,
        "tag": p.version,
        "source": _display(Path(p.source), root),
        "line": p.line,
        "pinned": p.pinned,
        "note": "tag pinned" if p.pinned else "floating tag (latest)",
    } for p in inventory.docker_images]

    not_assessed = [
        "advisories: this view does not query them; run --online --refresh on the same project",
        "the language runtime itself (PHP/Node/Java) is not a package in a manifest; use runtime_check.py or the container tag",
        "Docker image layers are not scanned by this view (pass --trivy to a full run)",
    ]
    if inventory.unresolved_manifests:
        names = sorted({Path(m).name for m in inventory.unresolved_manifests})
        not_assessed.append("manifests with no parser: " + ", ".join(names)
                            + " (their technologies stay out of this map)")
    if inventory.unpinned:
        not_assessed.append(f"{len(inventory.unpinned)} declared range(s) without a resolved "
                            "version: the range is shown, not an installed version")

    return {
        "project": root.name,
        "root": str(root),
        "offline": True,
        "technologies": technologies,
        "rendering": rendering,
        "package_managers": package_managers,
        "containers": containers,
        "not_assessed": not_assessed,
        "counts": {
            "technologies": len(technologies),
            "containers": len(containers),
            "package_managers": len(package_managers),
            "unparsed_manifests": len(inventory.unresolved_manifests),
        },
        "next": "deps_audit.py . --online --refresh  (query the advisories for every technology above)",
    }


def render_stack_markdown(stack: dict[str, Any]) -> str:
    lines = [f"# Stack inventory — {stack['project']}", "",
             "**Offline, read-only.** Lists the technologies the manifests name; it "
             "does not query advisories. Run `deps_audit.py . --online --refresh` to "
             "query them.", "",
             "## Technologies", "",
             "| Technology | Version | Role | Ecosystem | Scope | Source |",
             "|---|---|---|---|---|---|"]
    if stack["technologies"]:
        for item in stack["technologies"]:
            lines.append(f"| {item['technology']} | {item['version']} | {item['role']} | "
                         f"{item['ecosystem']} | {item['scope']} | `{item['source']}:{item['line']}` |")
    else:
        lines.append("| — | — | — | — | — | no mapped framework in the manifests |")
    rendering = stack["rendering"]
    lines += ["", "## Frontend rendering", "", f"**{rendering['mode']}** — {rendering['detail']}"]
    if rendering["packages"]:
        lines.append("")
        lines.append("Packages: " + ", ".join(f"`{p}`" for p in rendering["packages"]))
    lines += ["", "## Package managers", ""]
    managers = [f"- {m}" for m in stack["package_managers"]] or ["- none detected"]
    lines += managers
    lines += ["", "## Containers", ""]
    if stack["containers"]:
        lines += ["| Image | Tag | Pinned | Source |", "|---|---|---|---|"]
        for item in stack["containers"]:
            pinned = "yes" if item["pinned"] else f"no — {item['note']}"
            lines.append(f"| {item['image']} | {item['tag']} | {pinned} | "
                         f"`{item['source']}:{item['line']}` |")
    else:
        lines.append("- none detected")
    lines += ["", "## Not assessed", ""]
    lines += [f"- {note}" for note in stack["not_assessed"]]
    lines += ["", "## Next", "", f"`{stack['next']}`"]
    return "\n".join(lines)


def _unique_by_ecosystem(packages: list[Package]) -> dict[str, int]:
    """Unique dependency count per ecosystem, so entries vs unique can be reconciled."""
    counts: dict[str, int] = {}
    seen: set[tuple[str, str, str]] = set()
    for package in packages:
        identity = (package.ecosystem, package.name.lower(), package.version)
        if identity in seen:
            continue
        seen.add(identity)
        counts[package.ecosystem] = counts.get(package.ecosystem, 0) + 1
    return dict(sorted(counts.items()))


def build_result(*, inventory: Inventory, hits: list[Hit], sources: list[SourceMeta],
                 root: Path, paths: list[Path], limits: dict[str, Any],
                 now: datetime, host: str, scan_id: str, queried: int,
                 skipped_ecosystems: list[str], not_evaluated: list[str],
                  internet_exposed: bool, epss_threshold: float,
                  max_findings: int, online: bool, manifests_skipped_examples: int = 0,
                  manifests_skipped_tests: int = 0,
                  dependencies_dev_excluded: int = 0,
                  target_commit: str | None = None, trivy_path: str | None = None,
                  trivy_timeout: int = 180) -> dict[str, Any]:
    if trivy_path and inventory.docker_images:
        trivy_findings, scanned, notes = trivy_image_findings(
            inventory.docker_images, trivy_path, trivy_timeout)
        findings = inventory_findings(inventory, root, scanned)
        findings.extend(trivy_findings)
        not_evaluated.extend(notes)
    else:
        findings = inventory_findings(inventory, root)
    retrieved_at = next((s.retrieved_at for s in sources
                         if s.name.startswith("OSV") and s.retrieved_at), None)

    # One finding per fact: the same package+version+advisory coming from two manifests
    # (pom.xml and gradle.lockfile, for example) is the same risk, not two.
    unique: dict[tuple[str, str, str, str], Hit] = {}
    advisory_ids: dict[tuple[str, str, str, str], set[str]] = {}
    for hit in hits:
        key = (hit.package.ecosystem, hit.package.name.lower(),
               hit.package.version, hit.cve_id or hit.osv_id)
        advisory_ids.setdefault(key, set()).add(hit.osv_id)
        existing = unique.get(key)
        if existing is not None:
            if hit.package.source not in existing.manifests:
                existing.manifests.append(hit.package.source)
            existing.aliases = list(dict.fromkeys(existing.aliases + hit.aliases))
            existing.references = list(dict.fromkeys(existing.references + hit.references))[:5]
            if hit.fixed:
                a, b = _release_tuple(existing.fixed), _release_tuple(hit.fixed)
                if existing.fixed is None or (b is not None and (a is None or _release_cmp(b, a) > 0)):
                    existing.fixed = hit.fixed
            if (hit.cvss_score or 0) > (existing.cvss_score or 0):
                existing.cvss_score, existing.cvss_vector, existing.cvss_source = hit.cvss_score, hit.cvss_vector, hit.cvss_source
                existing.severity_label = hit.severity_label
            existing.kev = existing.kev or hit.kev
            if hit.epss is not None: existing.epss = max(existing.epss or 0, hit.epss)
            continue
        hit.manifests = [hit.package.source]
        unique[key] = hit
    hits = list(unique.values())
    advisory_ids = {key: sorted(ids) for key, ids in advisory_ids.items()}

    hits = sorted(hits, key=lambda h: (
        not h.kev,
        -(h.epss or 0.0),
        -(h.cvss_score or 0.0),
        h.package.name,
        h.osv_id,
    ))
    for hit in hits:
        finding = hit_finding(hit, internet_exposed=internet_exposed,
                              epss_threshold=epss_threshold, retrieved_at=retrieved_at)
        key = (hit.package.ecosystem, hit.package.name.lower(), hit.package.version,
               hit.cve_id or hit.osv_id)
        ids = advisory_ids[key]
        finding["observations"]["advisory_ids"] = ids
        finding["evidence"][0]["source"] = f"OSV {ids[0]}"
        finding["evidence"][0]["url"] = f"https://osv.dev/vulnerability/{ids[0]}"
        findings.append(finding)
    findings.sort(key=lambda f: (SEVERITY_RANK[f["severity"]],
                                 CONFIDENCE_RANK[f["confidence"]], f["title"]))
    all_total = len(findings)
    truncated = all_total > max_findings
    all_findings = list(findings)
    if truncated:
        findings = findings[:max_findings]
    for index, item in enumerate(findings, 1):
        item["id"] = f"F-{index:03d}"
    for item in findings:
        item.setdefault("origin", SCRIPT_ORIGIN)
        fc.apply_classification(item)

    counts = {level: 0 for level in ("critical", "high", "medium", "low")}
    for item in all_findings:
        counts[item["severity"]] += 1

    verdict = "stable" if not findings else "attention"

    coverage = {
        "manifests_found": len(inventory.manifests),
        "manifests_parsed": sum(1 for m in inventory.manifests if m.parsed),
        "manifests_failed": sum(1 for m in inventory.manifests if not m.parsed),
        "dependencies": len(inventory.packages),
        "dependencies_unique": len({(p.ecosystem, p.name.lower(), p.version)
                                    for p in inventory.packages}),
        "dependencies_unique_by_ecosystem": _unique_by_ecosystem(inventory.packages),
        "dependencies_unpinned": len(inventory.unpinned),
        "dependencies_resolved_by_workspace_lock": inventory.ranges_resolved_by_workspace_lock,
        "dependencies_dev_excluded": dependencies_dev_excluded,
        "manifests_skipped_examples": manifests_skipped_examples,
        "manifests_skipped_tests": manifests_skipped_tests,
        "docker_images": len(inventory.docker_images),
        "inventory": inventory_records(inventory),
        "queried": queried,
        "with_advisory": len({(h.package.name.lower(), h.package.version, h.cve_id or h.osv_id) for h in hits}),
        "skipped_ecosystems": sorted(set(skipped_ecosystems)),
        "sources": [
            {
                "name": s.name,
                "url": s.url,
                "retrieved_at": s.retrieved_at,
                "stale": s.stale,
                "cached": s.cached,
                "error": s.error,
            }
            for s in sources
        ],
        "not_evaluated": not_evaluated,
    }

    not_observed: list[str] = []
    osv_source = next((s for s in sources if s.name.startswith("OSV")), None)
    if hits:
        not_observed.append("no exploitation observed — this script does not read logs")
    elif not online:
        not_observed.append(
            "external sources not queried (--online not used); "
            "this report is inventory only"
        )
    elif osv_source is not None and osv_source.error:
        not_observed.append(
            "could not assert the absence of advisories: the OSV query failed"
        )
    else:
        not_observed.append(
            "no advisory returned by the sources queried; this does not prove the absence of a flaw"
        )
    stale_sources = [s.name for s in sources if s.stale]
    if stale_sources:
        not_observed.append(
            "possibly outdated data (stale cache): "
            + ", ".join(sorted(set(stale_sources)))
        )
    if truncated:
        not_observed.append(f"the list below shows {len(findings)} of {all_total} findings; the severity counts cover all {all_total}")
    if not inventory.packages:
        not_observed.append("empty inventory: CVE correlation was not run")

    return {
        "schema_version": SCHEMA_VERSION,
        "scan": {
            "id": scan_id,
            "tool": TOOL,
            "project": root.name,
            "target_commit": target_commit,
            "host": host,
            "started_at": iso(now),
            "finished_at": iso(now),
            "window": {"from": iso(now), "to": iso(now)},
            "sources": [str(p) for p in paths],
            "limits": limits,
        },
        "findings": findings,
        "summary": {
            "verdict": verdict,
            "counts": counts,
            "listing": {"total": all_total, "shown": len(findings), "truncated": truncated},
            "correlations": [],
            "not_observed": not_observed,
            "coverage": coverage,
        },
    }


def validate(result: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    version = result.get("schema_version")
    if version not in {"1.0", "1.1", "1.2", "1.3", "1.4"}:
        errors.append("unsupported schema_version")
    require_origin = version in {"1.2", "1.3", "1.4"}
    require_classification = version == "1.4"
    findings = result.get("findings", [])
    if not isinstance(findings, list):
        return ["findings is not a list"]
    for item in findings:
        category = str(item.get("category", ""))
        if not (category in SUPPLY_CHAIN_CATEGORIES or CVE_CATEGORY_RE.match(category)):
            errors.append(f"{item.get('id')}: category outside the list ({category})")
        if item.get("severity") not in SEVERITY_RANK:
            errors.append(f"{item.get('id')}: invalid severity")
        if item.get("confidence") not in CONFIDENCE_RANK:
            errors.append(f"{item.get('id')}: invalid confidence")
        if require_origin and item.get("origin") not in {"script", "inferred"}:
            errors.append(f"{item.get('id')}: missing or invalid origin (schema 1.2)")
        if require_classification:
            if item.get("finding_type") not in fc.FINDING_TYPES:
                errors.append(f"{item.get('id')}: missing or invalid finding_type (schema 1.4)")
            if item.get("validation_status") not in fc.VALIDATION_STATUSES:
                errors.append(f"{item.get('id')}: missing or invalid validation_status (schema 1.4)")
            if item.get("environment_scope") not in fc.ENVIRONMENT_SCOPES:
                errors.append(f"{item.get('id')}: missing or invalid environment_scope (schema 1.4)")
        if not item.get("evidence"):
            errors.append(f"{item.get('id')}: no evidence")
        for ev in item.get("evidence", []):
            if not ev.get("locator"):
                errors.append(f"{item.get('id')}: evidence without locator")
            if len(ev.get("excerpt", "")) > EXCERPT_MAX:
                errors.append(f"{item.get('id')}: excerpt above {EXCERPT_MAX}")
            if ev.get("source_type") in {"advisory", "api"}:
                if not ev.get("url"):
                    errors.append(f"{item.get('id')}: {ev.get('source_type')} without url")
                if not ev.get("retrieved_at"):
                    errors.append(f"{item.get('id')}: {ev.get('source_type')} without retrieved_at")
        rec = item.get("recommendation", {})
        if rec.get("action") not in ACTIONS:
            errors.append(f"{item.get('id')}: invalid action")
        if rec.get("action") not in NO_APPROVAL_ACTIONS and rec.get("requires_approval") is not True:
            errors.append(f"{item.get('id')}: action without requires_approval")
        if rec.get("action") not in NO_APPROVAL_ACTIONS and not rec.get("rollback"):
            errors.append(f"{item.get('id')}: action without rollback")
    counts = result.get("summary", {}).get("counts", {})
    listing = result.get("summary", {}).get("listing")
    if require_origin:
        script_findings = [item for item in findings if item.get("origin") == SCRIPT_ORIGIN]
        expected = listing.get("total") if isinstance(listing, dict) else len(script_findings)
        if sum(counts.values()) != expected:
            errors.append("counts do not match script-origin findings")
    elif sum(counts.values()) != len(findings):
        errors.append("counts do not match findings")
    coverage = result.get("summary", {}).get("coverage")
    if isinstance(coverage, dict):
        found = coverage.get("manifests_found")
        parsed = coverage.get("manifests_parsed")
        failed = coverage.get("manifests_failed")
        if None not in (found, parsed, failed) and parsed + failed != found:
            errors.append("coverage: manifests_parsed + manifests_failed != manifests_found")
    return errors


PURL_TYPE = {
    "packagist": "composer", "npm": "npm", "pypi": "pypi", "go": "golang",
    "crates": "cargo", "rubygems": "gem", "maven": "maven", "nuget": "nuget",
}


def purl_for(record: dict[str, Any]) -> str | None:
    ecosystem = record.get("ecosystem")
    name = str(record.get("name", ""))
    version = str(record.get("version", ""))
    purl_type = PURL_TYPE.get(ecosystem)
    if not purl_type or not name or not version:
        return None
    # Preserve purl namespace separators; quote each path segment separately.
    encoded_name = "/".join(urllib.parse.quote(part, safe=".-_~") for part in name.split("/"))
    if ecosystem == "maven" and ":" in name:
        group, artifact = name.split(":", 1)
        encoded_name = f"{urllib.parse.quote(group, safe='.-_~')}/{urllib.parse.quote(artifact, safe='.-_~')}"
    return f"pkg:{purl_type}/{encoded_name}@{urllib.parse.quote(version, safe='.+-~')}"


def make_sbom(report: dict[str, Any], fmt: str) -> dict[str, Any]:
    """Exports the resolved inventory without inventing hashes, licenses or relationships."""
    coverage = report.get("summary", {}).get("coverage", {})
    records = coverage.get("inventory")
    if not isinstance(records, list):
        raise ValueError("report does not contain summary.coverage.inventory")
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    created = report.get("scan", {}).get("finished_at") or iso(utcnow())

    if fmt == "cyclonedx":
        serial = uuid.uuid5(uuid.NAMESPACE_URL, f"urn:gaara:sbom:{digest}")
        components: list[dict[str, Any]] = []
        for record in records:
            component: dict[str, Any] = {
                "type": "container" if record.get("type") == "container" else "library",
                "name": record["name"],
                "version": record["version"],
                "scope": "excluded" if record.get("scope") == "dev" else "required",
                "properties": [
                    {"name": "gaara:ecosystem", "value": str(record.get("ecosystem", "unknown"))},
                    {"name": "gaara:pinned", "value": str(bool(record.get("pinned"))).lower()},
                    {"name": "gaara:source", "value": ", ".join(record.get("sources") or [])},
                ],
            }
            purl = purl_for(record)
            if purl:
                component["purl"] = purl
            components.append(component)
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{serial}",
            "version": 1,
            "metadata": {
                "timestamp": created,
                "tools": {"components": [{"type": "application", "name": "Gaara deps_audit",
                                            "version": GAARA_VERSION}]},
                "component": {"type": "application", "name": "Project dependency inventory"},
            },
            "components": components,
        }

    if fmt == "spdx":
        namespace = f"https://gaara.invalid/spdx/{digest}"
        packages: list[dict[str, Any]] = []
        relationships: list[dict[str, str]] = []
        for index, record in enumerate(records, 1):
            spdx_id = f"SPDXRef-Package-{index}"
            packages.append({
                "name": record["name"],
                "SPDXID": spdx_id,
                "versionInfo": record["version"],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "primaryPackagePurpose": "CONTAINER" if record.get("type") == "container" else "LIBRARY",
                "externalRefs": ([{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl_for(record),
                }] if purl_for(record) else []),
                "sourceInfo": ", ".join(record.get("sources") or []),
            })
            relationships.append({
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            })
        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "Gaara project dependency inventory",
            "documentNamespace": namespace,
            "creationInfo": {
                "creators": [f"Tool: Gaara-deps_audit-{GAARA_VERSION}"],
                "created": created,
            },
            "packages": packages,
            "relationships": relationships,
        }
    raise ValueError(f"unknown SBOM format: {fmt}")


def sarif_report(report: dict[str, Any]) -> dict[str, Any]:
    """Converts findings to SARIF 2.1.0; keeps messages free of executable text."""
    findings = report.get("findings") or []
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = str(finding.get("category") or "gaara/finding")
        rules_by_id.setdefault(rule_id, {
            "id": rule_id,
            "shortDescription": {"text": clean_text(str(finding.get("title", rule_id)), 120)},
            "help": {"text": clean_text(str(finding.get("impact", "")), 500)},
            "properties": {"tags": list(finding.get("frameworks") or [])},
        })
        severity = finding.get("severity", "low")
        level = "error" if severity in {"critical", "high"} else "warning" if severity == "medium" else "note"
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": clean_text(str(finding.get("title", rule_id)), 500)},
            "properties": {
                "gaara:id": finding.get("id"),
                "gaara:severity": severity,
                "gaara:confidence": finding.get("confidence"),
                "gaara:recommendation": finding.get("recommendation", {}),
            },
        }
        locations: list[dict[str, Any]] = []
        for evidence in finding.get("evidence") or []:
            source_type = evidence.get("source_type")
            source = str(evidence.get("source") or "")
            if source_type not in {"code", "log"} or not source or source.startswith("/"):
                continue
            location: dict[str, Any] = {
                "physicalLocation": {"artifactLocation": {"uri": source}},
                "message": {"text": clean_text(str(evidence.get("excerpt", "")), 500)},
            }
            match = re.search(r"(?:^|:)(\d+)(?:-\d+)?$", str(evidence.get("locator", "")))
            if match:
                location["physicalLocation"]["region"] = {"startLine": int(match.group(1))}
            locations.append(location)
        if locations:
            result["locations"] = locations
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Gaara deps_audit",
                "version": GAARA_VERSION,
                "informationUri": "https://github.com/matheFontenele/gaara-skill",
                "rules": list(rules_by_id.values()),
            }},
            "results": results,
            "properties": {"gaara:coverage": report.get("summary", {}).get("coverage", {})},
        }],
    }


def _component_key(item: dict[str, Any]) -> tuple[str, str, str]:
    return (str(item.get("ecosystem", "")).lower(),
            str(item.get("name", "")).lower(), str(item.get("version", "")))


def _finding_key(item: dict[str, Any]) -> tuple[str, str, str]:
    observations = item.get("observations") or {}
    return (str(item.get("category", "")), str(observations.get("package", "")).lower(),
            str(observations.get("installed", "")))


def _coverage_signature(coverage: dict[str, Any]) -> dict[str, Any]:
    """Ignores timestamps/cache-hit so it compares coverage, not the instant."""
    sources = []
    for source in coverage.get("sources") or []:
        sources.append({
            "name": source.get("name"),
            "available": not bool(source.get("error")),
            "stale": bool(source.get("stale")),
        })
    return {
        key: coverage.get(key) for key in (
            "manifests_found", "manifests_parsed", "manifests_failed",
            "dependencies", "dependencies_unpinned", "docker_images", "queried",
            "skipped_ecosystems", "not_evaluated",
        )
    } | {"sources": sorted(sources, key=lambda s: str(s["name"]))}


def compare_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compares inventory and advisories by stable identity, not F-xxx IDs."""
    old_coverage = before.get("summary", {}).get("coverage", {})
    new_coverage = after.get("summary", {}).get("coverage", {})
    old_inventory = old_coverage.get("inventory")
    new_inventory = new_coverage.get("inventory")
    if not isinstance(old_inventory, list) or not isinstance(new_inventory, list):
        raise ValueError("both reports must contain summary.coverage.inventory")

    old_components = {_component_key(x): x for x in old_inventory}
    new_components = {_component_key(x): x for x in new_inventory}
    old_keys, new_keys = set(old_components), set(new_components)
    added_keys, removed_keys = set(new_keys - old_keys), set(old_keys - new_keys)
    old_by_name: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    new_by_name: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    for key in removed_keys:
        old_by_name.setdefault(key[:2], []).append(key)
    for key in added_keys:
        new_by_name.setdefault(key[:2], []).append(key)
    updated: list[dict[str, Any]] = []
    for identity in sorted(set(old_by_name) & set(new_by_name)):
        old_versions = old_by_name[identity]
        new_versions = new_by_name[identity]
        if len(old_versions) == len(new_versions) == 1:
            old_key, new_key = old_versions[0], new_versions[0]
            updated.append({"before": old_components[old_key], "after": new_components[new_key]})
            removed_keys.remove(old_key)
            added_keys.remove(new_key)
    added = [new_components[k] for k in sorted(added_keys)]
    removed = [old_components[k] for k in sorted(removed_keys)]
    old_findings = {_finding_key(x): x for x in before.get("findings", [])
                    if str(x.get("category", "")).startswith("cve/")
                    or x.get("category") == "supply-chain/known-vulnerability"}
    new_findings = {_finding_key(x): x for x in after.get("findings", [])
                    if str(x.get("category", "")).startswith("cve/")
                    or x.get("category") == "supply-chain/known-vulnerability"}
    old_f, new_f = set(old_findings), set(new_findings)
    return {
        "comparison_version": "1.0",
        "before": {"scan_id": before.get("scan", {}).get("id"),
                   "finished_at": before.get("scan", {}).get("finished_at")},
        "after": {"scan_id": after.get("scan", {}).get("id"),
                  "finished_at": after.get("scan", {}).get("finished_at")},
        "components": {"added": added, "removed": removed, "updated": updated,
                       "unchanged": len(old_keys & new_keys)},
        "vulnerabilities": {
            "new": [new_findings[k] for k in sorted(new_f - old_f)],
            "resolved": [old_findings[k] for k in sorted(old_f - new_f)],
            "persistent": len(old_f & new_f),
        },
        "coverage_changed": _coverage_signature(old_coverage) != _coverage_signature(new_coverage),
        "limitations": [
            "comparison based on the inventory and the sources of each report; different coverage may explain changes",
            "without summary.coverage.inventory there is no component comparison",
        ],
    }


def render_comparison_markdown(delta: dict[str, Any]) -> str:
    lines = ["# Assessment comparison", "",
             f"**Before:** {delta['before'].get('scan_id') or 'no ID'} ({delta['before'].get('finished_at') or 'no date'})",
             f"**After:** {delta['after'].get('scan_id') or 'no ID'} ({delta['after'].get('finished_at') or 'no date'})",
             "", "## Components", "",
             f"- Added: {len(delta['components']['added'])}",
             f"- Updated: {len(delta['components']['updated'])}",
             f"- Removed: {len(delta['components']['removed'])}",
             f"- Unchanged: {delta['components']['unchanged']}", "",
             "## Vulnerabilities", "",
             f"- New: {len(delta['vulnerabilities']['new'])}",
             f"- Resolved: {len(delta['vulnerabilities']['resolved'])}",
             f"- Persistent: {delta['vulnerabilities']['persistent']}", ""]
    for heading, key in (("New", "new"), ("Resolved", "resolved")):
        lines += [f"### {heading}", ""]
        items = delta["vulnerabilities"][key]
        if not items:
            lines.append("None.")
        else:
            lines.extend(f"- {item.get('severity', '?')}: {item.get('title', item.get('category', '?'))}"
                         for item in items)
        lines.append("")
    lines += ["### Updated components", ""]
    updates = delta["components"].get("updated", [])
    if updates:
        lines.extend(
            f"- {item['before']['ecosystem']} {item['before']['name']}: "
            f"{item['before']['version']} → {item['after']['version']}"
            for item in updates
        )
    else:
        lines.append("None.")
    lines.append("")
    lines += ["## Caveats", ""] + [f"- {item}" for item in delta["limitations"]]
    if delta["coverage_changed"]:
        lines.append("- Coverage changed between runs; review sources, manifests and items not assessed.")
    return "\n".join(lines) + "\n"


def render_markdown(result: dict[str, Any]) -> str:
    scan = result["scan"]
    summary = result["summary"]
    coverage = summary.get("coverage", {})
    lines = [
        f"# Dependency assessment — {scan.get('project') or scan['host']}",
        "",
        f"**Project:** {scan.get('project') or 'not provided'}",
        f"**Analysis host:** {scan['host']}",
        *([f"**Commit:** {scan['target_commit']}"] if scan.get('target_commit') else []),
        f"**Verdict:** {summary['verdict']}",
        f"**Findings:** " + " · ".join(
            f"{SEVERITY_LABEL[k].lower()} {v}" for k, v in summary["counts"].items()) +
            (f" (showing {summary['listing']['shown']} of {summary['listing']['total']}; counts cover all)" if summary.get("listing", {}).get("truncated") else ""),
        "",
        "## Coverage",
        "",
        "| Item | Value |",
        "|---|---|",
        f"| Manifests found | {coverage.get('manifests_found', 0)} |",
        f"| Manifests parsed | {coverage.get('manifests_parsed', 0)} |",
        f"| Manifests failed | {coverage.get('manifests_failed', 0)} |",
        f"| Dependencies identified | {coverage.get('dependencies', 0)} |",
        f"| Dependencies unique (ecosystem + name + version) | {coverage.get('dependencies_unique', coverage.get('dependencies', 0))} |",
        f"| Without a resolved version | {coverage.get('dependencies_unpinned', 0)} |",
        *([f"| Ranges resolved by a workspace lockfile | "
           f"{coverage['dependencies_resolved_by_workspace_lock']} |"]
          if coverage.get("dependencies_resolved_by_workspace_lock") else []),
        f"| Queried at the sources | {coverage.get('queried', 0)} |",
        f"| Dependency entries with an advisory | {coverage.get('with_advisory', 0)} |",
        *([f"| Dev-scope packages not evaluated (--include-dev) | "
           f"{coverage['dependencies_dev_excluded']} |"]
          if coverage.get("dependencies_dev_excluded") else []),
        "",
        "**Sources queried:**",
        "",
    ]
    for source in coverage.get("sources") or []:
        state = "cache" if source.get("cached") else "query"
        if source.get("stale"):
            state += ", stale"
        if source.get("error"):
            state += f", error: {source['error']}"
        lines.append(f"- {source.get('name')} — {source.get('retrieved_at') or 'no date'} ({state})")
    if not coverage.get("sources"):
        lines.append("- none: offline inventory")

    lines += ["", "## Findings", ""]
    if not result["findings"]:
        lines += ["No known vulnerability in the sources queried.", ""]
    for item in result["findings"]:
        lines += [
            f"### [{SEVERITY_LABEL[item['severity']]}] {item['title']} ({item['id']})",
            "",
            f"- **Category:** `{item['category']}`"
            + (f" · {', '.join(item.get('frameworks', []))}" if item.get("frameworks") else ""),
            f"- **Confidence:** {item['confidence']}",
            "- **Evidence:**",
        ]
        for ev in item["evidence"]:
            suffix = f" — {ev['url']}" if ev.get("url") else ""
            lines.append(f"  - `{ev['source']}` {ev['locator']}: `{ev['excerpt']}`{suffix}")
        lines.append(f"- **Impact:** {item['impact']}")
        rec = item["recommendation"]
        lines.append(f"- **Recommendation:** {rec['action']}"
                     + (f" — `{rec['command']}`" if rec.get("command") else ""))
        if rec.get("rollback"):
            lines.append(f"- **Rollback:** {rec['rollback']}")
        rationale = item.get("observations", {}).get("severity_rationale")
        if rationale:
            lines.append(f"- **Severity:** {'; '.join(rationale)}")
        if item.get("false_positive_notes"):
            lines.append(f"- **False positive:** {item['false_positive_notes']}")
        for note in item.get("not_observed", []):
            lines.append(f"- **Not observed:** {note}")
        lines.append("")

    lines += ["## Not assessed", ""]
    for note in coverage.get("not_evaluated") or ["nothing declared"]:
        lines.append(f"- {note}")
    if summary.get("not_observed"):
        lines += ["", "## Not observed", ""] + [f"- {n}" for n in summary["not_observed"]]
    lines += [
        "",
        "> A known vulnerability is not a compromise. Exploitation requires "
        "correlation with logs (`log_triage.py`) and host (`harden_check.py`).",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- CLI


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="deps_audit.py",
        description="Dependency inventory and correlation with known vulnerabilities.",
        epilog="Read-only. No update command is executed.",
    )
    parser.add_argument("paths", nargs="*", default=["."],
                        help="project directories or files (default: .)")
    parser.add_argument("--inventory", action="store_true",
                        help="offline inventory only (default when --online is not used)")
    parser.add_argument("--stack", action="store_true",
                        help="offline technology inventory: frameworks, rendering mode, containers, package managers")
    parser.add_argument("--online", action="store_true",
                        help="query OSV, KEV, EPSS and NVD")
    parser.add_argument("--trivy", nargs="?", const="trivy", default=None, metavar="PATH",
                        help="run a Trivy image scan for each Docker image (path or name; optional external tool; may pull the image)")
    parser.add_argument("--trivy-timeout", type=int, default=180,
                        help="seconds per image (default: 180)")
    parser.add_argument("--offline", action="store_true",
                        help="with --online, use only the local cache")
    parser.add_argument("--nvd", choices=("auto", "on", "off"), default="auto",
                        help="NVD enrichment (auto: only CVEs without CVSS, with a limit)")
    parser.add_argument("--max-nvd", type=int, default=MAX_NVD_DEFAULT,
                        help=f"maximum NVD lookups per run (default: {MAX_NVD_DEFAULT})")
    parser.add_argument("--nvd-api-key", default=os.environ.get("NVD_API_KEY"),
                        help="NVD key (default: the NVD_API_KEY variable)")
    parser.add_argument("--epss-threshold", type=float, default=EPSS_THRESHOLD_DEFAULT,
                        help=f"EPSS that escalates severity with --internet-exposed (default: {EPSS_THRESHOLD_DEFAULT})")
    parser.add_argument("--internet-exposed", action="store_true",
                        help="the project is exposed to the internet (enables EPSS escalation)")
    parser.add_argument("--os-packages", action="store_true",
                        help="include distribution packages (dpkg/rpm), read-only")
    parser.add_argument("--include-dev", action="store_true",
                        help="include development dependencies")
    parser.add_argument("--include-examples", action="store_true", help="include example and sample directories")
    parser.add_argument("--include-tests", action="store_true", help="include test directories")
    parser.add_argument("--max-findings", type=int, default=MAX_FINDINGS_DEFAULT,
                        help=f"CVE finding cap (default: {MAX_FINDINGS_DEFAULT})")
    parser.add_argument("--max-files", type=int, default=MAX_FILES,
                        help=f"cap of manifests visited (default: {MAX_FILES})")
    parser.add_argument("--exclude", action="append", default=[],
                        help="extra directory to ignore (repeatable)")
    parser.add_argument("--since", default=None,
                        help="consider only advisories published in the last N (e.g. 30d)")
    parser.add_argument("--cache-dir", default=None,
                        help="cache directory (default: ~/.cache/gaara)")
    parser.add_argument("--refresh", action="store_true", help="ignore the cache and re-query")
    parser.add_argument("--output", default=None, help="output file (default: stdout)")
    parser.add_argument("--format", choices=("json", "md", "cyclonedx", "spdx", "sarif"),
                        default="json", help="report or SBOM format")
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE.json", "AFTER.json"),
                        help="compares two deps_audit JSON reports")
    parser.add_argument("--list-parsers", action="store_true", help="list supported formats")
    return parser.parse_args(argv)


def parse_since(value: str | None, now: datetime) -> datetime | None:
    if not value:
        return None
    match = re.fullmatch(r"(\d+)([dwmy])", value.strip())
    if not match:
        raise SystemExit("--since accepts N followed by d or w (e.g. 30d)")
    amount, unit = int(match.group(1)), match.group(2)
    days = {"d": amount, "w": amount * 7, "m": amount * 30, "y": amount * 365}[unit]
    return now - timedelta(days=days)


def list_parsers() -> str:
    lines = ["| File | Format | Ecosystem |", "|---|---|---|"]
    ecosystem_of = {
        "composer": "Packagist", "package": "npm", "npm": "npm", "yarn": "npm",
        "pnpm": "npm", "requirements": "PyPI", "constraints": "PyPI",
        "poetry": "PyPI", "Pipfile": "PyPI", "go": "Go", "Cargo": "crates.io",
        "Gemfile": "RubyGems", "gradle": "Maven", "pom": "Maven",
        "packages.lock": "NuGet", "Dockerfile": "image (not assessed)",
    }
    for name, (fmt, _parser) in sorted(PARSERS.items()):
        prefix = name.split(".")[0].split("-")[0]
        lines.append(f"| `{name}` | `{fmt}` | {ecosystem_of.get(prefix, '?')} |")
    lines += ["", "Formats not listed enter as `supply-chain/inventory-gap`."]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.list_parsers:
        print(list_parsers())
        return 0
    if args.compare:
        if args.format not in {"json", "md"}:
            print("--compare accepts only --format json or md", file=sys.stderr)
            return 2
        try:
            before = json.loads(Path(args.compare[0]).read_text(encoding="utf-8"))
            after = json.loads(Path(args.compare[1]).read_text(encoding="utf-8"))
            delta = compare_reports(before, after)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"could not compare reports: {exc}", file=sys.stderr)
            return 2
        output = (render_comparison_markdown(delta) if args.format == "md"
                  else json.dumps(delta, ensure_ascii=False, indent=2))
        if args.output:
            Path(args.output).write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
        return 0
    if args.inventory:
        args.online = False
    if args.stack:
        args.online = False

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

    explicit = [Path(p).resolve() for p in args.paths if Path(p).is_file()]
    skipped_examples = skipped_tests = 0
    if explicit:
        files = explicit
    else:
        files, skipped_examples, skipped_tests = discover(root, args.exclude, args.max_files,
                                                           args.include_examples, args.include_tests)

    inventory = build_inventory(root, files)

    if args.stack:
        if args.format not in {"json", "md"}:
            print("--stack accepts only --format json or md", file=sys.stderr)
            return 2
        stack = stack_records(inventory, root)
        output = (render_stack_markdown(stack) if args.format == "md"
                  else json.dumps(stack, ensure_ascii=False, indent=2))
        if args.output:
            Path(args.output).write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
        return 0

    # The dev filter changes the dependency count, and the count changes the
    # finding count. A run that drops scope without saying so produces a report
    # nobody can compare with the previous one, so the number is kept.
    dev_excluded = 0
    if not args.include_dev:
        dev_scope = [p for p in inventory.packages if p.scope == "dev"]
        dev_excluded = len(dev_scope)
        inventory.packages = [p for p in inventory.packages if p.scope != "dev"]

    if args.os_packages:
        for package in os_packages():
            inventory.add(package)

    sources: list[SourceMeta] = []
    not_evaluated: list[str] = [
        "OWASP A01 (access control) and A06 (design): require route-by-route human review",
        "source code outside PHP: no static analyzer in this version",
        "business logic, authorization rules and secrets outside manifests",
        "zero-days and flaws not yet published in OSV/NVD",
        # The interpreter runs the application and appears in no manifest. OSV
        # carries no Packagist entry for `php`, so a manifest scan cannot see
        # a PHP advisory however fresh it is — say it instead of implying
        # coverage the inventory does not have.
        "the language runtime itself (PHP interpreter): not a package in any manifest, "
        "and OSV has no Packagist entry for php — use runtime_check.py --cve",
    ]
    not_evaluated.extend(note for note in inventory.notes if note not in not_evaluated)
    if skipped_examples:
        not_evaluated.append(
            f"{skipped_examples} manifests in example and sample directories were not read "
            "(--include-examples to include them); their dependencies were not inventoried"
        )
    if skipped_tests:
        not_evaluated.append(
            f"{skipped_tests} manifests in test directories were not read "
            "(--include-tests to include them); their dependencies were not inventoried"
        )
    if dev_excluded:
        not_evaluated.append(
            f"{dev_excluded} dev-scope package(s) were inventoried and left out of the "
            "evaluation (--include-dev includes them); they were not queried"
        )
    if inventory.docker_images:
        not_evaluated.append(
            "Docker image layers: Trivy scan requested; see the coverage notes for the images actually scanned. Packages outside the scanned layers may be missed"
            if args.trivy else
            "Docker image layers: no scanner run (pass --trivy to run one); the image operating system was not assessed")
    if inventory.unresolved_manifests:
        counts: dict[str, int] = {}
        for manifest in inventory.unresolved_manifests:
            name = Path(manifest).name
            counts[name] = counts.get(name, 0) + 1
        listing = ", ".join(f"{name} ({count})" for name, count in sorted(counts.items()))
        not_evaluated.append(f"manifests found but not read in this version: {listing} — their dependencies were not inventoried")
    lock_names = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
    locked_dirs = {Path(m.path).parent for m in inventory.manifests
                   if m.fmt in lock_names and m.parsed}
    package_json_dirs = {Path(m.path).parent for m in inventory.manifests
                         if m.fmt == "package.json" and m.parsed and m.packages
                         and Path(m.path).parent not in locked_dirs}
    missing = [(directory, sum(1 for p in inventory.unpinned if Path(p.source).parent == directory and Path(p.source).name == "package.json")) for directory in sorted(package_json_dirs)]
    missing = [(directory, count) for directory, count in missing if count]
    total = sum(count for _, count in missing)
    if total:
        first = ", ".join(str(directory) for directory, _ in missing[:3])
        not_evaluated.append(
            f"no lockfile covers {total} declared range(s) in {len(missing)} package.json file(s), "
            "so no installed version was available for them and no CVE correlation was performed "
            f"(closest to the root: {first}); generate and commit a lockfile"
        )
    if any(p.ecosystem == "rpm" for p in inventory.packages):
        not_evaluated.append("RPM packages: OSV coverage is weak; consult the distribution advisory")
    if any(p.ecosystem == "docker" for p in inventory.packages):
        not_evaluated.append("components inside Docker images")

    hits: list[Hit] = []
    queried = 0
    skipped: list[str] = []

    since = parse_since(args.since, now)
    if since is not None and not (args.online and inventory.packages):
        not_evaluated.append(
            f"advisory window not applied: --since {args.since} filters advisories from a "
            "query, and no advisory source was queried in this run"
        )

    if args.online and inventory.packages:
        cache_dir = Path(args.cache_dir or os.path.expanduser("~/.cache/gaara"))
        try:
            osv_results, osv_meta, index, detail_errors = osv_query(
                inventory.packages, cache_dir=cache_dir,
                offline=args.offline, refresh=args.refresh,
            )
            sources.append(osv_meta)
            not_evaluated.extend(detail_errors)
        except SourceError as exc:
            osv_results, index = [], []
            sources.append(SourceMeta(name="OSV.dev", url=OSV_BATCH_URL, error=str(exc)))
            not_evaluated.append(f"OSV unavailable: {exc}")

        for package in inventory.packages:
            if not osv_ecosystem(package) and package.ecosystem not in skipped:
                skipped.append(package.ecosystem)

        for position, result in enumerate(osv_results):
            if position >= len(index):
                break
            for vuln in result.get("vulns") or []:
                hits.append(parse_osv_vuln(vuln, index[position]))
        queried = min(len(osv_results), len(index))

        if since is not None:
            dropped = [h for h in hits if not _published_after(h, since)]
            hits = [h for h in hits if _published_after(h, since)]
            # A filter that removes findings makes the report look cleaner than
            # the project is. Say it, with the number left out, or the next
            # reader treats a delta as a clean bill of health.
            note = (f"advisory window: only advisories published since {since.date()} "
                    "are counted")
            if dropped:
                note += (f"; {len(dropped)} older advisory(ies) still affect the installed "
                         "versions and are outside the counts")
            not_evaluated.append(note)

        cve_ids = [h.cve_id for h in hits if h.cve_id]

        try:
            kev, kev_meta = kev_ids(cache_dir=cache_dir, offline=args.offline,
                                    refresh=args.refresh)
            sources.append(kev_meta)
            for hit in hits:
                if hit.cve_id and hit.cve_id in kev:
                    hit.kev = True
        except SourceError as exc:
            sources.append(SourceMeta(name="CISA KEV", url=KEV_URL, error=str(exc)))
            not_evaluated.append(f"KEV unavailable: active exploitation not verified ({exc})")

        if cve_ids:
            try:
                scores, epss_meta = epss_scores(cve_ids, cache_dir=cache_dir,
                                                offline=args.offline, refresh=args.refresh)
                sources.append(epss_meta)
                for hit in hits:
                    if hit.cve_id:
                        hit.epss = scores.get(hit.cve_id)
            except SourceError as exc:
                sources.append(SourceMeta(name="EPSS (FIRST)", url=EPSS_URL, error=str(exc)))
                not_evaluated.append(f"EPSS unavailable: prioritization not refined ({exc})")

        if args.nvd != "off":
            nvd_meta = _enrich_nvd(hits, args, cache_dir, not_evaluated)
            if nvd_meta.retrieved_at or nvd_meta.error:
                sources.append(nvd_meta)

    limits = {
        "bytes_read": sum(p.stat().st_size for p in files if p.is_file()),
        "truncated": len(files) >= args.max_files,
        "manifests_visited": len(files),
        "max_findings": args.max_findings,
        # The scope choices below change what is counted. Without them two
        # reports of the same tree look contradictory and neither says why.
        "include_dev": args.include_dev,
        "include_examples": args.include_examples,
        "include_tests": args.include_tests,
        "since": since.date().isoformat() if since is not None else None,
        "online": args.online,
    }

    result = build_result(
        inventory=inventory, hits=hits, sources=sources, root=root,
        paths=files, limits=limits, now=now, host=host, scan_id=scan_id,
        queried=queried, skipped_ecosystems=skipped,
        not_evaluated=not_evaluated, internet_exposed=args.internet_exposed,
        epss_threshold=args.epss_threshold, max_findings=args.max_findings,
        online=args.online,
        manifests_skipped_examples=skipped_examples, manifests_skipped_tests=skipped_tests,
        dependencies_dev_excluded=dev_excluded,
        target_commit=git_commit(root),
        trivy_path=args.trivy, trivy_timeout=args.trivy_timeout,
    )

    errors = validate(result)
    if errors:
        for message in errors:
            print(f"validation: {message}", file=sys.stderr)
        return 1

    if args.format in {"cyclonedx", "spdx"}:
        try:
            rendered = make_sbom(result, args.format)
        except ValueError as exc:
            print(f"could not generate the SBOM: {exc}", file=sys.stderr)
            return 1
        output = json.dumps(rendered, ensure_ascii=False, indent=2)
    elif args.format == "sarif":
        output = json.dumps(sarif_report(result), ensure_ascii=False, indent=2)
    elif args.format == "md":
        output = render_markdown(result)
    else:
        output = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    counts = result["summary"]["counts"]
    return 3 if counts["high"] or counts["critical"] else 0


def _published_after(hit: Hit, since: datetime) -> bool:
    if not hit.published:
        return True
    try:
        published = datetime.fromisoformat(hit.published.replace("Z", "+00:00"))
    except ValueError:
        return True
    return published >= since


def _enrich_nvd(hits: list[Hit], args: argparse.Namespace, cache_dir: Path,
                not_evaluated: list[str]) -> SourceMeta:
    candidates = [h for h in hits if h.cve_id and h.cvss_score is None]
    pending = len(candidates)
    if args.nvd == "auto":
        candidates = candidates[: max(0, args.max_nvd)]
    candidates = [h for h in candidates if h.cve_id]

    meta = SourceMeta(name="NVD", url=NVD_CVE_URL)
    seen: dict[str, tuple[float | None, str | None]] = {}
    delay = 0.7 if args.nvd_api_key else 6.0

    for index, hit in enumerate(candidates):
        assert hit.cve_id is not None
        if hit.cve_id in seen:
            score, vector = seen[hit.cve_id]
        else:
            try:
                data, source = nvd_lookup(hit.cve_id, cache_dir=cache_dir,
                                          offline=args.offline, refresh=args.refresh,
                                          api_key=args.nvd_api_key)
                meta.retrieved_at = source.retrieved_at
                meta.stale = meta.stale or source.stale
                if data is None:
                    score, vector = None, None
                else:
                    score, vector = nvd_metrics(data)
                seen[hit.cve_id] = (score, vector)
            except SourceError as exc:
                meta.error = str(exc)
                not_evaluated.append(f"NVD unavailable for {hit.cve_id}: {exc}")
                break
            if index < len(candidates) - 1:
                time.sleep(delay)
        if score is not None:
            hit.cvss_score = score
            hit.cvss_vector = vector
            hit.cvss_source = "NVD"
    if args.nvd == "auto" and pending > args.max_nvd:
        not_evaluated.append(
            f"NVD queried for at most {args.max_nvd} of {pending} CVE(s) without CVSS; "
            "the rest kept the severity from the OSV source"
        )
    return meta


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
