#!/usr/bin/env python3
"""Deterministic inventory and advisory checker for declared PHP runtimes."""
from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import log_triage as triage  # noqa: E402

SCHEMA_VERSION = triage.SCHEMA_VERSION
GAARA_VERSION = "3.15.0"
EXCERPT_MAX = triage.EXCERPT_MAX
SEVERITY_RANK = triage.SEVERITY_RANK
CONFIDENCE_RANK = triage.CONFIDENCE_RANK
NO_DECLARATION = "no declared PHP runtime version was found (Dockerfile, composer.json platform, .php-version, .tool-versions); the version loaded on the server was not queried"
NOT_ASSESSED = ["the PHP runtime actually loaded is not queried: run php -i / php-fpm -i on the host", "PHP extensions and their versions are not covered"]
SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__"}
VERSION = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?)$")
TRIPLE = re.compile(r"^v?\d+\.\d+\.\d+$")
IMAGE_VERSION = re.compile(r"^v?(\d+(?:\.\d+){0,2})(?:[-_].*)?$")
COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
SCAN_STATS: dict[str, Any] = {}
SCAN_IMAGES: list[dict[str, Any]] = []


def image_record(reference: str, source: str, line: int, locator: str) -> dict[str, Any]:
    """Describe an image reference without resolving it.

    A tag is not a digest and a digest does not reveal a PHP version. A floating
    tag such as `php:8-apache` yields the major series at most; `php:latest`
    yields no version at all, and that absence is the point.
    """
    reference = reference.strip().strip("'\"")
    name_tag, _, digest = reference.partition("@")
    digest = digest or None
    last = name_tag.rsplit("/", 1)[-1]
    tag = last.rsplit(":", 1)[1] if ":" in last else None
    version = None
    if tag:
        match = IMAGE_VERSION.match(tag)
        if match:
            version = match.group(1)
    pinned = bool(digest)
    return {
        "reference": reference,
        "tag": tag,
        "version": version,
        "version_basis": "tag" if version else None,
        "digest": digest,
        "source": source,
        "line": line,
        "locator": locator,
        "pinned": pinned,
        "pinned_by": "digest" if pinned else ("tag" if version else "floating"),
    }


def is_image_source(declaration: dict[str, Any]) -> bool:
    name = Path(str(declaration.get("source") or "")).name
    return name.startswith("Dockerfile") or name.endswith(".dockerfile") or name in COMPOSE_NAMES


def series_of(value: Any) -> tuple[int, ...] | None:
    """`8`, `8.2` and `8.2.3` compare by their common prefix, so `php:8-apache`
    does not contradict an observed 8.3, but does contradict an observed 7.4."""
    match = re.match(r"^v?(\d+(?:\.\d+){0,2})", str(value or ""))
    return tuple(map(int, match.group(1).split("."))) if match else None


def compatible(declared: tuple[int, ...] | None, observed: tuple[int, ...] | None) -> bool:
    if not declared or not observed:
        return True
    length = min(len(declared), len(observed))
    return declared[:length] == observed[:length]


def runtime_status(declared: list[dict[str, Any]], platform: list[dict[str, Any]],
                   images: list[dict[str, Any]], observed: dict[str, Any] | None) -> tuple[str, str | None]:
    """`verified` means consistent with a declaration, never host-confirmed by the tool."""
    if observed is not None:
        observed_version = series_of(observed.get("version"))
        if observed_version is None:
            return "unverified", "the observed PHP version is not parseable, so it cannot be compared"
        mismatches = []
        for item in declared:
            if item.get("pinned"):
                version = series_of(item.get("version"))
                if version and not compatible(version, observed_version):
                    mismatches.append(f"{item.get('version')} in {item.get('source')}:{item.get('line')}")
        for image in images:
            version = series_of(image.get("version"))
            if version and not compatible(version, observed_version):
                mismatches.append(f"{image.get('reference')} in {image.get('source')}:{image.get('line')}")
        if mismatches:
            return "unverified", ("the observed runtime differs from: " + ", ".join(mismatches))
        return "verified", None
    if not declared and not platform and not images:
        return "not_running", "no declared PHP runtime, image or observed runtime was found"
    return "unverified", "the runtime actually loaded was not observed; use --observed-php on the deployed host"


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def ver(value: Any) -> tuple[int, ...] | None:
    match = VERSION.fullmatch(str(value or "").strip())
    return tuple(map(int, match.group(1).split("."))) + (0,) * (3 - len(match.group(1).split("."))) if match else None


def scan(paths: list[str], max_files: int) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    SCAN_IMAGES.clear()

    def add(version: str, source: str, line: int, locator: str, scope: str, confidence: str) -> None:
        version = version.strip().lstrip("v")
        versions = re.split(r"[,\[\]]+", version) if scope == "ci" else [version]
        for version in versions:
            version = version.strip().strip("'\"")
            if not (ver(version) or (scope == "constraint" and version) or re.match(r"^\d+\.\d+\.\d*(?:RC|alpha|beta|dev|preview)", version, re.I)):
                continue
            found.append({"version": version, "source": source, "line": line, "locator": locator,
                          "scope": scope, "confidence": confidence, "pinned": bool(TRIPLE.fullmatch(version)), "unparsed": ver(version) is None})

    files: list[tuple[Path, Path]] = []
    truncated = False
    for root_name in paths:
        root = Path(root_name)
        if not root.exists():
            raise OSError(f"unreadable path: {root}")
        if root.is_file():
            files.append((root, root.parent))
        else:
            for cur, dirs, names in os.walk(root):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(names):
                    path = Path(cur) / name
                    try:
                        size = path.stat().st_size
                    except OSError:
                        # A dangling symlink (Laravel's public/storage before
                        # storage:link) or an unreadable entry cannot declare a
                        # version. Skipping it must not abort the whole scan.
                        continue
                    if size <= 2 * 1024 * 1024:
                        files.append((path, root))
                        if len(files) >= max_files:
                            truncated = True
                            break
                if len(files) >= max_files:
                    break
    visited = 0
    for path, root in files[:max_files]:
        name = path.name
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            visited += 1
            rel = str(path.relative_to(root)) if path != root else path.name
        except (OSError, ValueError):
            continue
        if name == "composer.json":
            try: data = json.loads(text)
            except ValueError: continue
            for key, scope, conf in (("require", "constraint", "low"),):
                block = data.get(key, {})
                if isinstance(block, dict) and isinstance(block.get("php"), str):
                    add(block["php"], rel, text[:text.find('"php"')].count("\n") + 1, "require.php", scope, conf)
            platform_data = data.get("config", {}).get("platform", {})
            if isinstance(platform_data, dict) and isinstance(platform_data.get("php"), str):
                # Composer platform.php is a resolution hint, not proof of the executed runtime.
                add(platform_data["php"], rel, max(1, text[:text.find('"php"', text.find('"platform"'))].count("\n") + 1), "config.platform.php", "deploy", "medium")
        elif name == "composer.lock":
            try: data = json.loads(text)
            except ValueError: continue
            value = data.get("platform-overrides", {}).get("php")
            if isinstance(value, str): add(value, rel, max(1, text.find('"platform-overrides"') and text[:text.find('"platform-overrides"')].count("\n")+1), "platform-overrides.php", "deploy", "high")
        elif name == ".php-version":
            for n, raw in enumerate(text.splitlines(), 1):
                value = raw.strip()
                if value and not value.startswith("#"):
                    add(value, rel, n, "first version line", "deploy", "high"); break
        elif name == ".tool-versions":
            for n, raw in enumerate(text.splitlines(), 1):
                m = re.match(r"^php\s+(\S+)", raw.strip())
                if m: add(m.group(1), rel, n, "php", "deploy", "high")
        elif (name.startswith("Dockerfile") or name.endswith(".dockerfile")):
            for n, raw in enumerate(text.splitlines(), 1):
                from_match = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+\S+)?\s*$", raw, re.I)
                if from_match:
                    reference = from_match.group(1)
                    image_name = reference.partition("@")[0].rsplit("/", 1)[-1].split(":")[0]
                    if image_name == "php":
                        SCAN_IMAGES.append(image_record(reference, rel, n, "FROM"))
                for pat, locator, conf in ((r"^\s*FROM\s+(?:--platform=\S+\s+)?php:(\d+\.\d+(?:\.\d+)?(?:RC\d+|alpha\d*|beta\d*)?)", "FROM", None), (r"^\s*ARG\s+PHP_VERSION[=\s]+v?(\d+\.\d+(?:\.\d+)?(?:RC\d+|alpha\d*|beta\d*)?)", "ARG PHP_VERSION", "medium")):
                    m = re.match(pat, raw, re.I)
                    if m:
                        c = conf or ("high" if len(m.group(1).split(".")) == 3 else "medium")
                        add(m.group(1), rel, n, locator, "deploy", c)
        elif name in COMPOSE_NAMES:
            for n, raw in enumerate(text.splitlines(), 1):
                image_match = re.search(r"^\s*image:\s*[\"']?(\S+?)[\"']?\s*(?:#.*)?$", raw)
                if image_match:
                    reference = image_match.group(1)
                    image_name = reference.partition("@")[0].rsplit("/", 1)[-1].split(":")[0]
                    if image_name == "php":
                        SCAN_IMAGES.append(image_record(reference, rel, n, "image"))
                m = re.search(r"image:\s*[\"']?php:(\d+\.\d+(?:\.\d+)?)", raw)
                if m: add(m.group(1), rel, n, "image", "deploy", "high" if len(m.group(1).split(".")) == 3 else "medium")
        elif ".github/workflows" in path.as_posix() and name.endswith((".yml", ".yaml")):
            for n, raw in enumerate(text.splitlines(), 1):
                m = re.search(r"php-version:\s*\[?([^\]\n]+)", raw)
                if m: add(m.group(1).strip().strip("'\""), rel, n, "php-version", "ci", "low")
    found.sort(key=lambda d: (0 if d["source"].startswith("Dockerfile") else 1, d["source"], d["line"], d["locator"], d["version"]))
    SCAN_STATS.update(files_visited=visited, truncated=truncated and len(files) >= max_files)
    return found


def request_json(url: str) -> tuple[Any, str]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "gaara-runtime-check"})
    with urllib.request.urlopen(req, timeout=20) as response:
        return json.loads(response.read().decode("utf-8")), now()


def cve_assess(record: dict[str, Any], declarations: list[dict[str, Any]], source: str, retrieved: str, eol_series: dict[str, dict[str, Any]] | None = None) -> tuple[dict[str, Any], dict[str, Any] | None]:
    meta = record.get("cveMetadata", {})
    cve = str(meta.get("cveId", "unknown"))
    cna = record.get("containers", {}).get("cna", {})
    affected = cna.get("affected", []) or []
    php = [a for a in affected if str(a.get("vendor", "")).lower() in {"php", "php group", "the php group"} or str(a.get("product", "")).lower() in {"php", "php group", "the php group"}]
    url = source if source.startswith("http") else f"https://cveawg.mitre.org/api/cve/{cve}"
    check = {"cve": cve, "verdict": "unknown", "reason": "", "url": url, "retrieved_at": retrieved, "declarations": declarations}
    if not php:
        check.update(verdict="not applicable", reason="the record names no PHP product"); return check, None
    ranges = []
    fixed: set[str] = set()
    for a in php:
        for v in a.get("versions", []) or []:
            if str(v.get("status", "")).lower() == "unaffected":
                continue
            if not (ver(v.get("version")) and ver(v.get("lessThan") or v.get("lessThanOrEqual"))):
                continue
            ranges.append(v)
            if v.get("lessThan") or v.get("lessThanOrEqual"):
                fixed.add(str(v.get("lessThan") or v.get("lessThanOrEqual")))
    described = " ".join(str(d.get("value", "")) for d in cna.get("descriptions", []) if d.get("lang", "en").startswith("en")) or "PHP advisory"
    described = " ".join(described.split())
    results = []
    verdict_declarations = [d for d in declarations if d["scope"] in {"deploy", "constraint"}]
    deploy = [d for d in verdict_declarations if d["scope"] == "deploy"]
    voters = deploy or [d for d in verdict_declarations if d["scope"] == "constraint"]
    for d in voters:
        value = d["version"]
        n = ver(value)
        if n is None:
            results.append(None); continue
        covered = False
        for r in ranges:
            start = ver(r.get("version"))
            end = ver(r.get("lessThan") or r.get("lessThanOrEqual"))
            if start and end and tuple(n[:2]) == tuple(start[:2]) and n >= start and (n < end if r.get("lessThan") else n <= end): covered = True
        if covered and not d["pinned"]:
            results.append(None)
            continue
        results.append(covered)
    if not ranges:
        check.update(verdict="unknown", reason="the record states no parseable affected range"); return check, None
    if not voters:
        check.update(verdict="unknown", reason="no deploy or constraint declaration is available"); return check, None
    if any(x is True for x in results): verdict, reason = "affected", "at least one deploy declaration is inside an affected range"
    elif any(x is None for x in results):
        unknown_version = next(d["version"] for d, x in zip(voters, results) if x is None)
        if any(d["version"] == unknown_version and d["scope"] == "constraint" for d in voters):
            reason = f"declared version range {unknown_version} spans unknown patch versions"
        elif any(d["version"] == unknown_version and not d["pinned"] for d in voters):
            reason = f"minor-only version {unknown_version} leaves the loaded patch level unknown; the loaded patch level decides applicability"
        else:
            reason = f"version {unknown_version} is unparseable or pre-release and cannot be compared"
        check.update(verdict="unknown", reason=reason); return check, None
    elif deploy: verdict, reason = "not affected", "none of the deploy declarations is inside an affected range"
    elif all(results): verdict, reason = "affected", "all declared constraint versions are inside an affected range"
    elif not any(results): verdict, reason = "not affected", "none of the declared constraint versions is inside an affected range"
    else: verdict, reason = "unknown", "the version range spans affected and fixed versions; the loaded patch level decides applicability"
    check.update(verdict=verdict, reason=reason)
    if verdict == "not affected":
        for declaration in voters:
            series = ".".join(declaration["version"].split(".")[:2])
            eol = (eol_series or {}).get(series)
            if eol:
                check["reason"] += f"; the series is end of life and receives no security fixes (last release {eol['version']}, {eol.get('date', '')})"
                break
    if verdict != "affected": return check, None
    metrics = cna.get("metrics", []) or []
    score = vector = cvss_version = None
    for metric in metrics:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            data = metric.get(key)
            if isinstance(data, dict) and isinstance(data.get("baseScore"), (int, float)):
                score, vector, cvss_version = float(data["baseScore"]), data.get("vectorString"), key
                break
        if score is not None: break
    severity = "critical" if score is None else ("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low")
    affected_declarations = [d for d, result in zip(voters, results) if result is True]
    dec = next((d for d in affected_declarations if d["pinned"]), affected_declarations[0])
    range_text = triage.excerpt(json.dumps(ranges, ensure_ascii=False))
    evidence = [{"source_type": "advisory", "source": source, "locator": "containers.cna.affected", "url": url or None, "retrieved_at": retrieved, "excerpt": range_text}, {"source_type": "code", "source": dec["source"], "locator": f"{dec['source']}:{dec['line']}", "excerpt": triage.excerpt(f"{dec['locator']}: {dec['version']}")}]
        # The fixed version is the one line the reader acts on. Put it first:
    # an excerpt limit must never be what hides the remediation.
    lead = ("Fixed in " + ", ".join(sorted(fixed)) + ". ") if fixed else ""
    finding = make_finding("cve/exposure", severity, "high" if dec["pinned"] else "medium", f"{cve}: declared PHP runtime is affected", triage.excerpt(lead + described), evidence, {"cve": cve, "cvss": score, "cvss_vector": vector, "cvss_version": cvss_version, "fixed": sorted(fixed), "date_published": meta.get("datePublished"), "affected_ranges": ranges})
    if score is None:
        finding["severity"] = "medium"; finding["confidence"] = "low"; finding["false_positive_notes"] = "No CVSS score exists in the record."
    return check, finding


def add_evidence(finding: dict[str, Any], item: dict[str, Any]) -> None:
    """Keeps one finding per claim, with every place that supports it."""
    if all(existing.get("locator") != item.get("locator") for existing in finding["evidence"]):
        finding["evidence"].append(item)


def make_finding(category: str, severity: str, confidence: str, title: str, impact: str, evidence: list[dict[str, Any]], observations: dict[str, Any]) -> dict[str, Any]:
    return {"id": "F-001", "origin": "script", "category": category, "severity": severity, "confidence": confidence, "title": title, "impact": impact, "evidence": evidence, "observations": observations, "recommendation": {"action": "patch", "target": "php", "requires_approval": True, "rollback": "reinstall the previous PHP package version"}}


def eol_finding(series: str, release: dict[str, Any], declarations: list[dict[str, Any]], api_evidence: dict[str, Any]) -> dict[str, Any]:
    evidence = [api_evidence]
    for declaration in declarations:
        evidence.append({"source_type": "code", "source": declaration["source"], "locator": f"{declaration['source']}:{declaration['line']}", "excerpt": triage.excerpt(f"{declaration['locator']}: {declaration['version']}")})
    finding = make_finding("legacy/eol-runtime", "high", "high" if all(d["pinned"] for d in declarations) else "medium", f"PHP {series} is end of life: the last release was {release['version']} on {release.get('date', '')}", "This series receives no security fixes since its last release. A CVE check returning not affected for one record does not mean the runtime is patched, because flaws in this series are not fixed at all. The fix is migration, not patching.", evidence, {"series": series, "last_release": release["version"], "last_release_date": release.get("date"), "supported_versions": [], "tags": release.get("tags", [])})
    finding["recommendation"] = {"action": "migrate", "target": "php", "requires_approval": True, "rollback": "Keep the current runtime until the migration is validated; revert the deploy if there is a regression."}
    return finding


def run(args: argparse.Namespace) -> dict[str, Any]:
    declarations = scan(args.paths, args.max_files)
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    patch_state: dict[Any, dict[str, Any]] = {}
    eol_by_series: dict[str, dict[str, Any]] = {}
    eol_findings: dict[str, dict[str, Any]] = {}
    unknown_support_series: set[str] = set()
    releases = json.loads(Path(args.releases_file).read_text()) if args.releases_file else None
    retrieval = now()
    checked_series: set[tuple[str, str]] = set()
    for series in sorted({".".join(d["version"].split(".")[:2]) for d in declarations if d["scope"] == "deploy"}):
        release_url = f"https://www.php.net/releases/index.php?json&version={series}"
        if args.online:
            try:
                release, retrieval = request_json(release_url)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    continue
                raise
        elif releases is not None:
            release = next((r for r in releases if str(r.get("version", "")).startswith(series + ".")), None)
            if release is None: continue
        else: continue
        latest = ver(release.get("version"))
        api_evidence = {"source_type": "api", "source": release_url if args.online else args.releases_file, "locator": "php.net release index", "url": release_url, "retrieved_at": retrieval, "excerpt": triage.excerpt(f"PHP {release['version']} released {release.get('date', '')}; tags: {', '.join(release.get('tags', []))}")}
        is_eol = release.get("museum") is True or ("supported_versions" in release and release.get("supported_versions") == [])
        if is_eol:
            eol_by_series[series] = release
            declarations_in_series = [d for d in declarations if d["scope"] == "deploy" and ".".join(d["version"].split(".")[:2]) == series]
            api_evidence["excerpt"] = triage.excerpt(f"PHP {series} last release {release['version']} on {release.get('date', '')}; no branch of this series is supported")
            finding = eol_finding(series, release, declarations_in_series, api_evidence)
            findings.append(finding)
            eol_findings[series] = finding
            checks.append({"series": series, "declared": declarations_in_series[0]["version"], "latest": release["version"], "verdict": f"end of life (last release {release['version']}, {release.get('date', '')})", "reason": "the PHP series is no longer supported", "url": release_url, "retrieved_at": retrieval, "release_date": release.get("date")})
        elif "supported_versions" not in release and args.releases_file:
            # A fixture without this field deliberately leaves support status unknown.
            unknown_support_series.add(series)
        for d in declarations:
            if d["scope"] != "deploy" or ".".join(d["version"].split(".")[:2]) != series: continue
            declared = ver(d["version"])
            if declared is None or latest is None: continue
            if is_eol:
                code_evidence = {"source_type": "code", "source": d["source"], "locator": f"{d['source']}:{d['line']}", "excerpt": triage.excerpt(f"{d['locator']}: {d['version']}")}
                add_evidence(eol_findings[series], code_evidence)
                continue
            code_evidence = {"source_type": "code", "source": d["source"], "locator": f"{d['source']}:{d['line']}", "excerpt": triage.excerpt(f"{d['locator']}: {d['version']}")}
            if not d["pinned"]:
                # One finding per series: two files declaring `php:8.4` are two
                # places to fix, not two findings.
                existing = patch_state.get(series)
                if existing is not None:
                    add_evidence(existing, code_evidence)
                    continue
                finding = make_finding("cve/patch-state", "low", "medium", f"PHP runtime version is unverified: the {series} series is declared without a patch level", "The repository records the PHP series but not the patch actually loaded; a CVE may or may not apply. This does not assert that an affected version is installed; it is an observability gap. Verify the runtime on the host with `php -v` and `php-fpm -i`.", [api_evidence, code_evidence], {"declared": d["version"], "latest": release["version"], "series": series, "release_date": release.get("date"), "tags": release.get("tags", []), "classification": "runtime_version_unverified", "runtime_verified": False, "declaration": d["locator"]})
                finding["recommendation"] = {"action": "investigate", "target": "php", "command": "php -v && php-fpm -i | grep -i 'PHP Version'", "requires_approval": False}
                finding["false_positive_notes"] = "config.platform.php is a Composer resolution hint and does not prove which runtime executes in production."
                patch_state[series] = finding
                findings.append(finding)
                checks.append({"series": series, "declared": d["version"], "latest": release["version"], "verdict": "runtime_version_unverified", "reason": "the declaration omits its patch level, so the runtime actually loaded cannot be compared with the latest release", "url": release_url, "retrieved_at": retrieval, "release_date": release.get("date")})
                continue
            if declared == latest:
                if (series, d["version"]) not in checked_series:
                    checked_series.add((series, d["version"]))
                    checks.append({"series": series, "declared": d["version"], "latest": release["version"], "verdict": "up to date", "reason": f"{d['version']} is latest", "declaration": d, "url": release_url, "retrieved_at": retrieval, "release_date": release.get("date")})
                continue
            if declared < latest:
                key = (series, d["version"])
                existing = patch_state.get(key)
                if existing is not None:
                    add_evidence(existing, code_evidence)
                    continue
                sev = "medium" if "security" in release.get("tags", []) else "low"
                finding = make_finding("cve/patch-state", sev, "high", f"PHP {d['version']} is behind the latest patch release ({release['version']})", "The declared patch level is behind the current one for this series; PHP patch releases bundle security fixes.", [api_evidence, code_evidence], {"declared": d["version"], "latest": release["version"], "series": series, "release_date": release.get("date"), "tags": release.get("tags", [])})
                patch_state[key] = finding
                findings.append(finding)
                checks.append({"series": series, "declared": d["version"], "latest": release["version"], "verdict": "behind latest patch", "reason": "the declared patch is behind the latest release", "url": release_url, "retrieved_at": retrieval, "release_date": release.get("date")})
    for cve in args.cve:
        url = f"https://cveawg.mitre.org/api/cve/{cve}"
        record, retrieval = request_json(url)
        check, finding = cve_assess(record, declarations, url, retrieval, eol_by_series); checks.append(check)
        if finding: findings.append(finding)
    if args.cve_file:
        records = json.loads(Path(args.cve_file).read_text(encoding="utf-8"))
        if not isinstance(records, list): raise ValueError("--cve-file must contain a JSON array")
        for record in records:
            check, finding = cve_assess(record, declarations, args.cve_file, retrieval, eol_by_series); checks.append(check)
            if finding: findings.append(finding)
    findings.sort(key=lambda f: (SEVERITY_RANK[f["severity"]], f["title"]))
    if not args.online and not args.releases_file:
        # Without the release index we do not know whether the series still
        # receives fixes, so "not affected" must not stand alone: it answers
        # one record, not the state of the runtime.
        for c in checks:
            if c.get("verdict") == "not affected":
                c["reason"] += "; the support state of this series was not checked (use --online)"
    for n, f in enumerate(findings, 1): f["id"] = f"F-{n:03d}"
    triage.mark_origin(findings)
    counts = {k: sum(f["severity"] == k for f in findings) for k in SEVERITY_RANK}
    not_evaluated = list(NOT_ASSESSED)
    if not declarations: not_evaluated.insert(0, NO_DECLARATION)
    if any(d["scope"] == "ci" for d in declarations): not_evaluated.append("CI workflow versions are informational and did not decide the CVE verdict")
    for series in sorted(unknown_support_series):
        not_evaluated.append(f"the support state of PHP {series} was not in the source used (--releases-file without supported_versions)")
    if any(d["scope"] == "constraint" for d in declarations) and not any(d["scope"] == "deploy" for d in declarations): not_evaluated.append("only a PHP version range was declared; deployed patch level is unknown")
    if SCAN_STATS.get("truncated"):
        not_evaluated.append(f"the file limit ({args.max_files}) was reached; declarations outside the scanned set were not read")
    series_checked = len({c.get("series") for c in checks if c.get("series")})
    cve_checked = sum("cve" in c for c in checks)
    not_observed = ["no exploitation observed — this script does not read logs"]
    if not args.online and not args.cve and not args.cve_file:
        not_observed.append("external sources not queried (--online / --cve not used); this report is inventory only")
    if not findings:
        not_observed.append("no finding returned; this does not prove the runtime is patched")
    coverage = {"files_visited": SCAN_STATS.get("files_visited", 0), "declared_versions": len(declarations), "series_checked": series_checked, "cve_checked": cve_checked, "online": bool(args.online), "not_evaluated": list(not_evaluated)}
    observed = None
    if getattr(args, "observed_php", None):
        observed = {"version": str(args.observed_php).strip().lstrip("v"),
                    "source": "--observed-php", "provenance": "operator-supplied",
                    "recorded_at": now()}
    declared_runtime = [d for d in declarations if d["scope"] != "ci"
                        and d["locator"] != "config.platform.php" and not is_image_source(d)]
    platform_runtime = [d for d in declarations if d["locator"] == "config.platform.php"]
    images = list(SCAN_IMAGES)
    status, verification_note = runtime_status(declared_runtime, platform_runtime, images, observed)
    runtime: dict[str, Any] = {"declared_runtime": declared_runtime,
                               "composer_platform_runtime": platform_runtime,
                               "image_runtime": images,
                               "observed_runtime": observed,
                               "runtime_verification_status": status}
    if verification_note:
        runtime["verification_note"] = verification_note
    return {"schema_version": SCHEMA_VERSION, "scan": {"id": "gaara-" + datetime.now(timezone.utc).strftime("%Y%m%d") + "-" + f"{secrets.randbelow(10000):04d}", "tool": "runtime_check", "host": platform.node(), "started_at": retrieval, "finished_at": now(), "sources": args.paths, "limits": {"files_visited": SCAN_STATS.get("files_visited", 0), "max_files": args.max_files, "truncated": bool(SCAN_STATS.get("truncated"))}}, "findings": findings, "summary": {"verdict": "attention" if findings else "stable", "counts": counts, "checks": checks, "declared_runtime": declarations, "runtime": runtime, "not_evaluated": not_evaluated, "not_observed": not_observed, "coverage": coverage}}


def render_markdown(result: dict[str, Any]) -> str:
    s = result["summary"]
    lines = [f"# PHP runtime check — {result['scan']['host']}", "", f"- Project: `{', '.join(result['scan'].get('sources', [])) or '.'}`", f"- Verdict: **{s['verdict']}**", f"- Declared runtime: {', '.join(dict.fromkeys(d['version'] for d in s['declared_runtime'])) or 'none found'}", f"- Checked at: {result['scan']['finished_at']}", "", "## Declared runtime", "", "| Version | Source:line | Scope | Confidence |", "|---|---|---|---|"]
    for d in s["declared_runtime"]: lines.append(f"| {d['version']} | {d['source']}:{d['line']} | {d['scope']} | {d['confidence']} |")
    runtime = s.get("runtime") or {}
    if runtime:
        observed = runtime.get("observed_runtime")
        lines += ["", "## Runtime provenance", "",
                  f"- Verification: **{runtime.get('runtime_verification_status')}**",
                  f"- Observed: {observed['version'] + ' (' + observed['provenance'] + ')' if observed else 'not observed'}"]
        for image in runtime.get("image_runtime", []):
            lines.append(f"- Image `{image['reference']}` ({image['source']}:{image['line']}; pinned by {image['pinned_by']})")
    lines += ["", "## Findings", ""]
    if not result["findings"]: lines.append("No finding is not a clean bill of health; see the assessment limits below.")
    for f in result["findings"]: lines += [f"### {f['title']}", f"**{f['severity']}** — {f['impact']}", ""]
    # A table row followed directly by `##` is still inside the table for
    # CommonMark: the next heading disappears from the rendered report, taking
    # the "this was not checked" section with it.
    series_rows = [c for c in s["checks"] if "series" in c]
    lines += ["", "## Series checks", ""]
    if series_rows:
        lines += ["| Series | Declared | Latest | Verdict |", "|---|---|---|---|"]
        for c in series_rows:
            # The date next to the verdict is when *we* asked, not when the
            # release happened: `5.6.40` was released in 2019 and "checked
            # 10 Jan 2019" would make a stale source look like a fresh query.
            checked = (c.get("retrieved_at") or "")[:10]
            lines.append(f"| {c['series']} | {c.get('declared', c.get('declaration', {}).get('version', ''))} | {c.get('latest', '')} | {c['verdict']}{(' (retrieved ' + checked + ')') if checked else ''} |")
    else:
        lines.append("No series check was performed: `--online` or `--releases-file` was not used.")
    cve_rows = [c for c in s["checks"] if "cve" in c]
    lines += ["", "## CVE checks", ""]
    if cve_rows:
        lines += ["| CVE | Verdict | Reason |", "|---|---|---|"]
        for c in cve_rows: lines.append(f"| {c['cve']} | {c['verdict']} | {c['reason']} |")
    else:
        lines.append("No CVE was checked: `--cve` or `--cve-file` was not used.")
    lines += ["", "## Not assessed", ""]
    lines.extend(f"- {item}" for item in s["not_evaluated"])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--online", action="store_true"); parser.add_argument("--cve", action="append", default=[])
    parser.add_argument("--cve-file"); parser.add_argument("--releases-file"); parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--observed-php", help="PHP version observed on the deployed host (operator-supplied; no command is run)")
    parser.add_argument("--output"); parser.add_argument("--max-files", type=int, default=5000)
    args = parser.parse_args(argv)
    if args.max_files < 1: parser.error("--max-files must be positive")
    try:
        result = run(args)
    except (OSError, ValueError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr); return 2
    errors = triage.validate(result)
    if errors:
        print("error: " + "; ".join(errors), file=sys.stderr); return 1
    output = json.dumps(result, ensure_ascii=False, indent=2) + "\n" if args.format == "json" else render_markdown(result)
    if args.output:
        try: Path(args.output).write_text(output, encoding="utf-8")
        except OSError as exc: print(f"error: {exc}", file=sys.stderr); return 2
    else: print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
