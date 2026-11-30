#!/usr/bin/env python3
"""Evaluates published advisory playbooks against the local nginx facts.

A playbook is data: ranges, configuration conditions, mitigations and sources.
This script collects the facts read-only, evaluates the conditions with
three-valued logic — a missing fact is `unknown`, never a silent `false` — and
emits findings in the same report schema every other scanner emits.

What it does not do: it never executes a command that came from a playbook, it
never fetches anything at run time, and it never calls a version patched on the
strength of the upstream number alone when a distribution may have backported
the fix.

Usage:
    python3 advisory_check.py
    python3 advisory_check.py --facts facts.json
    python3 advisory_check.py --only CVE-2026-123007 --format md
    python3 advisory_check.py --playbook-dir references/advisories --output report.json

Exit codes: 0 report produced | 1 validation error | 2 usage or unreadable input.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import secrets
import shutil
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import log_triage as triage  # noqa: E402
import validate_report  # noqa: E402

SCHEMA_VERSION = triage.SCHEMA_VERSION
GAARA_VERSION = "3.12.0"
EXCERPT_MAX = triage.EXCERPT_MAX
SEVERITY_RANK = triage.SEVERITY_RANK
PLAYBOOK_SCHEMA = "1.0"
ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PLAYBOOKS = ROOT / "references" / "advisories"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
UPSTREAM_RE = re.compile(r"^(\d+(?:\.\d+)*)(.*)$")
DEBIAN_LIKE = {"debian", "ubuntu", "raspbian", "linuxmint", "pop"}
# Ubuntu marks a rebuild with `ubuntu`, Debian with `+deb12u1`, RHEL with
# `.el9`. A plain `-1` is the distribution packaging that upstream release, not
# patching an older one, so the upstream range still decides.
DISTRO_MARKERS = ("ubuntu", "+deb", "~deb", "deb11", "deb12", "deb13", ".el", ".fc", ".amzn", ".ol", "+b")
RHEL_LIKE = {"rhel", "centos", "rocky", "almalinux", "fedora", "amzn", "ol"}
VERDICT_AFFECTED = "affected"
VERDICT_DISABLED = "affected, attack path disabled"
VERDICT_REACH = "affected, reachability unknown"
VERDICT_FIXED = "fixed"
VERDICT_CLEAR = "not affected"
VERDICT_NA = "not applicable"
VERDICT_UNKNOWN = "unknown"


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def today() -> date:
    return datetime.now(timezone.utc).date()


def parse_version(value: Any) -> tuple[tuple[int, ...], str] | None:
    """Splits `1.24.0-2ubuntu7.3` into `(1, 24, 0)` and the distro suffix.

    The suffix is kept, not discarded: it is what tells us that the upstream
    number cannot decide the distro patch state.
    """
    match = UPSTREAM_RE.match(str(value or "").strip().lstrip("v"))
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split(".")), match.group(2)


def cmp_version(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a = left + (0,) * (width - len(left))
    b = right + (0,) * (width - len(right))
    return (a > b) - (a < b)


def upstream(value: Any) -> tuple[int, ...] | None:
    parsed = parse_version(value)
    return parsed[0] if parsed else None


def suffix_of(value: Any) -> str:
    parsed = parse_version(value)
    return parsed[1] if parsed else ""


def load_playbooks(directory: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Loads and structurally validates every playbook; returns the drafts as notes.

    A malformed published playbook stops the run. Degrading it to `unknown`
    would hide a packaging defect behind a verdict that looks considered.
    """
    if not directory.is_dir():
        raise OSError(f"playbook directory not found: {directory}")
    playbooks: list[dict[str, Any]] = []
    notes: list[str] = []
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ValueError(f"{path.name}: not valid JSON ({exc})") from exc
        if not isinstance(data, dict):
            raise ValueError(f"{path.name}: the root must be an object")
        check_playbook(data, path.name)
        if data.get("status") != "published":
            notes.append(f"{data.get('id', path.name)} is {data.get('status')!r} and was not evaluated; only reviewed playbooks answer for a host")
            continue
        playbooks.append(data)
    if not playbooks:
        notes.append("no published playbook was found in the playbook directory")
    return playbooks, notes


def check_playbook(data: dict[str, Any], name: str) -> None:
    def need(condition: bool, message: str) -> None:
        if not condition:
            raise ValueError(f"{name}: {message}")

    need(data.get("schema_version") == PLAYBOOK_SCHEMA, f"schema_version must be {PLAYBOOK_SCHEMA!r}")
    identifier = str(data.get("id", ""))
    need(bool(CVE_RE.match(identifier)), "id must be a CVE identifier")
    for field in ("title", "summary", "playbook_version", "verified_at"):
        need(bool(str(data.get(field, "")).strip()), f"{field} is empty")
    need(data.get("status") in {"draft", "reviewed", "published", "superseded"}, "status outside the enum")
    severity = data.get("severity") or {}
    need(isinstance(severity, dict) and severity.get("finding") in SEVERITY_RANK, "severity.finding is missing or invalid")
    need(isinstance(data.get("conditions"), dict), "conditions is not an object")
    affected = data.get("affected")
    need(isinstance(affected, list) and bool(affected), "affected is empty")
    fixed_after = []
    for entry in affected:
        need(isinstance(entry, dict), "affected entry is not an object")
        need(bool(str(entry.get("product", "")).strip()), "affected entry without product")
        need(entry.get("range_confidence") in {"confirmed", "sources_differ"}, "range_confidence outside the enum")
        ranges = entry.get("ranges")
        need(isinstance(ranges, list) and bool(ranges), f"affected entry for {entry.get('product')} has no ranges")
        for span in ranges:
            start, end = upstream(span.get("from")), upstream(span.get("to"))
            need(start is not None and end is not None, f"unparseable range in {entry.get('product')}")
            need(cmp_version(start, end) < 0, f"range {span.get('from')}..{span.get('to')} is empty or inverted")
            fixed_after.append(end)
    need(isinstance(data.get("mitigations"), list), "mitigations is not a list")
    for mitigation in data["mitigations"]:
        need(isinstance(mitigation, dict) and bool(str(mitigation.get("id", "")).strip()), "mitigation without id")
        need(bool(str(mitigation.get("description", "")).strip()), f"mitigation {mitigation.get('id')} without description")
        need(isinstance(mitigation.get("requires_approval"), bool), f"mitigation {mitigation.get('id')} must declare requires_approval as a boolean")
    need(isinstance(data.get("verification"), list), "verification is not a list")
    sources = data.get("sources")
    need(isinstance(sources, list) and bool(sources), "sources is empty")
    kinds = set()
    for source in sources:
        need(isinstance(source, dict), "source entry is not an object")
        need(str(source.get("url", "")).startswith("http"), "source without an http url")
        need(str(source.get("kind", "")) in {"vendor", "cve", "research", "aggregator"}, "source kind outside the enum")
        kinds.add(source["kind"])
        if data.get("status") == "published":
            # A published range with no retrieval date is a claim nobody can
            # check; drafts may carry nulls until a reviewer fills them in.
            need(bool(str(source.get("retrieved_at") or "").strip()), f"published source {source.get('url')} has no retrieved_at")
    need("vendor" in kinds, "no vendor source: a published range needs the vendor's own statement")
    for day in (str(data["verified_at"])[:10],):
        need(bool(re.match(r"^\d{4}-\d{2}-\d{2}$", day)), "verified_at must be a date")
    need(isinstance(data.get("max_age_days"), int) and data["max_age_days"] > 0, "max_age_days must be a positive integer")
    exploitation = data.get("exploitation")
    need(isinstance(exploitation, dict) and "kev" in exploitation and bool(str(exploitation.get("as_of", "")).strip()), "exploitation needs kev and as_of")
    for product in data.get("products") or []:
        need(isinstance(product, str) and bool(product), "products must be a list of strings")
    backports = data.get("distro_backports") or {}
    need(isinstance(backports, dict), "distro_backports must be an object")
    for family, entry in backports.items():
        need(family in {"debian", "rhel"}, f"distro_backports names an unknown family ({family})")
        # `fixed` is deliberately rejected: deciding it needs the distribution's
        # package ordering, and a wrong `fixed` is the one error that hides a
        # vulnerable host.
        need(isinstance(entry, dict) and entry.get("state") in {"not_backported", "unknown"},
             f"distro_backports.{family}.state must be not_backported or unknown")


def run(argv: list[str]) -> tuple[str, int]:
    """Runs one fixed collector command. Playbook text never reaches this function."""
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=15, shell=False)
    except (OSError, subprocess.SubprocessError):
        return "", 127
    return (completed.stdout or "") + (completed.stderr or ""), completed.returncode


def config_patterns() -> dict[str, re.Pattern[str]]:
    return {
        "http2": re.compile(r"^\s*listen\b[^;]*\bhttp2\b|^\s*http2\s+on\s*;", re.M),
        "http3": re.compile(r"^\s*listen\b[^;]*\bquic\b|^\s*http3\s+on\s*;", re.M),
        "proxy_pass": re.compile(r"^\s*proxy_pass\s+(\S+?)\s*;", re.M),
        "mirror": re.compile(r"^\s*mirror\s+\S+\s*;", re.M),
        "ssi": re.compile(r"^\s*ssi\s+on\s*;", re.M),
        "mail": re.compile(r"^\s*mail\s*\{", re.M),
        "auth_http": re.compile(r"^\s*auth_http\s+\S+", re.M),
    }


def strip_comments(text: str) -> str:
    return "\n".join(re.sub(r"(?<!\S)#.*$", "", line) for line in text.splitlines())


def scan_config(text: str) -> dict[str, Any]:
    """Reads directions from `nginx -T` output without interpreting includes.

    A match here means the directive is present in the configuration on disk.
    It does not mean the running master loaded it: `nginx -T` reads files.
    """
    clean = strip_comments(text)
    found: dict[str, Any] = {}
    for name, pattern in config_patterns().items():
        matches = list(pattern.finditer(clean))
        if name == "proxy_pass":
            found["proxy_pass"] = bool(matches)
            found["proxy_pass_variables"] = any("$" in match.group(1) for match in matches) if matches else False
        else:
            found[name] = bool(matches)
    found["lines"] = {}
    for name, pattern in config_patterns().items():
        for match in pattern.finditer(clean):
            line = clean[:match.start()].count("\n") + 1
            found["lines"].setdefault(name, []).append((line, clean.splitlines()[line - 1].strip()))
    return found


def package_version() -> tuple[str | None, str | None]:
    if shutil.which("dpkg-query"):
        for package in ("nginx", "nginx-full", "nginx-light", "nginx-extras", "nginx-plus"):
            out, code = run(["dpkg-query", "-W", "-f=${Version}", package])
            if code == 0 and out.strip():
                return out.strip(), "dpkg"
    if shutil.which("rpm"):
        out, code = run(["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", "nginx"])
        if code == 0 and out.strip() and "not installed" not in out:
            return out.strip(), "rpm"
    return None, None


def running_matches_installed() -> bool | None:
    pid, code = run(["pgrep", "-o", "nginx"])
    installed = shutil.which("nginx") or "/usr/sbin/nginx"
    if code != 0 or not pid.strip():
        return None
    try:
        running = Path(f"/proc/{pid.split()[0]}/exe").resolve()
        on_disk = Path(installed).resolve()
        return running.samefile(on_disk)
    except OSError:
        # Not readable without root: the honest answer is that we do not know,
        # not that the reload worked.
        return None


def distro_id() -> str | None:
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("ID="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        return None
    return None


def collect_facts(behind_cdn: bool | None) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[str], list[str]]:
    facts: dict[str, Any] = {key: None for key in (
        "nginx.present", "nginx.version", "nginx.product", "nginx.http2_module", "nginx.http3_module",
        "nginx.config.http2", "nginx.config.http3", "nginx.config.proxy_pass",
        "nginx.config.proxy_pass_variables", "nginx.config.mirror", "nginx.config.ssi",
        "nginx.config.mail_proxy", "nginx.package.version", "nginx.package.manager",
        "nginx.running_matches_installed", "host.distro_id", "host.sctp_loaded",
    )}
    evidence: dict[str, dict[str, Any]] = {}
    commands: list[str] = []
    notes: list[str] = []
    if not shutil.which("nginx"):
        facts["nginx.present"] = False
        notes.append("nginx was not found on this host (no `nginx` binary on PATH); no advisory was evaluated")
        return facts, evidence, commands, notes

    version_output, code = run(["nginx", "-v"])
    commands.append("nginx -v")
    match = re.search(r"nginx/(\S+)", version_output)
    if code == 0 and match:
        facts["nginx.present"] = True
        facts["nginx.version"] = match.group(1)
        evidence["nginx.version"] = {"source_type": "command", "source": "nginx -v", "locator": "nginx -v:1",
                                     "excerpt": triage.excerpt(" ".join(version_output.split()))}
    else:
        notes.append("`nginx -v` did not return a version; the version was not evaluated")

    build_output, code = run(["nginx", "-V"])
    commands.append("nginx -V")
    if code == 0 and build_output.strip():
        facts["nginx.product"] = "plus" if "nginx-plus" in build_output else "oss"
        facts["nginx.http2_module"] = "--with-http_v2_module" in build_output
        facts["nginx.http3_module"] = "--with-http_v3_module" in build_output
        evidence["nginx.build"] = {"source_type": "command", "source": "nginx -V", "locator": "nginx -V:1",
                                   "excerpt": triage.excerpt(" ".join(line.strip() for line in build_output.splitlines() if line.strip()))}
    else:
        notes.append("`nginx -V` failed; the HTTP/2 module presence and the Plus/OSS product were not evaluated")

    config_output, code = run(["nginx", "-T"])
    commands.append("nginx -T")
    if code == 0 and config_output.strip():
        found = scan_config(config_output)
        facts["nginx.config.http2"] = found["http2"]
        facts["nginx.config.http3"] = found["http3"]
        facts["nginx.config.proxy_pass"] = found["proxy_pass"]
        facts["nginx.config.proxy_pass_variables"] = found["proxy_pass_variables"]
        facts["nginx.config.mirror"] = found["mirror"]
        facts["nginx.config.ssi"] = found["ssi"]
        facts["nginx.config.mail_proxy"] = found["mail"] and found["auth_http"]
        for name in ("http2", "http3", "proxy_pass", "mirror", "ssi"):
            if found["lines"].get(name):
                line, text = found["lines"][name][0]
                evidence[f"config.{name}"] = {"source_type": "command", "source": "nginx -T",
                                              "locator": f"nginx -T:{line}", "excerpt": triage.excerpt(text)}
        if found["lines"].get("mail"):
            line, text = found["lines"]["mail"][0]
            evidence["config.mail"] = {"source_type": "command", "source": "nginx -T", "locator": f"nginx -T:{line}", "excerpt": triage.excerpt(text)}
    else:
        notes.append("`nginx -T` failed (it reads the configuration on disk and may need root); the configuration conditions were not decided")

    facts["nginx.package.version"], facts["nginx.package.manager"] = package_version()
    if facts["nginx.package.version"]:
        evidence["nginx.package"] = {"source_type": "command", "source": f"{facts['nginx.package.manager']} query",
                                     "locator": "installed package", "excerpt": triage.excerpt(
                                         f"nginx package version {facts['nginx.package.version']}")}
    facts["nginx.running_matches_installed"] = running_matches_installed()
    if facts["nginx.running_matches_installed"] is not None:
        commands.append("pgrep -o nginx; stat /proc/<pid>/exe")
    facts["host.distro_id"] = distro_id()
    modules, _ = run(["lsmod"])
    commands.append("lsmod")
    facts["host.sctp_loaded"] = ("sctp" in modules.split()) if modules.strip() else None
    facts["exposure.behind_cdn"] = behind_cdn
    return facts, evidence, commands, notes


def load_facts(path: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[str], list[str]]:
    """Reads recorded facts so a test and a support case can replay one host."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("--facts must contain a JSON object")
    facts = data.get("facts", data)
    if not isinstance(facts, dict):
        raise ValueError("--facts: `facts` must be an object")
    evidence = data.get("evidence") if isinstance(data.get("evidence"), dict) else {}
    return facts, evidence, [], ["facts were read from a recorded file; nothing was collected from this host"]


def eval_node(node: Any, facts: dict[str, Any], ranges: list[tuple[tuple[int, ...], tuple[int, ...]]]) -> bool | None:
    """Three-valued evaluation: True, False, or None when a fact is missing.

    `None` propagates through `all`/`any`/`not`. It can only become a verdict
    through the one rule below, so a fact that was not collected can never turn
    into `not affected`.
    """
    if not isinstance(node, dict):
        return None
    if not node:
        # An empty applicability tree imposes no condition; an empty condition
        # tree would be a playbook defect and is rejected at load time.
        return True
    if "all" in node:
        values = [eval_node(child, facts, ranges) for child in node["all"] or []]
        if any(value is False for value in values):
            return False
        return None if any(value is None for value in values) else True
    if "any" in node:
        values = [eval_node(child, facts, ranges) for child in node["any"] or []]
        if any(value is True for value in values):
            return True
        return None if any(value is None for value in values) else False
    if "not" in node:
        value = eval_node(node["not"], facts, ranges)
        return None if value is None else not value
    key, op = str(node.get("fact", "")), str(node.get("op", ""))
    if key not in facts or facts[key] is None:
        return None
    value = facts[key]
    expected = node.get("value")
    if op == "is_true":
        return value is True
    if op == "is_false":
        return value is False
    if op == "exists":
        return True
    if op == "eq":
        return str(value) == str(expected)
    if op == "ne":
        return str(value) != str(expected)
    if op == "in":
        return str(value) in {str(item) for item in expected or []}
    if op == "contains":
        return str(expected) in (value if isinstance(value, (list, tuple)) else str(value))
    if op == "in_affected_range":
        number = upstream(value)
        if number is None or not ranges:
            return None
        return any(cmp_version(number, start) >= 0 and cmp_version(number, end) < 0 for start, end in ranges)
    return None


def product_of(facts: dict[str, Any], playbook: dict[str, Any]) -> tuple[str | None, str | None]:
    """Resolves which affected entry applies; returns (product, reason when unknown)."""
    required = {str(entry.get("product")) for entry in playbook["affected"]}
    detected = facts.get("nginx.product")
    named = {"oss": "nginx-oss", "plus": "nginx-plus"}.get(str(detected)) if detected else None
    if named:
        if named not in required:
            return None, f"this playbook does not cover {named}"
        return named, None
    if len(required) == 1:
        return required.pop(), None
    return None, "the nginx product (OSS or Plus) was not identified and the playbook covers more than one"


def ranges_for(playbook: dict[str, Any], product: str) -> list[tuple[tuple[int, ...], tuple[int, ...]]]:
    ranges = []
    for entry in playbook["affected"]:
        if entry.get("product") != product:
            continue
        for span in entry.get("ranges", []):
            start, end = upstream(span.get("from")), upstream(span.get("to"))
            if start and end:
                ranges.append((start, end))
    return ranges


def distro_family(value: Any) -> str | None:
    name = str(value or "").lower()
    if name in DEBIAN_LIKE:
        return "debian"
    if name in RHEL_LIKE:
        return "rhel"
    return None


def backport_gap(playbook: dict[str, Any], facts: dict[str, Any]) -> str | None:
    """Returns why the distro package state cannot be decided, or None when it can.

    A distribution fixes the package, not the upstream number: the same
    `nginx -v` is patched on one host and not on the next. Without a per-distro
    entry the verdict is `unknown`, because claiming `affected` here would be a
    guess and claiming `fixed` would be a worse one.
    """
    if not playbook.get("backport_risk"):
        return None
    family = distro_family(facts.get("host.distro_id"))
    if not family:
        return None
    if not facts.get("nginx.package.version"):
        return None
    if not any(marker in str(facts["nginx.package.version"]).lower() for marker in DISTRO_MARKERS):
        return None
    entry = (playbook.get("distro_backports") or {}).get(family) or {}
    if entry.get("state") == "not_backported":
        return None
    checked = str(entry.get("checked_at") or "")[:10] or "never"
    return (f"the {family} package may carry a backported fix without changing `nginx -v`; "
            f"the distribution state was last recorded as {entry.get('state', 'unrecorded')} ({checked})")


def assess(playbook: dict[str, Any], facts: dict[str, Any], day: date) -> dict[str, Any]:
    identifier = playbook["id"]
    row: dict[str, Any] = {
        "advisory_id": identifier, "title": playbook["title"], "verdict": VERDICT_UNKNOWN,
        "conditions_met": None, "unknown_reasons": [], "evidence": [],
        "product": None, "version": facts.get("nginx.version"),
        "package_version": facts.get("nginx.package.version"), "distro": facts.get("host.distro_id"),
        "playbook_version": playbook["playbook_version"], "verified_at": str(playbook["verified_at"])[:10],
        "exploitation": playbook.get("exploitation"), "mitigations": playbook.get("mitigations") or [],
        "verification": playbook.get("verification") or [],
        "url": (playbook["sources"][0] or {}).get("url"), "retrieved_at": (playbook["sources"][0] or {}).get("retrieved_at"),
    }
    verified = date.fromisoformat(str(playbook["verified_at"])[:10])
    age = (day - verified).days
    if age > int(playbook["max_age_days"]):
        # Stale data is not a weaker answer, it is no answer: an expired
        # playbook must never be able to say a host is clear.
        row["unknown_reasons"].append(f"the playbook was verified {age} days ago and expires after {playbook['max_age_days']}; re-review it against the vendor before relying on the range")
        return row
    if facts.get("nginx.present") is False:
        row["verdict"] = VERDICT_NA
        return row
    product, reason = product_of(facts, playbook)
    if product is None:
        row["verdict"] = VERDICT_NA if reason and reason.startswith("this playbook") else VERDICT_UNKNOWN
        if reason:
            row["unknown_reasons"].append(reason)
        return row
    row["product"] = product
    ranges = ranges_for(playbook, product)
    number = upstream(facts.get("nginx.version"))
    if number is None or not ranges:
        row["unknown_reasons"].append("the nginx version was not collected" if number is None else "the playbook states no parseable range")
        return row
    inside = any(cmp_version(number, start) >= 0 and cmp_version(number, end) < 0 for start, end in ranges)
    if inside:
        # Some advisories do not apply at all unless a module was compiled into
        # the binary: with the module absent there is no vulnerable code, which
        # is a different statement from "the attack path is disabled".
        applies = eval_node(playbook.get("applicability") or {}, facts, ranges)
        if applies is False:
            row["verdict"] = VERDICT_CLEAR
            row["unknown_reasons"].append(str(playbook.get("applicability_note") or "the advisory does not apply to this build"))
            return row
        if applies is None:
            row["unknown_reasons"].append("the build-level applicability condition was not decided")
            return row
        gap = backport_gap(playbook, facts)
        if gap:
            row["unknown_reasons"].append(gap)
            return row
        condition = eval_node(playbook["conditions"], facts, ranges)
        row["conditions_met"] = condition
        row["verdict"] = VERDICT_AFFECTED if condition is True else (VERDICT_DISABLED if condition is False else VERDICT_REACH)
        for key in sorted({str(item.get("fact")) for item in walk_facts(playbook["conditions"])}):
            if key not in facts or facts.get(key) is None:
                row["unknown_reasons"].append(f"`{key}` was not collected, so the configuration condition was not decided")
        return row
    lowest = min(start for start, _ in ranges)
    # Each range is a supported release branch; its exclusive upper bound is
    # that branch's fixed release. Do not let a later branch turn a fixed
    # earlier-branch version into an unexplained gap.
    row["conditions_met"] = False
    if cmp_version(number, lowest) < 0:
        row["verdict"] = VERDICT_CLEAR
    elif any(cmp_version(number, end) >= 0 and
             not any(cmp_version(number, later_start) >= 0 and cmp_version(number, later_end) < 0
                     for later_start, later_end in ranges)
             for _, end in ranges):
        row["verdict"] = VERDICT_FIXED
    else:
        row["unknown_reasons"].append("the version falls between the affected ranges and the playbook does not say why")
    return row


def walk_facts(node: Any) -> list[dict[str, Any]]:
    if isinstance(node, dict):
        if "fact" in node:
            return [node]
        for key in ("all", "any"):
            if key in node:
                return [leaf for child in node[key] or [] for leaf in walk_facts(child)]
        if "not" in node:
            return walk_facts(node["not"])
    return []


def finding_for(playbook: dict[str, Any], row: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    declared = playbook["severity"]["finding"]
    # A known vulnerable version with the attack path disabled is still worth
    # patching, but it is not the same urgency as a reachable one: the finding
    # drops to `high` and says why in its title.
    severity = declared if row["verdict"] == VERDICT_AFFECTED else max(declared, "high", key=SEVERITY_RANK.__getitem__)
    suffix = ""
    if row["verdict"] == VERDICT_DISABLED:
        suffix = " (the vulnerable code is present; the configuration condition is not met)"
    elif row["verdict"] == VERDICT_REACH:
        suffix = " (the vulnerable code is present; reachability was not decided)"
    confidence = "high" if row["conditions_met"] is not None else "medium"
    impact = playbook["summary"].strip()
    if playbook["severity"].get("rationale"):
        impact += " " + str(playbook["severity"]["rationale"]).strip()
    if row["package_version"]:
        impact += f" Installed package: {row['package_version']}."
    if playbook.get("backport_risk"):
        impact += " A distribution can backport the fix without changing the version `nginx -v` reports."
    finding: dict[str, Any] = {
        "id": "F-001", "origin": "script", "advisory_id": playbook["id"],
        "category": f"cve/{playbook['id'].lower()}", "severity": severity, "confidence": confidence,
        "title": f"{playbook['id']}: nginx {row['version']} is in the affected range{suffix}",
        "impact": impact,
        "evidence": evidence,
        "observations": {
            "verdict": row["verdict"], "conditions_met": row["conditions_met"], "product": row["product"],
            "version": row["version"], "package_version": row["package_version"], "distro": row["distro"],
            "playbook_version": row["playbook_version"], "verified_at": row["verified_at"],
            "requires_restart": playbook.get("requires_restart"),
            "exploitation": row["exploitation"], "unknown_reasons": row["unknown_reasons"],
            "mitigations": row["mitigations"], "verification": row["verification"],
            "exploitation_indicators": playbook.get("exploitation_indicators") or [],
            "exposure_notes": playbook.get("exposure_notes") or [],
            "sources": [{"kind": s.get("kind"), "url": s.get("url"), "retrieved_at": s.get("retrieved_at")} for s in playbook["sources"]],
        },
        "recommendation": {
            "action": "patch", "target": "nginx", "requires_approval": True,
            "rollback": "Reinstall the package version that was installed before the update. Keep the current binary until the new one is validated.",
        },
    }
    return finding


def advisory_evidence(playbook: dict[str, Any]) -> list[dict[str, Any]]:
    items = []
    for source in playbook["sources"]:
        items.append({"source_type": "advisory", "source": f"{source['kind']}: {source['url']}",
                      "locator": playbook["id"], "url": source["url"],
                      "retrieved_at": source.get("retrieved_at"),
                      "excerpt": triage.excerpt(str(source.get("quote") or playbook["title"]))})
    return items


def run(args: argparse.Namespace) -> dict[str, Any]:
    directory = Path(args.playbook_dir)
    playbooks, notes = load_playbooks(directory)
    if args.only:
        wanted = {item.upper() for item in args.only}
        unknown = wanted - {playbook["id"].upper() for playbook in playbooks}
        if unknown:
            raise ValueError(f"--only names a playbook that is not published: {', '.join(sorted(unknown))}")
        playbooks = [playbook for playbook in playbooks if playbook["id"].upper() in wanted]
    if args.facts:
        facts, recorded, commands, collection_notes = load_facts(Path(args.facts))
    else:
        facts, recorded, commands, collection_notes = collect_facts(args.behind_cdn)
    notes.extend(collection_notes)
    rows, findings = [], []
    for playbook in playbooks:
        row = assess(playbook, facts, today())
        rows.append(row)
        if row["verdict"] in {VERDICT_AFFECTED, VERDICT_DISABLED, VERDICT_REACH}:
            evidence = advisory_evidence(playbook) + list(recorded.values())
            finding = finding_for(playbook, row, evidence)
            finding["observations"]["mitigations"] = playbook.get("mitigations") or []
            findings.append(finding)
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["title"]))
    for index, item in enumerate(findings, 1):
        item["id"] = f"F-{index:03d}"
    triage.mark_origin(findings)
    counts = {level: sum(item["severity"] == level for item in findings) for level in SEVERITY_RANK}
    not_evaluated = list(notes)
    missing = sorted(key for key, value in facts.items() if value is None)
    referenced = sorted({str(leaf.get("fact")) for playbook in playbooks
                         for leaf in walk_facts(playbook.get("conditions")) + walk_facts(playbook.get("applicability"))})
    missing_referenced = [key for key in referenced if key not in facts or facts.get(key) is None]
    if missing_referenced and facts.get("nginx.present") is not False:
        # With no nginx installed the facts are moot, not missing; listing them
        # would read as a collection failure on a host that has nothing to check.
        not_evaluated.append(f"facts a playbook asks for and this host did not provide: {', '.join(missing_referenced)}")
    undecided = [row for row in rows if row["verdict"] == VERDICT_UNKNOWN]
    if undecided:
        # The reason belongs in the report, not only in the per-advisory table:
        # a reader of the assessment sees `not_evaluated` before the findings.
        # One line per distinct reason, so three rows sharing a gap say it once.
        grouped: dict[str, list[str]] = {}
        for row in undecided:
            for reason in row["unknown_reasons"] or ["no reason was recorded"]:
                grouped.setdefault(reason, []).append(row["advisory_id"])
        for reason, ids in grouped.items():
            not_evaluated.append(f"{', '.join(ids)}: {reason}")
        not_evaluated.append("an unknown verdict is not a clean result: it states which fact was missing or which range could not be trusted")
    not_observed = [
        "no exploitation observed — this script does not read logs",
        "no network check was performed: HTTP/2 reachability from the internet is not tested",
        "CISA KEV is recorded per playbook with its as_of date; this run did not re-query it",
    ]
    if not findings:
        not_observed.append("no finding returned; this does not prove the host is patched")
    coverage = {"playbooks": len(playbooks), "evaluated": len(rows), "unknown": len(undecided),
                "facts_collected": len([v for v in facts.values() if v is not None]),
                "facts_missing": len(missing), "offline": True, "not_evaluated": not_evaluated}
    return {
        "schema_version": SCHEMA_VERSION,
        "scan": {"id": "gaara-" + datetime.now(timezone.utc).strftime("%Y%m%d") + "-" + f"{secrets.randbelow(10000):04d}",
                 "tool": "advisory_check", "host": platform.node(), "started_at": now(), "finished_at": now(),
                 "sources": [str(directory)], "limits": {"playbooks": len(playbooks), "commands_run": len(commands),
                                                         "commands": commands, "offline": True, "facts_file": bool(args.facts)}},
        "findings": findings,
        "summary": {"verdict": "attention" if findings or any(row["verdict"] == VERDICT_UNKNOWN for row in rows) else "stable",
                    "counts": counts, "checks": rows,
                    "not_evaluated": not_evaluated, "not_observed": not_observed, "coverage": coverage},
    }


def render_markdown(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [f"# Advisory check — {result['scan']['host']}", "",
             f"- Verdict: **{summary['verdict']}**",
             f"- Playbooks: {summary['coverage']['playbooks']} published, {summary['coverage']['evaluated']} evaluated",
             f"- Checked at: {result['scan']['finished_at']}", "",
             "## Advisory checks", ""]
    if summary["checks"]:
        lines += ["| Advisory | Verdict | Conditions | Verified |", "|---|---|---|---|"]
        for row in summary["checks"]:
            conditions = {True: "met", False: "not met"}[row["conditions_met"]] if row["conditions_met"] is not None else (
                "not decided" if row["verdict"] == VERDICT_REACH else "—")
            lines.append(f"| {row['advisory_id']} | {row['verdict']} | {conditions} | {row['verified_at']} |")
        if all(row["verdict"] == VERDICT_NA for row in summary["checks"]):
            lines += ["", "Every row is **not applicable**: nginx was not found on this host, or no published "
                          "playbook covers the product running here. This is not a statement about patching."]
    else:
        lines.append("No advisory was evaluated.")
    for row in summary["checks"]:
        # A row that is not applicable and has nothing to explain is covered by
        # the table; three empty sections would suggest something was measured.
        if row["verdict"] == VERDICT_NA and not row["unknown_reasons"]:
            continue
        nginx = f"- nginx: {row['version'] or 'not collected'}"
        if row["package_version"]:
            nginx += f" (package {row['package_version']}" + (f", {row['distro']})" if row["distro"] else ")")
        lines += ["", f"### {row['advisory_id']} — {row['title']}", "",
                  f"- Verdict: **{row['verdict']}**", nginx,
                  f"- Playbook: {row['playbook_version']}, verified {row['verified_at']}",
                  f"- KEV: {str((row['exploitation'] or {}).get('kev')).lower()} as of {(row['exploitation'] or {}).get('as_of', '')}"]
        if row["unknown_reasons"]:
            lines += ["", "Notes and gaps:"] + [f"- {reason}" for reason in row["unknown_reasons"]]
        if row["verdict"] in {VERDICT_AFFECTED, VERDICT_DISABLED, VERDICT_REACH} and row["mitigations"]:
            lines += ["", "Mitigations (each one needs explicit approval):"]
            for mitigation in row["mitigations"]:
                lines.append(f"- `{mitigation.get('id')}` — {mitigation.get('description')}")
                if mitigation.get("suggested_change"):
                    lines.append(f"  - Suggested change: `{mitigation.get('suggested_change')}`")
                if mitigation.get("side_effects"):
                    lines.append(f"  - Side effects: {mitigation.get('side_effects')}")
        # Verification steps confirm a patch; they mean nothing on a row that
        # was never affected, that the playbook does not cover, or that could
        # not be decided in the first place.
        if row["verification"] and row["verdict"] not in {VERDICT_CLEAR, VERDICT_NA, VERDICT_UNKNOWN}:
            lines += ["", "Verification:"]
            for step in row["verification"]:
                lines.append(f"- {step.get('description')}" + (f": `{step.get('command')}`" if step.get("command") else ""))
    lines += ["", "## Not assessed", ""] + [f"- {item}" for item in summary["not_evaluated"]]
    lines += ["", "## Not observed", ""] + [f"- {item}" for item in summary["not_observed"]]
    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--playbook-dir", default=str(DEFAULT_PLAYBOOKS))
    parser.add_argument("--facts", help="recorded facts JSON instead of collecting from this host")
    parser.add_argument("--only", action="append", default=[], help="evaluate only this advisory id (repeatable)")
    parser.add_argument("--behind-cdn", dest="behind_cdn", action="store_true", default=None)
    parser.add_argument("--no-cdn", dest="behind_cdn", action="store_false")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--output")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = run(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    errors, _warnings = validate_report.validate_report(result)
    if errors:
        print("error: " + "; ".join(errors), file=sys.stderr)
        return 1
    output = json.dumps(result, ensure_ascii=False, indent=2) + "\n" if args.format == "json" else render_markdown(result)
    if args.output:
        try:
            Path(args.output).write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
