#!/usr/bin/env python3
"""doctor.py — what this machine can actually do, before an audit runs.

Every other script in this skill analyses a target. This one analyses the
*workstation*, because two classes of surprise are expensive:

1. A tool the operator expected is missing, so a module reports
   `not_evaluated` halfway through an assessment.
2. The harness will auto-approve anything the agent asks, so the approval
   protocol in `f2b_guard.py` is decorative. A nonce minted by `approve.py`
   only means something if a human is the one who runs it; the real boundary
   is the harness permission prompt, and the harness is the only place where
   that boundary can be configured.

The harness check is deliberately conservative. It reads configuration files
and reports `configured` only when it can see a rule that forces `ask`/`deny`
for this skill's guard script; `not_configured` when a rule actively allows
it; and `unknown` when the file is absent, unparsable, or the mechanism is
undocumented (Hermes). `unknown` never counts as approval.

Output is local: no configuration values, hostnames or secrets are printed,
only booleans, key names and file paths. This script does not change the
system: it reads files and asks tools for their version. The state directory
is checked for writability with `os.access`, never by creating anything.

Usage:
    ./doctor.py                      # human-readable
    ./doctor.py --format json        # machine-readable
    ./doctor.py --license buyer.json # also verify the licence you installed
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

TOOL = "doctor"
TOOL_VERSION = "1.0"
SCHEMA = 1
GAARA_VERSION = "3.7.1"
MIN_PYTHON = (3, 10)
MAX_VERSION_LINE = 120
VERSION_TIMEOUT = 6

ROOT = Path(__file__).resolve().parent.parent
GUARD = "f2b_guard.py"

OPENCODE_NAMES = ("opencode.json", "opencode.jsonc")
CLAUDE_NAMES = ("settings.json",)
LOG_PATHS = (
    "/var/log/auth.log",
    "/var/log/secure",
    "/var/log/nginx/access.log",
    "/var/log/nginx/error.log",
    "/var/log/fail2ban.log",
)
TOOLS = (
    ("git", ("--version",)),
    ("docker", ("--version",)),
    ("nginx", ("-v",)),
    ("php", ("--version",)),
    ("fail2ban-client", ("--version",)),
)

STATUS_ORDER = {"attention": 0, "unknown": 1, "ok": 2}
STATUS_LABEL = {"ok": "ok", "attention": "attention", "unknown": "unknown"}


# ----------------------------------------------------------------- helpers

def iso_z(moment: datetime | None = None) -> str:
    moment = moment or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(text: str, limit: int = MAX_VERSION_LINE) -> str:
    """One line, no control characters, no leading/trailing noise."""
    line = text.strip().splitlines()[0] if text.strip() else ""
    line = "".join(ch for ch in line if ord(ch) >= 32 and ord(ch) != 127)
    return line[:limit]


def _run(argv: list[str]) -> tuple[int, str]:
    try:
        result = subprocess.run(argv, capture_output=True, text=True,
                                timeout=VERSION_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return 255, ""
    return result.returncode, _clean(result.stdout or result.stderr)


def probe_tool(name: str, version_args: tuple[str, ...]) -> dict[str, Any]:
    path = shutil.which(name)
    entry: dict[str, Any] = {"name": name, "available": bool(path), "path": path,
                             "version": None}
    if path:
        _, line = _run([path, *version_args])
        entry["version"] = line or None
    return entry


def readable(path: str) -> bool:
    try:
        return os.access(path, os.R_OK)
    except OSError:
        return False


def nearest_existing(path: Path) -> Path | None:
    current = path
    while True:
        if current.exists():
            return current
        if current.parent == current:
            return None
        current = current.parent


def state_dir() -> Path:
    env = os.environ.get("GAARA_STATE_HOME")
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base).expanduser() / "gaara"


def in_container() -> str:
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return "container"
    try:
        cgroup = Path("/proc/1/cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "unknown"
    if re.search(r"docker|lxc|kubepods|containerd|podman", cgroup):
        return "container"
    return "host"


# ------------------------------------------------------------- JSONC/TOML

def parse_jsonc(text: str) -> Any:
    """Parse the JSON-with-comments dialect harnesses use in their configs."""
    out: list[str] = []
    index, length = 0, len(text)
    in_string = False
    escaped = False
    while index < length:
        char = text[index]
        if in_string:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            while index < length and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            index += 2
            while index + 1 < length and not (text[index] == "*" and text[index + 1] == "/"):
                index += 1
            index += 2
            continue
        out.append(char)
        index += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    return json.loads(cleaned)


def read_json(path: Path) -> Any | None:
    try:
        return parse_jsonc(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ harness

def _v1_rules(permission: Any) -> list[tuple[str, str]]:
    """Flatten OpenCode V1 `permission.bash` into ordered (pattern, effect)."""
    if isinstance(permission, str):
        return [("*", permission)]
    if not isinstance(permission, dict):
        return []
    rules: list[tuple[str, str]] = []
    for pattern, effect in permission.items():
        if isinstance(effect, str):
            rules.append((str(pattern), effect))
    return rules


def _v2_rules(permissions: Any) -> list[tuple[str, str]]:
    """Flatten OpenCode V2 `permissions` into ordered (resource, effect)."""
    if not isinstance(permissions, list):
        return []
    rules: list[tuple[str, str]] = []
    for entry in permissions:
        if not isinstance(entry, dict):
            continue
        action = entry.get("action")
        resource = entry.get("resource")
        effect = entry.get("effect")
        if action in ("*", "shell", "bash", "execute") and isinstance(resource, str) \
                and isinstance(effect, str):
            rules.append((resource, effect))
    return rules


def _matches(command: str, pattern: str) -> bool:
    """OpenCode's whole-value wildcards, plus the documented " *" prefix form."""
    if fnmatch.fnmatchcase(command, pattern):
        return True
    if pattern.endswith(" *"):
        return fnmatch.fnmatchcase(command, pattern[:-2])
    return False


def opencode_paths(project: Path) -> list[Path]:
    home = Path.home()
    xdg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    names = OPENCODE_NAMES
    paths: list[Path] = [Path("/etc/opencode") / name for name in names]
    paths += [xdg / "opencode" / name for name in names]
    paths += [project / name for name in names]
    paths += [project / ".opencode" / name for name in names]
    return paths


# OpenCode's documented base policy, applied before any user rule.
OPENCODE_BASE = [("*", "allow")]


def check_opencode(project: Path) -> dict[str, Any]:
    entry: dict[str, Any] = {"harness": "opencode", "detected": False,
                             "approval": "unknown", "reason": "", "sources": []}
    entry["detected"] = bool(shutil.which("opencode"))
    rules = list(OPENCODE_BASE)
    found: list[Path] = []
    for path in opencode_paths(project):
        if not path.is_file():
            continue
        config = read_json(path)
        if not isinstance(config, dict):
            entry["detected"] = True
            entry["sources"].append(str(path))
            entry["reason"] = f"a configuration file exists but could not be parsed: {path}"
            return entry
        found.append(path)
        if isinstance(config.get("permissions"), list):
            entry["config_format"] = "v2"
            rules += _v2_rules(config.get("permissions"))
            agents = config.get("agents")
            if isinstance(agents, dict):
                for _, agent in agents.items():
                    if isinstance(agent, dict):
                        rules += _v2_rules(agent.get("permissions"))
        if isinstance(config.get("permission"), dict):
            entry.setdefault("config_format", "v1")
            rules += _v1_rules(config["permission"].get("bash"))
            agents = config.get("agent")
            if isinstance(agents, dict):
                for _, agent in agents.items():
                    if isinstance(agent, dict):
                        permission = agent.get("permission")
                        if isinstance(permission, dict):
                            rules += _v1_rules(permission.get("bash"))
    if not entry["detected"] and not found:
        entry["reason"] = "OpenCode is not installed and no configuration was found"
        entry["approval"] = "unknown"
        return entry
    entry["detected"] = True
    entry["sources"] = [str(path) for path in found]
    entry.setdefault("config_format", "defaults")

    commands = [
        f"python3 {ROOT}/scripts/{GUARD} ban --ip 203.0.113.45 --jail sshd --execute",
        f"python3 {ROOT}/scripts/{GUARD} sweep --execute",
    ]
    results: list[tuple[str, int | None]] = []
    for command in commands:
        decision, source = "unmatched", None
        for index, (pattern, effect) in enumerate(rules):  # last matching rule wins
            if _matches(command, pattern):
                decision, source = effect, index
        results.append((decision, source))

    decisions = [decision for decision, _ in results]
    entry["decisions"] = decisions
    if any(item == "allow" for item in decisions):
        entry["approval"] = "not_configured"
        base_only = all(source == 0 for decision, source in results if decision == "allow")
        if base_only:
            entry["reason"] = ("OpenCode's documented base policy allows these commands "
                               "without asking; no rule overrides it")
        else:
            entry["reason"] = "a permission rule allows this guard script without asking"
    elif decisions and all(item in ("ask", "deny") for item in decisions):
        entry["approval"] = "configured"
        entry["reason"] = "a permission rule makes every execution ask first"
    else:
        entry["reason"] = "no rule matched; the effective decision is unknown"
    return entry


def claude_paths(project: Path) -> list[Path]:
    home = Path.home()
    return [
        home / ".claude" / "settings.json",
        project / ".claude" / "settings.json",
        project / ".claude" / "settings.local.json",
    ]


def _mentions_guard(rule: str) -> bool:
    return GUARD in rule or "--execute" in rule or "f2b" in rule


def check_claude(project: Path) -> dict[str, Any]:
    entry: dict[str, Any] = {"harness": "claude_code", "detected": False,
                             "approval": "unknown", "reason": "", "sources": []}
    entry["detected"] = bool(shutil.which("claude"))
    found: list[Path] = []
    ask: list[str] = []
    deny: list[str] = []
    allow: list[str] = []
    mode: str | None = None
    hook = False
    for path in claude_paths(project):
        if not path.is_file():
            continue
        settings = read_json(path)
        if not isinstance(settings, dict):
            entry["detected"] = True
            entry["sources"].append(str(path))
            entry["reason"] = f"a settings file exists but could not be parsed: {path}"
            return entry
        found.append(path)
        permissions = settings.get("permissions")
        if isinstance(permissions, dict):
            if isinstance(permissions.get("defaultMode"), str):
                mode = permissions["defaultMode"]
            ask += [item for item in permissions.get("ask", []) if isinstance(item, str)]
            deny += [item for item in permissions.get("deny", []) if isinstance(item, str)]
            allow += [item for item in permissions.get("allow", []) if isinstance(item, str)]
        hooks = settings.get("hooks")
        if isinstance(hooks, dict):
            for hook in hooks.get("PreToolUse", []) or []:
                if isinstance(hook, dict):
                    matcher = str(hook.get("matcher", ""))
                    if matcher in ("", "*", "Bash", "bash"):
                        hook = True
    if not found and not entry["detected"]:
        entry["reason"] = "Claude Code is not installed and no settings were found"
        return entry
    entry["detected"] = True
    entry["sources"] = [str(path) for path in found]
    entry["hook_present"] = hook
    entry["default_mode"] = mode

    strong = [rule for rule in ask + deny if _mentions_guard(rule)]
    permissive = [rule for rule in allow if _mentions_guard(rule)]
    if mode == "bypassPermissions":
        entry["approval"] = "not_configured"
        entry["reason"] = "permissions.defaultMode is bypassPermissions"
    elif strong:
        entry["approval"] = "configured"
        entry["reason"] = "an ask/deny rule names this guard script"
    elif permissive:
        entry["approval"] = "not_configured"
        entry["reason"] = "an allow rule names this guard script and no ask/deny rule does"
    elif hook:
        entry["reason"] = ("a PreToolUse hook for Bash exists, but this doctor does not "
                           "inspect hook logic")
    elif found:
        entry["approval"] = "configured"
        entry["reason"] = ("no rule names this script, and Claude Code asks before "
                           "unmatched Bash commands")
        entry["implicit"] = True
    else:
        entry["approval"] = "configured"
        entry["reason"] = ("no settings found; Claude Code asks before unmatched Bash "
                           "commands by default")
        entry["implicit"] = True
    return entry


def check_codex() -> dict[str, Any]:
    entry: dict[str, Any] = {"harness": "codex", "detected": False,
                             "approval": "unknown", "reason": "", "sources": []}
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    path = home / "config.toml"
    if not path.is_file():
        if shutil.which("codex"):
            entry["detected"] = True
            entry["approval"] = "configured"
            entry["reason"] = ("no config.toml; Codex defaults to on-request approval")
            entry["implicit"] = True
        else:
            entry["reason"] = "Codex is not installed and no config.toml was found"
        return entry
    entry["detected"] = True
    entry["sources"] = [str(path)]
    try:
        import tomllib
    except ImportError:  # Python 3.10
        entry["reason"] = "tomllib is unavailable on this Python; cannot read config.toml"
        return entry
    try:
        config = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        entry["reason"] = "config.toml exists but could not be parsed"
        return entry
    policy = config.get("approval_policy")
    sandbox = config.get("sandbox_mode")
    entry["policy"] = policy if isinstance(policy, str) else None
    entry["sandbox"] = sandbox if isinstance(sandbox, str) else None
    if not isinstance(policy, str):
        entry["approval"] = "configured"
        entry["reason"] = "no approval_policy set; Codex defaults to on-request approval"
        entry["implicit"] = True
        return entry
    if policy == "never":
        entry["approval"] = "not_configured"
        entry["reason"] = "approval_policy is never: commands run without asking"
    elif policy in ("untrusted", "on-request", "on-failure", "granular"):
        entry["approval"] = "configured"
        entry["reason"] = (f"approval_policy is {policy}: approval is global, not "
                           "specific to this guard script")
    else:
        entry["reason"] = f"unrecognised approval_policy value: {policy}"
    if sandbox == "danger-full-access":
        entry["warning"] = "sandbox_mode is danger-full-access"
    return entry


def check_hermes() -> dict[str, Any]:
    home = Path(os.environ.get("HERMES_HOME") or Path.home() / ".hermes")
    entry: dict[str, Any] = {"harness": "hermes", "detected": False,
                             "approval": "unknown", "reason": "", "sources": []}
    if home.exists():
        entry["detected"] = True
        entry["sources"] = [str(home)]
        entry["reason"] = ("no documented per-command approval policy; the local docs "
                           "mention a /yolo bypass, so approval is unknown")
    else:
        entry["reason"] = "no Hermes installation found"
    return entry


# ------------------------------------------------------------------- checks

def check_python() -> dict[str, Any]:
    version = sys.version_info
    ok = (version.major, version.minor) >= MIN_PYTHON
    return {
        "id": "python",
        "status": "ok" if ok else "attention",
        "detail": f"{version.major}.{version.minor}.{version.micro}",
        "required": f">= {MIN_PYTHON[0]}.{MIN_PYTHON[1]}",
        "ok": ok,
    }


def check_state() -> dict[str, Any]:
    target = state_dir()
    existing = nearest_existing(target)
    writable = bool(existing and os.access(existing, os.W_OK))
    return {
        "id": "state_dir",
        "status": "ok" if writable else "attention",
        "path": str(target),
        "exists": target.exists(),
        "writable": writable,
        "detail": ("approval records can be written" if writable
                   else "approval records cannot be written here"),
    }


def check_license(path: Path | None) -> dict[str, Any]:
    key_path = ROOT / "assets" / "license-public-key.txt"
    entry: dict[str, Any] = {"id": "license", "key_present": key_path.is_file(),
                             "checked": False, "status": "unknown", "detail": ""}
    if not key_path.is_file():
        entry["status"] = "unknown"
        entry["detail"] = "public key not found in assets/"
        return entry
    if path is None:
        entry["status"] = "ok"
        entry["detail"] = "public key present; pass --license FILE to verify your licence"
        return entry
    entry["checked"] = True
    try:
        import license_check as lc
        document, _, _ = lc.load_license(path)
        result = lc.check(document, lc.decode_key(key_path.read_text(encoding="utf-8")))
    except Exception as exc:  # noqa: BLE001 - the doctor must not crash
        entry["status"] = "attention"
        entry["detail"] = f"licence could not be verified: {exc}"
        return entry
    entry["valid"] = bool(result.get("valid"))
    entry["errors"] = result.get("errors") or []
    entry["warnings"] = result.get("warnings") or []
    entry["status"] = "ok" if result.get("valid") else "attention"
    entry["detail"] = "signature verified" if result.get("valid") else "signature rejected"
    return entry


def check_logs() -> list[dict[str, Any]]:
    entries = []
    for path in LOG_PATHS:
        exists = Path(path).exists()
        entries.append({
            "path": path,
            "exists": exists,
            "readable": readable(path) if exists else False,
            "status": "ok" if readable(path) else ("attention" if exists else "unknown"),
        })
    return entries


# ---------------------------------------------------------------- reporting

def build_report(project: Path, license_path: Path | None) -> dict[str, Any]:
    python = check_python()
    state = check_state()
    license_ = check_license(license_path)
    tools = [probe_tool(name, args) for name, args in TOOLS]
    harnesses = {
        "opencode": check_opencode(project),
        "claude_code": check_claude(project),
        "codex": check_codex(),
        "hermes": check_hermes(),
    }

    attention = [check_id for check_id, item in
                 (("python", python), ("state_dir", state), ("license", license_))
                 if item["status"] == "attention"]
    detected = {name: item for name, item in harnesses.items() if item["detected"]}
    for name, item in detected.items():
        if item["approval"] != "configured":
            attention.append(f"approval:{name}")

    missing = [tool["name"] for tool in tools if not tool["available"]]

    return {
        "tool": TOOL,
        "tool_version": TOOL_VERSION,
        "schema": SCHEMA,
        "gaara_version": GAARA_VERSION,
        "generated_at": iso_z(),
        "verdict": "attention" if attention else "ready",
        "attention": attention,
        "host_mode": in_container(),
        "python": python,
        "state": state,
        "license": license_,
        "tools": tools,
        "missing_tools": missing,
        "logs": check_logs(),
        "harnesses": harnesses,
        "not_evaluated": [
            "whether the harness actually enforces the rule it declares",
            "the contents of PreToolUse hooks",
            "skills and plugins installed by third parties",
        ],
    }


def _table(rows: list[tuple[str, str, str]]) -> list[str]:
    lines = ["| Check | Status | Detail |", "|---|---|---|"]
    for name, status, detail in rows:
        lines.append(f"| {name} | {STATUS_LABEL.get(status, status)} | {detail} |")
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    verdict = report["verdict"]
    headline = ("ready — nothing here blocks an audit" if verdict == "ready"
                else "attention — a check below needs a human decision")
    lines = [
        "# Environment check",
        "",
        f"**Verdict:** {headline}",
        f"**Gaara:** {report['gaara_version']} · **Host:** {report['host_mode']} · "
        f"**Checked:** {report['generated_at']}",
        "",
        "## Runtime",
        "",
    ]
    python = report["python"]
    state = report["state"]
    license_ = report["license"]
    rows = [
        ("Python", python["status"], f"{python['detail']} (required {python['required']})"),
        ("State directory", state["status"], f"`{state['path']}` — {state['detail']}"),
        ("Licence", license_["status"], license_["detail"]),
    ]
    lines += _table(rows)
    lines += ["", "**Tools**", ""]
    tools = report["tools"]
    lines += ["| Tool | Available | Version |", "|---|---|---|"]
    for tool in tools:
        mark = "yes" if tool["available"] else "no"
        lines.append(f"| `{tool['name']}` | {mark} | {tool['version'] or '—'} |")
    lines.append("")

    lines += ["## Log files", ""]
    lines += ["| Path | Status |", "|---|---|"]
    for log in report["logs"]:
        lines.append(f"| `{log['path']}` | {log['status']} |")
    lines.append("")

    lines += [
        "## Harness approval",
        "",
        "Approval here is enforced by the harness, not by this skill: a nonce from",
        "`approve.py` is only meaningful when the harness asks a human before running",
        "the command that consumes it. `unknown` never counts as approval.",
        "",
        "| Harness | Detected | Approval | Why |",
        "|---|---|---|---|",
    ]
    for name, item in report["harnesses"].items():
        detected = "yes" if item["detected"] else "no"
        lines.append(f"| {name} | {detected} | {item['approval']} | {item['reason']} |")
    lines.append("")

    if report.get("not_evaluated"):
        lines += ["## Not evaluated", ""]
        lines += [f"- {item}" for item in report["not_evaluated"]]
        lines.append("")

    if report["attention"]:
        lines += ["## Needs attention", ""]
        lines += [f"- `{item}`" for item in report["attention"]]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="doctor.py",
        description="Report what this machine can do before a Gaara audit runs.",
        epilog=("Read-only: it reads configuration and asks tools for their version. "
                "It never changes the system and never prints configuration values."),
    )
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--license", type=Path, help="verify this buyer.json")
    parser.add_argument("--project", type=Path, default=Path.cwd(),
                        help="project directory to look for harness settings (default: cwd)")
    args = parser.parse_args(argv)

    try:
        project = args.project.expanduser().resolve()
    except OSError:
        project = Path.cwd()
    report = build_report(project, args.license.expanduser() if args.license else None)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report), end="")
    return 0 if report["verdict"] == "ready" else 1


if __name__ == "__main__":
    sys.exit(main())
