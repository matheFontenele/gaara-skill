#!/usr/bin/env python3
"""harden_check.py — read-only posture audit of a Linux host.

Checks SSH, firewall, kernel, permissions, TLS, Docker, exposed ports,
UID 0 accounts and updates. Emits JSON in the contract of
references/finding-schema.md or Markdown for human reading.

Read-only. It does not install, does not change configuration, does not restart
services and never uses sudo. External commands run without a shell and with a timeout.

Usage:
    ./harden_check.py
    ./harden_check.py --format md --output /tmp/posture.md
    ./harden_check.py --write-baseline assets/baseline.json
    ./harden_check.py --baseline assets/baseline.json --format md

Exit codes:
    0  ran, no high/critical finding
    1  execution error or invalid baseline
    2  incorrect usage
    3  ran and found a high or critical finding
"""

from __future__ import annotations

import argparse
import glob
import grp
import json
import os
import platform
import pwd
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Reuses redaction, sanitization and validation from log_triage.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import log_triage as triage  # noqa: E402

SCHEMA_VERSION = triage.SCHEMA_VERSION
TOOL = "harden_check"
BASELINE_VERSION = 1
MAX_READ_BYTES = 2 * 1024 * 1024
MAX_CMD_OUTPUT = 2 * 1024 * 1024
EXCERPT_MAX = triage.EXCERPT_MAX
SEVERITY_RANK = triage.SEVERITY_RANK
SEVERITY_LABEL = triage.SEVERITY_LABEL
CONFIDENCE_RANK = triage.CONFIDENCE_RANK
REDACTION_ENABLED = True

# Ports that should not stay on 0.0.0.0/[::] without network control.
DB_PORTS = {
    1433, 1521, 3306, 3307, 5432, 5433, 6379, 9042, 9200, 9300,
    11211, 27017, 27018, 5672, 15672, 9092, 2375, 2376, 3389, 5900,
}
PUBLIC_WEB_PORTS = {22, 80, 443}

SSH_CONTROLS = {
    "permitrootlogin": ("ssh.permit_root_login", "SSH root login", 10, "high"),
    "passwordauthentication": ("ssh.password_authentication", "SSH password authentication", 10, "high"),
    "permitemptypasswords": ("ssh.permit_empty_passwords", "Empty password allowed over SSH", 15, "critical"),
    "maxauthtries": ("ssh.max_auth_tries", "SSH authentication attempt limit", 5, "medium"),
    "pubkeyauthentication": ("ssh.pubkey_authentication", "Public key authentication", 5, "medium"),
    "x11forwarding": ("ssh.x11_forwarding", "X11 forwarding over SSH", 2, "low"),
}

SSH_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "pubkeyauthentication": "yes",
    "x11forwarding": "no",
}


@dataclass
class Control:
    key: str
    title: str
    category: str
    weight: int
    severity: str
    value: str
    status: str
    source: str
    locator: str
    excerpt: str
    impact: str
    confidence: str = "high"
    action: str = "patch"
    command: str | None = None
    rollback: str | None = None
    false_positive_notes: str = ""
    not_observed: list[str] = field(default_factory=list)
    observations: dict[str, Any] = field(default_factory=dict)
    source_type: str = "code"

    @property
    def assessed(self) -> bool:
        return self.status in {"pass", "warn", "fail"}


class Host:
    """Acesso somente leitura ao host, com raiz opcional para testes/offline."""

    def __init__(self, root: Path, no_commands: bool, now: datetime) -> None:
        self.root = root.resolve()
        self.host_mode = self.root == Path("/")
        self.no_commands = no_commands or not self.host_mode
        self.now = now
        self.sources: set[str] = set()
        self.notes: list[str] = []
        self.bytes_read = 0
        self.lines_read = 0
        self.truncated = False
        if not self.host_mode:
            self.notes.append("--root mode: file ownership was not assessed; host commands were disabled")

    @property
    def can_run(self) -> bool:
        return not self.no_commands

    def path(self, virtual: str) -> Path:
        return self.root / virtual.lstrip("/")

    def read_text(self, virtual: str, max_bytes: int = MAX_READ_BYTES) -> str | None:
        path = self.path(virtual)
        if not path.is_file():
            return None
        try:
            data = path.read_bytes()
        except OSError as exc:
            self.notes.append(f"could not read {virtual}: {exc.__class__.__name__}")
            return None
        if len(data) > max_bytes:
            self.truncated = True
            data = data[:max_bytes]
            self.notes.append(f"{virtual} truncated at {max_bytes} bytes")
        self.bytes_read += len(data)
        text = data.decode("utf-8", errors="replace")
        self.lines_read += len(text.splitlines())
        self.sources.add(str(path))
        return text

    def stat_path(self, virtual: str) -> os.stat_result | None:
        path = self.path(virtual)
        try:
            result = path.stat()
        except OSError:
            return None
        self.sources.add(str(path))
        return result

    def exists(self, virtual: str) -> bool:
        return self.path(virtual).exists()

    def proc_value(self, relative: str) -> str | None:
        text = self.read_text(f"/proc/sys/{relative}")
        return text.strip() if text is not None and text.strip() else None

    def glob(self, virtual_pattern: str) -> list[Path]:
        return sorted(
            Path(item)
            for item in glob.glob(str(self.path(virtual_pattern)))
            if Path(item).exists()
        )

    def run(self, argv: list[str], timeout: int = 8) -> subprocess.CompletedProcess[str] | None:
        if self.no_commands:
            return None
        label = " ".join(argv)
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
                env={**os.environ, "LC_ALL": "C"},
            )
        except FileNotFoundError:
            return None
        except PermissionError:
            self.notes.append(f"no permission to execute {label}")
            return None
        except subprocess.TimeoutExpired:
            self.notes.append(f"{label} exceeded the {timeout}s timeout")
            return None
        except OSError as exc:
            self.notes.append(f"failed to execute {label}: {exc.__class__.__name__}")
            return None
        self.sources.add(label)
        if len(proc.stdout or "") > MAX_CMD_OUTPUT:
            self.truncated = True
            proc = subprocess.CompletedProcess(
                proc.args, proc.returncode, (proc.stdout or "")[:MAX_CMD_OUTPUT],
                (proc.stderr or "")[:MAX_CMD_OUTPUT],
            )
            self.notes.append(f"output of {label} truncated")
        return proc

    def owner(self, st: os.stat_result) -> str:
        try:
            user = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            user = str(st.st_uid)
        try:
            group = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            group = str(st.st_gid)
        return f"{user}:{group}"

    def mode(self, st: os.stat_result) -> int:
        return stat.S_IMODE(st.st_mode)


def parse_now(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _value(value: str, limit: int = 120) -> str:
    value = " ".join(str(value).split())
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _evidence(value: str) -> str:
    text = triage.sanitize(value.replace("\r", " ").replace("\n", " "))
    if REDACTION_ENABLED:
        text = triage.redact(text)
    return text[:EXCERPT_MAX]


def _control(
    *,
    key: str,
    title: str,
    category: str,
    weight: int,
    severity: str,
    status: str,
    value: str,
    source: str,
    locator: str,
    excerpt: str,
    impact: str,
    confidence: str = "high",
    action: str = "patch",
    command: str | None = None,
    rollback: str | None = None,
    false_positive_notes: str = "",
    not_observed: list[str] | None = None,
    observations: dict[str, Any] | None = None,
    source_type: str = "code",
) -> Control:
    return Control(
        key=key,
        title=title,
        category=category,
        weight=weight,
        severity=severity,
        value=_value(value),
        status=status,
        source=source,
        locator=locator,
        excerpt=_evidence(excerpt),
        impact=impact,
        confidence=confidence,
        action=action,
        command=command,
        rollback=rollback,
        false_positive_notes=false_positive_notes,
        not_observed=list(not_observed or []),
        observations=dict(observations or {}),
        source_type=source_type,
    )


def _unknown(
    key: str, title: str, category: str, weight: int, reason: str, source: str = "host"
) -> Control:
    return _control(
        key=key,
        title=title,
        category=category,
        weight=weight,
        severity="low",
        status="unknown",
        value="not assessed",
        source=source,
        locator="collection",
        excerpt=reason,
        impact="The control could not be verified; there is no conclusion about it.",
        confidence="low",
        action="investigate",
        not_observed=[reason],
    )


# ---------------------------------------------------------------- SSH

def find_sshd() -> str | None:
    found = shutil.which("sshd")
    if found:
        return found
    for candidate in ("/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"):
        if os.access(candidate, os.X_OK):
            return candidate
    return None


def parse_sshd_T(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0]:
            values[parts[0].lower()] = parts[1].strip()
    return values


def parse_sshd_config(host: Host, config: str, depth: int = 0,
                      seen: set[str] | None = None) -> tuple[dict[str, str], list[str]]:
    """Reads the global sshd configuration, honoring Include and the first value winning."""
    values: dict[str, str] = {}
    notes: list[str] = []
    if depth > 6:
        return values, ["sshd Include limit reached"]
    seen = seen or set()
    if config in seen:
        return values, [f"circular Include ignored: {config}"]
    seen.add(config)
    text = host.read_text(config)
    if text is None:
        return values, [f"could not read {config}"]

    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if key == "match":
            notes.append("Match block ignored: conditional values were not assessed")
            break
        if key == "include":
            pattern = value
            if not pattern.startswith("/"):
                pattern = "/etc/ssh/" + pattern
            files = host.glob(pattern)
            for included in files:
                try:
                    included.relative_to(host.root)
                except ValueError:
                    notes.append(f"Include outside the root ignored: {included}")
                    continue
                child, child_notes = parse_sshd_config(
                    host, "/" + str(included.relative_to(host.root)), depth + 1, seen
                )
                notes.extend(child_notes)
                for child_key, child_value in child.items():
                    values.setdefault(child_key, child_value)
            continue
        if key and key not in values:
            values[key] = value
    return values, notes


def check_ssh(host: Host, ssh_config: str | None) -> list[Control]:
    config = ssh_config or "/etc/ssh/sshd_config"
    if not config.startswith("/"):
        config = "/" + config
    values: dict[str, str] = {}
    source = ""
    source_type = "code"
    confidence = "medium"
    notes: list[str] = []

    sshd = find_sshd() if host.can_run else None
    if sshd:
        proc = host.run([sshd, "-T"], timeout=8)
        if proc is not None and proc.returncode == 0 and proc.stdout.strip():
            values = parse_sshd_T(proc.stdout)
            source = f"{sshd} -T"
            source_type = "command"
            confidence = "high"
        elif proc is not None:
            notes.append("sshd -T returned no effective configuration; using the file")
    if not values and host.path(config).is_file():
        values, parse_notes = parse_sshd_config(host, config)
        source = str(host.path(config))
        source_type = "code"
        confidence = "medium"
        notes.extend(parse_notes)

    if not values:
        reason = "sshd not installed or configuration unreadable"
        return [
            _unknown("ssh.config", "SSH configuration", "posture/ssh-config", 47, reason)
        ]

    controls: list[Control] = []
    for ssh_key, (key, title, weight, severity) in SSH_CONTROLS.items():
        explicit = ssh_key in values
        raw = values.get(ssh_key, SSH_DEFAULTS[ssh_key])
        normalized = raw.strip().lower()
        control_conf = confidence if explicit else "medium"
        note = [] if explicit else [f"{ssh_key} not explicit; OpenSSH default assumed"]
        locator = "sshd -T" if source_type == "command" else "configuration file"
        excerpt = f"{ssh_key} {raw}" + ("" if explicit else " (assumed default)")
        base = dict(
            weight=weight,
            source=source,
            locator=locator,
            excerpt=excerpt,
            confidence=control_conf,
            not_observed=note,
            source_type=source_type,
            observations={"ssh_key": ssh_key, "explicit": explicit},
        )
        common_command = (
            "cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.gaara.bak && "
            "sed -i 's/^#\\?{key}.*/{key} {want}/I' /etc/ssh/sshd_config && "
            "sshd -t && (systemctl reload ssh 2>/dev/null || systemctl reload sshd)"
        )
        common_rollback = (
            "cp -a /etc/ssh/sshd_config.gaara.bak /etc/ssh/sshd_config && "
            "(systemctl reload ssh 2>/dev/null || systemctl reload sshd)"
        )

        if ssh_key == "permitrootlogin":
            if normalized in {"no", "forced-commands-only"}:
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="pass", value=raw,
                    impact="Direct root login over SSH is restricted.", **base,
                ))
            else:
                is_warn = normalized in {"prohibit-password", "without-password"}
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity="medium" if is_warn else severity,
                    status="warn" if is_warn else "fail",
                    value=raw,
                    impact=(
                        "Root can still log in by key; a compromised key becomes direct root."
                        if is_warn else
                        "It allows direct brute force against the most privileged account."
                    ),
                    action="patch",
                    command=common_command.format(key="PermitRootLogin", want="no"),
                    rollback=common_rollback,
                    false_positive_notes="Some providers require root by key; in that case use a jump user.",
                    **base,
                ))
        elif ssh_key == "passwordauthentication":
            if normalized == "no":
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="pass", value=raw,
                    impact="Passwords are not accepted over SSH.", **base,
                ))
            else:
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="fail", value=raw,
                    impact="A weak or leaked credential allows brute force or stuffing.",
                    action="patch",
                    command=common_command.format(key="PasswordAuthentication", want="no"),
                    rollback=common_rollback,
                    false_positive_notes="Disable it only after confirming that every user has a valid key.",
                    **base,
                ))
        elif ssh_key == "permitemptypasswords":
            if normalized == "no":
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="pass", value=raw,
                    impact="Accounts without a password cannot log in over SSH.", **base,
                ))
            else:
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="fail", value=raw,
                    impact="An account without a password can log in without a credential.",
                    action="patch",
                    command=common_command.format(key="PermitEmptyPasswords", want="no"),
                    rollback=common_rollback,
                    **base,
                ))
        elif ssh_key == "maxauthtries":
            try:
                tries = int(normalized)
            except ValueError:
                tries = 99
            if tries <= 4:
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="pass", value=raw,
                    impact="Few attempts per connection reduce brute force.", **base,
                ))
            else:
                is_warn = tries <= 6
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity="low" if is_warn else severity,
                    status="warn" if is_warn else "fail",
                    value=raw,
                    impact="Many attempts per connection widen the brute-force window.",
                    action="patch",
                    command=common_command.format(key="MaxAuthTries", want="3"),
                    rollback=common_rollback,
                    **base,
                ))
        elif ssh_key == "pubkeyauthentication":
            if normalized == "yes":
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="pass", value=raw,
                    impact="Public keys can be used.", **base,
                ))
            else:
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="fail", value=raw,
                    impact="Without public keys, access tends to depend on passwords.",
                    action="patch",
                    command=common_command.format(key="PubkeyAuthentication", want="yes"),
                    rollback=common_rollback,
                    **base,
                ))
        elif ssh_key == "x11forwarding":
            if normalized == "no":
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="pass", value=raw,
                    impact="X11 forwarding is disabled.", **base,
                ))
            else:
                controls.append(_control(
                    key=key, title=title, category="posture/ssh-config",
                    severity=severity, status="warn", value=raw,
                    impact="X11 forwarding widens the SSH client attack surface.",
                    action="monitor", **base,
                ))
    return controls


# ---------------------------------------------------------------- firewall

def _ufw_enabled(host: Host) -> bool | None:
    text = host.read_text("/etc/ufw/ufw.conf")
    if text is None:
        return None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        match = re.match(r"ENABLED\s*=\s*[\"']?(yes|no)[\"']?\s*$", line, re.I)
        if match:
            return match.group(1).lower() == "yes"
    return None


def _has_iptables_input_rules(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"-P\s+INPUT\s+(DROP|REJECT)\b", stripped):
            return True
        if re.match(r"-A\s+INPUT\b", stripped) and re.search(
            r"-j\s+(DROP|REJECT)\b", stripped
        ):
            return True
    return False


def _nft_has_input_filter(text: str) -> bool:
    for block in re.findall(r"chain\s+\w+\s*\{(.*?)\}", text, re.I | re.S):
        if re.search(r"hook\s+input\b", block, re.I) and re.search(
            r"\b(?:policy\s+)?(?:drop|reject)\b", block, re.I
        ):
            return True
    return False


def check_firewall(host: Host) -> list[Control]:
    ufw_enabled = _ufw_enabled(host)
    ufw_status: str | None = None
    firewall_other = False
    details: list[str] = []
    source = "/etc/ufw/ufw.conf" if ufw_enabled is not None else "host"
    source_type = "code"

    if host.can_run:
        ufw = host.run(["ufw", "status"], timeout=5)
        if ufw is not None and ufw.returncode == 0:
            low = (ufw.stdout or "").lower()
            if "status: active" in low:
                ufw_status = "active"
            elif "status: inactive" in low:
                ufw_status = "inactive"
            if ufw_status:
                source = "ufw status"
                source_type = "command"
                details.append(f"ufw status={ufw_status}")
        elif ufw is not None and "root" in (ufw.stderr or "").lower():
            host.notes.append("ufw status requires root; effective status not confirmed without sudo")

        for service in ("firewalld",):
            proc = host.run(["systemctl", "is-active", service], timeout=3)
            if proc is not None and proc.returncode == 0 and proc.stdout.strip() == "active":
                firewall_other = True
                details.append(f"{service}=active")
                source = f"systemctl is-active {service}"
                source_type = "command"

        nft = host.run(["nft", "list", "ruleset"], timeout=5)
        if nft is not None and nft.returncode == 0:
            if _nft_has_input_filter(nft.stdout or ""):
                firewall_other = True
                details.append("nftables with an input filter")
                source = "nft list ruleset"
                source_type = "command"
        ipt = host.run(["iptables", "-S"], timeout=5)
        if ipt is not None and ipt.returncode == 0 and _has_iptables_input_rules(ipt.stdout or ""):
            firewall_other = True
            details.append("iptables with an INPUT policy/rule")
            source = "iptables -S"
            source_type = "command"

    if ufw_status == "active" or firewall_other:
        value = "active" + ("; " + "; ".join(details) if details else "")
        return [_control(
            key="firewall.enabled", title="Inbound firewall active",
            category="posture/firewall", weight=12, severity="high", status="pass",
            value=value, source=source, locator="firewall state",
            excerpt=value, impact="The host has an inbound filtering layer.",
            confidence="high" if source_type == "command" else "medium",
            source_type=source_type,
        )]

    if ufw_status is None and ufw_enabled is not None:
        configured = "ENABLED=yes" if ufw_enabled else "ENABLED=no"
        return [_unknown(
            "firewall.enabled", "Effective firewall", "posture/firewall", 12,
            f"UFW {configured}, but the effective state was not confirmed; other local/external rules were not ruled out",
            source,
        )]

    if ufw_status == "inactive" or ufw_enabled is False:
        value = "ufw disabled" if ufw_enabled is False else "ufw inactive"
        return [_control(
            key="firewall.enabled", title="UFW disabled; effective filtering not confirmed",
            category="posture/firewall", weight=12, severity="high", status="fail",
            value=value, source=source, locator="firewall state",
            excerpt=value + (f" ({'; '.join(details)})" if details else ""),
            impact=(
                "The UFW configuration/state indicates that it is disabled; "
                "this does not confirm that other local rules or external controls are absent."
            ),
            confidence="high" if ufw_status == "inactive" else "medium",
            action="investigate",
            false_positive_notes=(
                "Before planning a rule, confirm the effective filtering (UFW/nftables/iptables), "
                "the real SSH port and a console recovery path. Do not enable UFW "
                "or apply a default deny policy based on this finding alone."
            ),
            not_observed=[
                "effective filtering by other tools, cloud/security group rules, "
                "active SSH port and recovery access"
            ],
            source_type=source_type,
        )]

    return [_unknown(
        "firewall.enabled", "Inbound firewall", "posture/firewall", 12,
        "could not confirm a firewall without root and without readable rules",
    )]


# ---------------------------------------------------------------- kernel

def check_kernel(host: Host) -> list[Control]:
    controls: list[Control] = []

    aslr = host.proc_value("kernel/randomize_va_space")
    if aslr is None:
        controls.append(_unknown("kernel.aslr", "Kernel ASLR", "posture/firewall", 8,
                                 "/proc/sys/kernel/randomize_va_space not readable"))
    else:
        try:
            aslr_n = int(aslr)
        except ValueError:
            aslr_n = -1
        status = "pass" if aslr_n >= 2 else "warn" if aslr_n == 1 else "fail"
        severity = "high" if aslr_n == 0 else "medium"
        controls.append(_control(
            key="kernel.aslr", title="Kernel ASLR", category="posture/firewall",
            weight=8, severity=severity, status=status, value=aslr,
            source="/proc/sys/kernel/randomize_va_space", locator="current value",
            excerpt=f"randomize_va_space={aslr}; expected: 2",
            impact=(
                "Weak ASLR makes memory-corruption exploitation easier. The suggested command "
                "changes the value at runtime only; it does not write persistent configuration."
            ),
            action="patch",
            command="sysctl -w kernel.randomize_va_space=2",
            rollback=f"sysctl -w kernel.randomize_va_space={aslr}",
        ))

    syncookies = host.proc_value("net/ipv4/tcp_syncookies")
    if syncookies is None:
        controls.append(_unknown("net.syncookies", "SYN cookies", "posture/firewall", 4,
                                 "/proc/sys/net/ipv4/tcp_syncookies not readable"))
    else:
        controls.append(_control(
            key="net.syncookies", title="SYN cookies", category="posture/firewall",
            weight=4, severity="medium", status="pass" if syncookies in {"1", "2"} else "fail",
            value=syncookies, source="/proc/sys/net/ipv4/tcp_syncookies", locator="current value",
            excerpt=f"tcp_syncookies={syncookies}; expected: 1",
            impact=(
                "Without SYN cookies, a SYN flood can exhaust the connection queue. The suggested command "
                "changes the value at runtime only; it does not write persistent configuration."
            ),
            action="patch",
            command="sysctl -w net.ipv4.tcp_syncookies=1",
            rollback=f"sysctl -w net.ipv4.tcp_syncookies={syncookies}",
        ))

    redirects = {
        "all": host.proc_value("net/ipv4/conf/all/accept_redirects"),
        "default": host.proc_value("net/ipv4/conf/default/accept_redirects"),
    }
    conf_root = host.path("/proc/sys/net/ipv4/conf")
    if conf_root.is_dir():
        for value_path in host.glob("/proc/sys/net/ipv4/conf/*/accept_redirects"):
            interface = value_path.parent.name
            if interface in redirects:
                continue
            relative = "/" + str(value_path.relative_to(host.root))
            text = host.read_text(relative)
            redirects[interface] = text.strip() if text and text.strip() else None
    if any(value is None for value in redirects.values()):
        controls.append(_unknown("net.accept_redirects", "ICMP redirects", "posture/firewall", 5,
                                 "accept_redirects not readable on all/default or an interface"))
    else:
        bad = [name for name, value in redirects.items() if value != "0"]
        # Interface names come from /proc, but validate before embedding them in
        # copyable shell text. If an unusual name appears, withhold the command.
        safe_names = all(re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", name) for name in redirects)
        ordered_redirects = ["all", "default"] + sorted(
            name for name in redirects if name not in {"all", "default"}
        )
        redirect_command = "sysctl -w " + " ".join(
            f"net.ipv4.conf.{name}.accept_redirects=0" for name in ordered_redirects
        )
        redirect_rollback = "sysctl -w " + " ".join(
            f"net.ipv4.conf.{name}.accept_redirects={redirects[name]}"
            for name in ordered_redirects
        )
        controls.append(_control(
            key="net.accept_redirects", title="ICMP redirects", category="posture/firewall",
            weight=5, severity="medium", status="fail" if bad else "pass",
            value=", ".join(f"{name}={value}" for name, value in redirects.items()),
            source="/proc/sys/net/ipv4/conf", locator="all/default",
            excerpt=", ".join(f"{name}={value}" for name, value in redirects.items()),
            impact=(
                "ICMP redirects can divert traffic and ease MITM. The suggested command "
                "changes all/default and existing interfaces at runtime only; it does not write "
                "persistent configuration."
            ),
            action="patch" if safe_names else "investigate",
            command=redirect_command if safe_names else None,
            rollback=redirect_rollback if safe_names else None,
            false_positive_notes=(
                "The recommendation covers only interfaces present during the audit; "
                "repeat the check after creating interfaces."
                if safe_names else
                "Interface name outside the format that is safe for a copyable command; review manually."
            ),
        ))

    rp_filter = {
        "all": host.proc_value("net/ipv4/conf/all/rp_filter"),
        "default": host.proc_value("net/ipv4/conf/default/rp_filter"),
    }
    if any(value is None for value in rp_filter.values()):
        controls.append(_unknown("net.rp_filter", "Reverse path filter", "posture/firewall", 3,
                                 "rp_filter not readable on all/default"))
    else:
        bad = [name for name, value in rp_filter.items() if value == "0"]
        controls.append(_control(
            key="net.rp_filter", title="Reverse path filter", category="posture/firewall",
            weight=3, severity="low", status="fail" if bad else "pass",
            value=", ".join(f"{name}={value}" for name, value in rp_filter.items()),
            source="/proc/sys/net/ipv4/conf", locator="all/default",
            excerpt=", ".join(f"{name}={value}" for name, value in rp_filter.items()),
            impact="Without rp_filter, spoofed-source packets travel with less resistance.",
            action="monitor",
            false_positive_notes="Value 2 (loose) is acceptable on some routers; the script only fails on 0.",
        ))

    protected = {
        "hardlinks": host.proc_value("fs/protected_hardlinks"),
        "symlinks": host.proc_value("fs/protected_symlinks"),
    }
    if any(value is None for value in protected.values()):
        controls.append(_unknown("fs.protected_links", "Link protection", "posture/permissions", 5,
                                 "protected_hardlinks/symlinks not readable"))
    else:
        bad = [name for name, value in protected.items() if value != "1"]
        controls.append(_control(
            key="fs.protected_links", title="Hardlink and symlink protection",
            category="posture/permissions", weight=5, severity="medium",
            status="fail" if bad else "pass",
            value=", ".join(f"{name}={value}" for name, value in protected.items()),
            source="/proc/sys/fs", locator="protected_hardlinks/symlinks",
            excerpt=", ".join(f"{name}={value}" for name, value in protected.items()),
            impact=(
                "Predictable links in /tmp can be used to overwrite files. "
                "The suggested command changes the values at runtime only; it does not write persistent configuration."
            ),
            action="patch",
            command="sysctl -w fs.protected_hardlinks=1 fs.protected_symlinks=1",
            rollback=(
                f"sysctl -w fs.protected_hardlinks={protected['hardlinks']} "
                f"fs.protected_symlinks={protected['symlinks']}"
            ),
        ))

    kptr = host.proc_value("kernel/kptr_restrict")
    dmesg = host.proc_value("kernel/dmesg_restrict")
    if kptr is None and dmesg is None:
        controls.append(_unknown("kernel.info_leak", "Kernel information exposure",
                                 "posture/permissions", 3, "kptr_restrict/dmesg_restrict not readable"))
    else:
        bad = (kptr is not None and kptr == "0") or (dmesg is not None and dmesg == "0")
        values = f"kptr_restrict={kptr or '?'}, dmesg_restrict={dmesg or '?'}"
        controls.append(_control(
            key="kernel.info_leak", title="Kernel information exposure",
            category="posture/permissions", weight=3, severity="low",
            status="warn" if bad else "pass", value=values,
            source="/proc/sys/kernel", locator="kptr_restrict/dmesg_restrict",
            excerpt=values + "; expected: both >= 1",
            impact="Kernel addresses and dmesg ease local reconnaissance.",
            action="monitor",
        ))
    return controls


# ------------------------------------------------------------- permissions

def _perm_control(
    host: Host, key: str, title: str, virtual: str, weight: int, severity: str,
    mode_bad: bool, owner_bad: bool, expected: str, impact: str,
    command: str, rollback: str, extra_note: str = "",
) -> Control:
    st = host.stat_path(virtual)
    if st is None:
        return _unknown(key, title, "posture/permissions", weight, f"{virtual} not found")
    mode = host.mode(st)
    owner = host.owner(st)
    bad = mode_bad or owner_bad
    value = f"{virtual} mode={mode:04o} owner={owner}"
    note = [extra_note] if extra_note else []
    if not host.host_mode:
        note.append("owner not assessed in --root mode")
    return _control(
        key=key, title=title, category="posture/permissions", weight=weight,
        severity=severity, status="fail" if bad else "pass", value=value,
        source=str(host.path(virtual)), locator="mode and owner",
        excerpt=f"{value}; expected: {expected}", impact=impact,
        confidence="high" if host.host_mode else "medium",
        action="patch" if bad else "none",
        command=command if bad else None, rollback=rollback if bad else None,
        not_observed=note,
    )


def check_permissions(host: Host) -> list[Control]:
    controls: list[Control] = []

    shadow = host.stat_path("/etc/shadow")
    if shadow is None:
        controls.append(_unknown("perm.shadow", "/etc/shadow permissions",
                                 "posture/permissions", 15, "/etc/shadow not found"))
    else:
        mode = host.mode(shadow)
        unsafe = bool(mode & 0o007) or bool(mode & 0o020) or bool(mode & 0o010)
        owner_bad = host.host_mode and shadow.st_uid != 0
        try:
            shadow_gid = grp.getgrnam("shadow").gr_gid
        except KeyError:
            shadow_gid = 0
        group_bad = host.host_mode and shadow.st_gid not in {0, shadow_gid}
        bad = unsafe or owner_bad or group_bad
        controls.append(_control(
            key="perm.shadow", title="/etc/shadow permissions",
            category="posture/permissions", weight=15, severity="critical",
            status="fail" if bad else "pass",
            value=f"mode={mode:04o} owner={host.owner(shadow)}",
            source=str(host.path("/etc/shadow")), locator="mode and owner",
            excerpt=f"mode={mode:04o} owner={host.owner(shadow)}; expected: 0640 root:shadow",
            impact="A password hash readable by another user allows offline cracking.",
            confidence="high" if host.host_mode else "medium",
            action="patch" if bad else "none",
            command="cp -a /etc/shadow /etc/shadow.gaara.bak && chown root:shadow /etc/shadow && chmod 0640 /etc/shadow",
            rollback="cp -a /etc/shadow.gaara.bak /etc/shadow",
        ))

    passwd_st = host.stat_path("/etc/passwd")
    passwd_mode = host.mode(passwd_st) if passwd_st else 0o644
    controls.append(_perm_control(
        host, "perm.passwd", "/etc/passwd permissions", "/etc/passwd", 10, "critical",
        bool(passwd_mode & 0o022),
        bool(host.host_mode and passwd_st and passwd_st.st_uid != 0),
        "no group/other write access",
        "Write access to /etc/passwd allows creating or changing accounts.",
        "cp -a /etc/passwd /etc/passwd.gaara.bak && chown root:root /etc/passwd && chmod 0644 /etc/passwd",
        "cp -a /etc/passwd.gaara.bak /etc/passwd",
    ))

    group_st = host.stat_path("/etc/group")
    group_mode = host.mode(group_st) if group_st else 0o644
    controls.append(_perm_control(
        host, "perm.group", "/etc/group permissions", "/etc/group", 5, "high",
        bool(group_mode & 0o022),
        bool(host.host_mode and group_st and group_st.st_uid != 0),
        "no group/other write access",
        "Write access to /etc/group allows widening group privileges.",
        "cp -a /etc/group /etc/group.gaara.bak && chown root:root /etc/group && chmod 0644 /etc/group",
        "cp -a /etc/group.gaara.bak /etc/group",
    ))

    sudoers = host.stat_path("/etc/sudoers")
    if sudoers is None:
        controls.append(_unknown("perm.sudoers", "/etc/sudoers permissions",
                                 "posture/permissions", 6, "/etc/sudoers not found"))
    else:
        mode = host.mode(sudoers)
        critical = bool(mode & 0o022) or (host.host_mode and (sudoers.st_uid != 0 or sudoers.st_gid != 0))
        warn = mode not in (0o440, 0o400)
        controls.append(_control(
            key="perm.sudoers", title="/etc/sudoers permissions",
            category="posture/permissions", weight=6,
            severity="critical" if critical else "medium",
            status="fail" if critical else "warn" if warn else "pass",
            value=f"mode={mode:04o} owner={host.owner(sudoers)}",
            source=str(host.path("/etc/sudoers")), locator="mode and owner",
            excerpt=f"mode={mode:04o}; expected: 0440 root:root",
            impact="A writable sudoers allows escalation to root; read access widens reconnaissance.",
            confidence="high" if host.host_mode else "medium",
            action="patch" if critical or warn else "none",
            command="cp -a /etc/sudoers /etc/sudoers.gaara.bak && chown root:root /etc/sudoers && chmod 0440 /etc/sudoers",
            rollback="cp -a /etc/sudoers.gaara.bak /etc/sudoers",
            false_positive_notes="Some distributions use 0400; both are accepted.",
        ))

    root_st = host.stat_path("/root")
    if root_st is None:
        controls.append(_unknown("perm.root_home", "/root permissions",
                                 "posture/permissions", 4, "/root not found"))
    else:
        mode = host.mode(root_st)
        bad = bool(mode & 0o077) or (host.host_mode and root_st.st_uid != 0)
        controls.append(_control(
            key="perm.root_home", title="/root permissions",
            category="posture/permissions", weight=4, severity="medium",
            status="fail" if bad else "pass",
            value=f"mode={mode:04o} owner={host.owner(root_st)}",
            source=str(host.path("/root")), locator="mode and owner",
            excerpt=f"mode={mode:04o}; expected: 0700 root:root",
            impact="Other users can read files and keys from the root home directory.",
            confidence="high" if host.host_mode else "medium",
            action="patch" if bad else "none",
            command="chmod 0700 /root",
            rollback=f"chmod {mode:04o} /root",
        ))

    ssh_config = host.stat_path("/etc/ssh/sshd_config")
    if ssh_config is None:
        controls.append(_unknown("perm.sshd_config", "sshd_config permissions",
                                 "posture/permissions", 6, "sshd_config not found"))
    else:
        mode = host.mode(ssh_config)
        bad = bool(mode & 0o022) or (host.host_mode and ssh_config.st_uid != 0)
        controls.append(_control(
            key="perm.sshd_config", title="sshd_config permissions",
            category="posture/permissions", weight=6, severity="critical",
            status="fail" if bad else "pass",
            value=f"mode={mode:04o} owner={host.owner(ssh_config)}",
            source=str(host.path("/etc/ssh/sshd_config")), locator="mode and owner",
            excerpt=f"mode={mode:04o}; expected: no group/other write access",
            impact="Anyone who can write to sshd_config can enable improper login.",
            confidence="high" if host.host_mode else "medium",
            action="patch" if bad else "none",
            command="chown root:root /etc/ssh/sshd_config && chmod 0644 /etc/ssh/sshd_config",
            rollback=f"chmod {mode:04o} /etc/ssh/sshd_config",
        ))

    key_files = [p for p in host.glob("/etc/ssh/ssh_host_*_key") if p.is_file()]
    if not key_files:
        controls.append(_unknown("perm.ssh_host_keys", "SSH host private keys",
                                 "posture/permissions", 10, "no ssh_host_*_key key found"))
    else:
        bad_keys: list[str] = []
        for path in key_files:
            st = path.stat()
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o007 or mode & 0o020 or (host.host_mode and (st.st_uid != 0 or st.st_gid != 0)):
                bad_keys.append(f"{path.name} mode={mode:04o}")
        controls.append(_control(
            key="perm.ssh_host_keys", title="SSH host private keys",
            category="posture/permissions", weight=10, severity="critical",
            status="fail" if bad_keys else "pass",
            value=", ".join(bad_keys) if bad_keys else f"{len(key_files)} restricted key(s)",
            source=str(host.path("/etc/ssh")), locator="ssh_host_*_key",
            excerpt=", ".join(bad_keys) if bad_keys else "keys without access from others",
            impact="A host private key read by a third party allows impersonating the server.",
            confidence="high" if host.host_mode else "medium",
            action="patch" if bad_keys else "none",
            command="chown root:root /etc/ssh/ssh_host_*_key && chmod 0600 /etc/ssh/ssh_host_*_key",
            rollback="restore previous modes from the backup; compromised keys must be regenerated",
            not_observed=[] if host.host_mode else ["key ownership not assessed in --root mode"],
        ))

    ssl_private = host.stat_path("/etc/ssl/private")
    if ssl_private is None:
        controls.append(_unknown("perm.ssl_private", "/etc/ssl/private permissions",
                                 "posture/permissions", 6, "/etc/ssl/private not found"))
    else:
        mode = host.mode(ssl_private)
        bad = bool(mode & 0o007) or bool(mode & 0o020) or (host.host_mode and ssl_private.st_uid != 0)
        controls.append(_control(
            key="perm.ssl_private", title="/etc/ssl/private permissions",
            category="posture/permissions", weight=6, severity="high",
            status="fail" if bad else "pass",
            value=f"mode={mode:04o} owner={host.owner(ssl_private)}",
            source=str(host.path("/etc/ssl/private")), locator="mode and owner",
            excerpt=f"mode={mode:04o}; expected: 0710 root:ssl-cert",
            impact="An exposed TLS private key allows impersonating the service.",
            confidence="high" if host.host_mode else "medium",
            action="patch" if bad else "none",
            command="chown root:ssl-cert /etc/ssl/private && chmod 0710 /etc/ssl/private",
            rollback=f"chmod {mode:04o} /etc/ssl/private",
        ))
    return controls


def check_uid0(host: Host) -> list[Control]:
    text = host.read_text("/etc/passwd")
    if text is None:
        return [_unknown("accounts.uid0", "Accounts with UID 0",
                         "posture/permissions", 15, "/etc/passwd not readable")]
    extra: list[tuple[str, int, str]] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw or raw.startswith("#"):
            continue
        fields = raw.split(":")
        if len(fields) < 7:
            continue
        try:
            uid = int(fields[2])
        except ValueError:
            continue
        if uid == 0 and fields[0] != "root":
            extra.append((fields[0], number, raw))
    if not extra:
        return [_control(
            key="accounts.uid0", title="Accounts with UID 0",
            category="posture/permissions", weight=15, severity="critical", status="pass",
            value="root only", source=str(host.path("/etc/passwd")),
            locator="UID 0", excerpt="only root has UID 0",
            impact="There is no extra account with full privilege.",
            action="none",
        )]
    names = ", ".join(name for name, _, _ in extra)
    return [_control(
        key="accounts.uid0", title="Extra account with UID 0",
        category="posture/permissions", weight=15, severity="critical", status="fail",
        value=names, source=str(host.path("/etc/passwd")),
        locator="lines " + ", ".join(str(number) for _, number, _ in extra),
        excerpt="; ".join(
            f"{name} (line {number}, UID 0)" for name, number, _ in extra[:3]
        ),
        impact="Any account with UID 0 has power equivalent to root.",
        action="escalate",
        command="getent passwd 0; review the account before locking or removing it",
        rollback="not applicable: investigation-only action",
        confidence="high",
        observations={"accounts": names},
    )]


def check_app_root(host: Host, app_root: Path | None) -> list[Control]:
    if app_root is None:
        return []
    names = {".env", ".env.local", ".env.production", "wp-config.php", "config.php", "configuration.php"}
    bad: list[str] = []
    found: list[str] = []
    for name in sorted(names):
        path = app_root / name
        try:
            st = path.stat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        found.append(name)
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o007 or mode & 0o020:
            bad.append(f"{name} mode={mode:04o}")
    if not found:
        return []
    if not bad:
        return [_control(
            key="secrets.app_files", title="Application secret file permissions",
            category="posture/secrets", weight=8, severity="high", status="pass",
            value=", ".join(found), source=str(app_root), locator="configuration files",
            excerpt="secrets without access from others", impact="Secret files are not exposed.",
            action="none",
        )]
    return [_control(
        key="secrets.app_files", title="Application secret readable by others",
        category="posture/secrets", weight=8, severity="high", status="fail",
        value=", ".join(bad), source=str(app_root), locator="configuration files",
        excerpt=", ".join(bad) + "; expected: 0600 or 0640 with a restricted group",
        impact="A local user or a compromised process can read the application credentials.",
        confidence="medium", action="patch",
        command="chmod 0600 <file>  # adjust the group if the web server needs to read it",
        rollback="restore the previous mode from the backup",
        false_positive_notes="The web server may need group read access; use 0640 with a dedicated group.",
    )]


# ---------------------------------------------------------------- TLS

def _tls_configs(host: Host) -> list[tuple[str, int, str]]:
    patterns = [
        "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*",
        "/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled/*.conf",
        "/etc/apache2/conf-enabled/*.conf",
    ]
    found: list[tuple[str, int, str]] = []
    seen: set[str] = set()
    for pattern in patterns:
        for path in host.glob(pattern):
            if not path.is_file() or str(path) in seen:
                continue
            seen.add(str(path))
            text = host.read_text("/" + str(path.relative_to(host.root)), max_bytes=512 * 1024)
            if text is None:
                continue
            for number, raw in enumerate(text.splitlines(), 1):
                if "ssl_protocols" in raw.lower() or "sslprotocol" in raw.lower():
                    found.append((str(path), number, raw.strip()))
    return found


def check_tls(host: Host) -> list[Control]:
    configs = _tls_configs(host)
    if not configs:
        host.notes.append(
            "TLS: no local protocol configuration in Nginx/Apache; "
            "it may be in a proxy, CDN or container"
        )
        return [_control(
            key="tls.protocols", title="TLS protocols", category="posture/tls",
            weight=8, severity="high", status="na", value="no local TLS detected",
            source="host", locator="web configuration",
            excerpt="No ssl_protocols/SSLProtocol in local Nginx/Apache",
            impact="There is no TLS configured directly on this host.",
            action="none", confidence="low",
            not_observed=["TLS may be terminated in a proxy, CDN or container"],
        )]

    old: list[str] = []
    all_proto: list[str] = []
    modern: list[str] = []
    old_tokens = {"tlsv1", "tlsv1.0", "tlsv1.1", "sslv2", "sslv3"}
    for source, number, line in configs:
        cleaned = line.split("#", 1)[0]
        enabled: set[str] = set()
        disabled: set[str] = set()
        for sign, token in re.findall(
            r"(?i)(?<![\w-])(-?)(TLSv1(?:\.\d)?|SSLv[23]|all)\b", cleaned
        ):
            (disabled if sign == "-" else enabled).add(token.lower())
        label = f"{Path(source).name}:{number}"
        if "all" in enabled:
            if {"sslv3", "tlsv1", "tlsv1.1"} <= disabled:
                modern.append(label)
            else:
                all_proto.append(label)
        for token in sorted(enabled - {"all"}):
            if token in old_tokens:
                old.append(label)
            else:
                modern.append(label)
    source = configs[0][0]
    locator = f"line {configs[0][1]}"
    excerpt = configs[0][2]
    if old:
        return [_control(
            key="tls.protocols", title="Legacy TLS protocol enabled",
            category="posture/tls", weight=8, severity="high", status="fail",
            value=", ".join(sorted(set(old))), source=source, locator=locator,
            excerpt=excerpt,
            impact="TLS 1.0/1.1 and SSL are obsolete and vulnerable to downgrade attacks.",
            action="patch",
            command="cp -a <config> <config>.gaara.bak && edit ssl_protocols/SSLProtocol to TLSv1.2 TLSv1.3 && nginx -t/apachectl configtest && reload",
            rollback="restore the backup and reload the service",
            false_positive_notes="Very old clients may stop connecting; confirm before changing.",
        )]
    if all_proto:
        return [_control(
            key="tls.protocols", title="TLS accepts broad protocols",
            category="posture/tls", weight=8, severity="medium", status="warn",
            value=", ".join(sorted(set(all_proto))), source=source, locator=locator,
            excerpt=excerpt,
            impact="The broad directive may enable obsolete protocols depending on the version.",
            action="investigate",
        )]
    if modern:
        return [_control(
            key="tls.protocols", title="Modern TLS protocols",
            category="posture/tls", weight=8, severity="high", status="pass",
            value=", ".join(sorted(set(modern))), source=source, locator=locator,
            excerpt=excerpt, impact="Only modern TLS protocols were configured.",
            action="none",
        )]
    return [_unknown("tls.protocols", "TLS protocols", "posture/tls", 8,
                     "TLS configuration present, but no readable protocol directive")]


# --------------------------------------------------------------- Docker and ports

def parse_docker_ports(text: str) -> list[tuple[int, int, str]]:
    found: set[tuple[int, int, str]] = set()
    for match in re.finditer(r"(?:0\.0\.0\.0|\[::\]|:::):(\d+)->(\d+)/(tcp|udp)", text):
        found.add((int(match.group(1)), int(match.group(2)), match.group(3)))
    return sorted(found)


def parse_ss_listeners(text: str) -> set[int]:
    ports: set[int] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        host, port = _split_endpoint(local)
        if host in {"0.0.0.0", "::", "*", "[::]"}:
            ports.add(port)
    return ports


def _split_endpoint(local: str) -> tuple[str, int]:
    local = local.split("%", 1)[0]
    if local.startswith("["):
        host, _, rest = local.partition("]")
        host = host + "]"
        port_text = rest.lstrip(":")
    else:
        host, _, port_text = local.rpartition(":")
    try:
        port = int(port_text)
    except ValueError:
        port = 0
    return host, port


def _proc_listeners(host: Host) -> set[int]:
    ports: set[int] = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        text = host.read_text(name)
        if not text:
            continue
        for line in text.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":
                continue
            local = fields[1]
            address_hex, _, port_hex = local.rpartition(":")
            if address_hex not in {
                "00000000",  # IPv4 0.0.0.0
                "00000000000000000000000000000000",  # IPv6 ::
            }:
                continue
            try:
                ports.add(int(port_hex, 16))
            except ValueError:
                continue
    return ports


def check_docker(host: Host) -> list[Control]:
    socket_st = host.stat_path("/var/run/docker.sock")
    controls: list[Control] = []
    if socket_st is not None:
        mode = host.mode(socket_st)
        bad = bool(mode & 0o002)
        warn = bool(mode & 0o004)
        controls.append(_control(
            key="docker.socket", title="Docker socket permissions",
            category="posture/docker", weight=8,
            severity="critical" if bad else "high",
            status="fail" if bad else "warn" if warn else "pass",
            value=f"mode={mode:04o} owner={host.owner(socket_st)}",
            source=str(host.path("/var/run/docker.sock")), locator="mode and owner",
            excerpt=f"mode={mode:04o}; expected: 0660 root:docker",
            impact="Anyone with access to the Docker socket controls containers and, in practice, the host.",
            action="patch" if bad or warn else "none",
            command="chown root:docker /var/run/docker.sock && chmod 0660 /var/run/docker.sock",
            rollback=f"chmod {mode:04o} /var/run/docker.sock",
            false_positive_notes="Being in the docker group is already equivalent to root; review who is in the group.",
        ))

    docker = shutil.which("docker")
    if not docker:
        controls.append(_unknown("docker.available", "Docker", "posture/docker", 24,
                                 "docker not found; container inventory not assessed"))
        return controls

    proc = host.run(["docker", "ps", "--format", "{{json .}}"], timeout=10)
    if proc is None or proc.returncode != 0:
        controls.append(_unknown("docker.available", "Docker", "posture/docker", 24,
                                 "docker ps unavailable or without permission"))
        return controls

    port_rows: list[tuple[int, int, str]] = []
    names: list[str] = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        names.append(str(row.get("Names") or row.get("ID") or "container"))
        port_rows.extend(parse_docker_ports(str(row.get("Ports") or "")))

    published = {port for port, _, _ in port_rows}
    high = sorted(port for port in published if port in DB_PORTS)
    other = sorted(port for port in published if port not in DB_PORTS and port not in PUBLIC_WEB_PORTS)
    if high:
        controls.append(_control(
            key="docker.published_high_risk", title="Database/admin service published on all interfaces",
            category="posture/docker", weight=12, severity="high", status="fail",
            value=", ".join(str(port) for port in high),
            source="docker ps", locator="Ports", source_type="command",
            excerpt="published ports: " + ", ".join(str(port) for port in high),
            impact=(
                "The port is published on host interfaces; reachability depends "
                "on local/external rules, and that alone does not prove exposure to the internet."
            ),
            action="investigate",
            false_positive_notes=(
                "Confirm the need, the bind address, local/external firewall, VPN and authentication. "
                "Do not issue an automatic UFW block: the effective tool/firewall may be another one."
            ),
            not_observed=["effective external reachability and filtering rules"],
            observations={"containers": names, "ports": high},
        ))
    else:
        controls.append(_control(
            key="docker.published_high_risk", title="Database/admin service published on all interfaces",
            category="posture/docker", weight=12, severity="high", status="pass",
            value="no sensitive port on 0.0.0.0",
            source="docker ps", locator="Ports", source_type="command",
            excerpt="no database/admin port published", impact="Sensitive services are not published.",
            action="none",
        ))
    if other:
        controls.append(_control(
            key="docker.published_app", title="Application published on all interfaces",
            category="posture/docker", weight=4, severity="medium", status="warn",
            value=", ".join(str(port) for port in other),
            source="docker ps", locator="Ports", source_type="command",
            excerpt="published ports: " + ", ".join(str(port) for port in other),
            impact="Application reachable outside the host; it may be intentional, but it widens the surface.",
            action="investigate",
            false_positive_notes="Ports 8080/8081/8501 etc. may be the intended public access.",
            observations={"containers": names, "ports": other},
        ))
    else:
        controls.append(_control(
            key="docker.published_app", title="Application published on all interfaces",
            category="posture/docker", weight=4, severity="medium", status="pass",
            value="no application port on 0.0.0.0",
            source="docker ps", locator="Ports", source_type="command",
            excerpt="no application port published", impact="Applications are not published.",
            action="none",
        ))

    ids: list[str] = []
    # Lean re-query to inspect privileges without relying on the ps JSON.
    list_proc = host.run(["docker", "ps", "-q"], timeout=10)
    if list_proc is not None and list_proc.returncode == 0:
        ids = [line.strip() for line in list_proc.stdout.splitlines() if line.strip()]
    if ids:
        inspect = host.run(
            ["docker", "inspect", "--format",
             "{{.Name}}\t{{.HostConfig.Privileged}}\t{{.HostConfig.NetworkMode}}", *ids],
            timeout=15,
        )
        if inspect is not None and inspect.returncode == 0:
            privileged: list[str] = []
            host_network: list[str] = []
            for line in inspect.stdout.splitlines():
                parts = line.strip().split("\t")
                if len(parts) < 3:
                    continue
                name, flag, network = parts[0], parts[1].lower(), parts[2]
                if flag == "true":
                    privileged.append(name.lstrip("/"))
                if network == "host":
                    host_network.append(name.lstrip("/"))
            if privileged:
                controls.append(_control(
                    key="docker.privileged", title="Privileged container",
                    category="posture/docker", weight=8, severity="high", status="fail",
                    value=", ".join(privileged), source="docker inspect",
                    locator="HostConfig.Privileged", source_type="command",
                    excerpt="privileged containers: " + ", ".join(privileged),
                    impact="A privileged container can escape isolation and compromise the host.",
                    action="investigate",
                    false_positive_notes="Recreate the container without --privileged; confirm the need.",
                ))
            if host_network:
                controls.append(_control(
                    key="docker.host_network", title="Container on the host network",
                    category="posture/docker", weight=6, severity="high", status="fail",
                    value=", ".join(host_network), source="docker inspect",
                    locator="HostConfig.NetworkMode", source_type="command",
                    excerpt="containers with NetworkMode=host: " + ", ".join(host_network),
                    impact="The container shares the host network stack and widens the impact.",
                    action="investigate",
                ))
    return controls


def check_listening(host: Host, docker_high: set[int]) -> list[Control]:
    ports: set[int] = set()
    source = ""
    source_type = "code"
    ss_ok = False
    if host.can_run:
        proc = host.run(["ss", "-lntH"], timeout=8)
        if proc is not None and proc.returncode == 0:
            ports = parse_ss_listeners(proc.stdout or "")
            source = "ss -lntH"
            source_type = "command"
            ss_ok = True
    if not ss_ok:
        ports = _proc_listeners(host)
        source = "/proc/net/tcp{,6}" if ports else source
        source_type = "code"
    if not source:
        return [_unknown("net.listening", "Ports on all interfaces",
                         "posture/firewall", 10, "ss and /proc/net/tcp unavailable")]
    exposed = sorted(port for port in ports if port in DB_PORTS and port not in docker_high)
    if exposed:
        return [_control(
            key="net.listening", title="Database/admin port on all interfaces",
            category="posture/firewall", weight=10, severity="high", status="fail",
            value=", ".join(str(port) for port in exposed), source=source,
            locator="LISTEN 0.0.0.0/[::]", source_type=source_type,
            excerpt="ports on all interfaces: " + ", ".join(str(port) for port in exposed),
            impact=(
                "The port listens on all interfaces; reachability depends on local/external rules, "
                "and that alone does not prove exposure to the internet."
            ),
            action="investigate",
            false_positive_notes=(
                "Confirm the service, the need, the local/external firewall and VPN before choosing "
                "between restricting the bind, changing the service configuration or creating a rule."
            ),
            not_observed=["effective external reachability and filtering rules"],
        )]
    return [_control(
        key="net.listening", title="Ports on all interfaces",
        category="posture/firewall", weight=10, severity="high", status="pass",
        value="no database/admin port exposed",
        source=source, locator="LISTEN 0.0.0.0/[::]", source_type=source_type,
        excerpt="no sensitive port on all interfaces",
        impact="No direct database/admin exposure was observed.",
        action="none",
    )]


# ---------------------------------------------------------------- updates

def check_updates(host: Host) -> list[Control]:
    controls: list[Control] = []
    reboot = host.path("/run/reboot-required")
    if reboot.exists():
        controls.append(_control(
            key="updates.reboot", title="Updates awaiting reboot",
            category="posture/updates", weight=4, severity="medium", status="warn",
            value="reboot-required present", source=str(reboot),
            locator="state file", excerpt="the system signals a pending reboot",
            impact="An updated library or kernel only takes effect after a reboot.",
            action="patch",
            command="schedule a window: apt-get update && apt-get upgrade && reboot",
            rollback="keep a snapshot; a reboot has no automatic rollback",
            false_positive_notes="Confirm whether the critical service can restart.",
        ))
    else:
        controls.append(_control(
            key="updates.reboot", title="Updates awaiting reboot",
            category="posture/updates", weight=4, severity="medium", status="pass",
            value="no reboot-required", source=str(reboot),
            locator="state file", excerpt="no pending reboot signaled",
            impact="There is no local indication of an update pending a reboot.",
            action="none",
        ))

    auto_text = host.read_text("/etc/apt/apt.conf.d/20auto-upgrades")
    enabled = False
    if auto_text:
        enabled = bool(re.search(r'Unattended-Upgrade\s+"?1"?\s*;', auto_text, re.I))
    controls.append(_control(
        key="updates.unattended", title="Automatic security updates",
        category="posture/updates", weight=2, severity="low",
        status="pass" if enabled else "warn",
        value="enabled" if enabled else "not configured",
        source=str(host.path("/etc/apt/apt.conf.d/20auto-upgrades")),
        locator="APT::Periodic::Unattended-Upgrade",
        excerpt="unattended-upgrades enabled" if enabled else "configuration missing or disabled",
        impact="Without automatic updates, security fixes depend on manual action.",
        action="monitor",
        false_positive_notes="In production, automatic updates may require a controlled window.",
    ))
    return controls


# ---------------------------------------------------------------- baseline

def baseline_values(controls: list[Control]) -> dict[str, dict[str, str]]:
    return {
        control.key: {"value": control.value, "status": control.status}
        for control in sorted(controls, key=lambda item: item.key)
    }


def load_baseline(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"could not read the baseline: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("version") != BASELINE_VERSION:
        raise ValueError(f"baseline with an unsupported version (expected {BASELINE_VERSION})")
    controls = raw.get("controls")
    if not isinstance(controls, dict):
        raise ValueError("baseline without a controls object")
    normalized: dict[str, str] = {}
    for key, item in controls.items():
        if isinstance(item, dict):
            normalized[str(key)] = str(item.get("value", ""))
        else:
            normalized[str(key)] = str(item)
    return {
        "raw": raw,
        "values": normalized,
        "created_at": str(raw.get("created_at", "")),
        "host": str(raw.get("host", "")),
        "score": raw.get("score"),
    }


def write_baseline(path: Path, host: Host, score: int | None, controls: list[Control],
                   now: datetime) -> None:
    if path.is_symlink():
        raise ValueError("refusing to write the baseline to a symlink")
    parent = path.parent
    if not parent.is_dir():
        raise ValueError(f"baseline directory does not exist: {parent}")
    payload = {
        "version": BASELINE_VERSION,
        "tool": TOOL,
        "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": host_name(host),
        "score": score,
        "controls": baseline_values(controls),
    }
    data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise ValueError(f"could not open the baseline for writing: {exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), 0o600)
    except OSError as exc:
        raise ValueError(f"failed to write the baseline: {exc}") from exc


def drift_report(before: dict[str, Any], controls: list[Control], score: int | None,
                 host: Host) -> dict[str, Any]:
    after = {control.key: control for control in controls}
    items: list[dict[str, Any]] = []
    for key in sorted(set(before["values"]) | set(after)):
        old = before["values"].get(key)
        control = after.get(key)
        new = control.value if control else None
        if old == new:
            continue
        old_status = ""
        raw_controls = before["raw"].get("controls", {})
        old_item = raw_controls.get(key)
        if isinstance(old_item, dict):
            old_status = str(old_item.get("status", ""))
        new_status = control.status if control else "removed"
        if new_status in {"unknown", "na", "removed"}:
            direction = "not_assessed"
        elif old_status in {"fail", "warn"} and new_status == "pass":
            direction = "improvement"
        elif old_status == "pass" and new_status in {"fail", "warn"}:
            direction = "regression"
        else:
            direction = "change"
        items.append({
            "key": key,
            "title": control.title if control else "control removed",
            "before": old,
            "after": new,
            "before_status": old_status,
            "after_status": new_status,
            "direction": direction,
        })
    before_score = before["score"] if isinstance(before["score"], (int, float)) else None
    score_delta = None
    if isinstance(before_score, (int, float)) and isinstance(score, (int, float)):
        score_delta = round(score - before_score)
    host_note = ""
    if before["host"] and before["host"] != host_name(host):
        host_note = f"baseline created on another host: {before['host']}"
        host.notes.append(host_note)
    return {
        "baseline_created_at": before["created_at"],
        "baseline_host": before["host"],
        "score_before": before_score,
        "score_after": score,
        "score_delta": score_delta,
        "changed": len(items),
        "regressions": sum(1 for item in items if item["direction"] == "regression"),
        "improvements": sum(1 for item in items if item["direction"] == "improvement"),
        "items": items,
        "host_note": host_note,
    }


# ------------------------------------------------------------------ result

def host_name(host: Host) -> str:
    return os.environ.get("GAARA_HOST") or platform.node() or "unknown"


def run_checks(host: Host, app_root: Path | None, ssh_config: str | None) -> list[Control]:
    controls: list[Control] = []
    controls.extend(check_ssh(host, ssh_config))
    controls.extend(check_firewall(host))
    controls.extend(check_kernel(host))
    controls.extend(check_permissions(host))
    controls.extend(check_uid0(host))
    controls.extend(check_app_root(host, app_root))
    controls.extend(check_tls(host))
    controls.extend(check_docker(host))
    docker_high = {
        port
        for control in controls
        if control.key == "docker.published_high_risk" and control.status in {"fail", "warn"}
        for port in re.findall(r"\b(\d{2,5})\b", control.value)
    }
    controls.extend(check_listening(host, {int(port) for port in docker_high}))
    controls.extend(check_updates(host))
    return controls


def score_controls(controls: list[Control]) -> tuple[int | None, str, int, int, float]:
    total = sum(control.weight for control in controls if control.weight > 0)
    assessed = sum(
        control.weight for control in controls
        if control.weight > 0 and control.assessed
    )
    lost = 0.0
    for control in controls:
        if control.status == "fail":
            lost += control.weight
        elif control.status == "warn":
            lost += control.weight / 2
    if assessed == 0 or total == 0 or assessed < total * 0.4:
        return None, "insufficient", assessed, total, lost
    score = max(0, min(100, round(100 * (assessed - lost) / assessed)))
    return score, "calculated", assessed, total, lost


def finalize(host: Host, controls: list[Control], *, scan_id: str, now: datetime,
             baseline: dict[str, Any] | None = None) -> dict[str, Any]:
    ordered = sorted(
        controls,
        key=lambda item: (SEVERITY_RANK[item.severity], CONFIDENCE_RANK[item.confidence], item.key),
    )
    findings: list[dict[str, Any]] = []
    for index, control in enumerate(ordered, 1):
        if control.status not in {"fail", "warn"}:
            continue
        action = control.action
        if action not in triage.ACTIONS:
            action = "investigate"
        requires = action not in triage.NO_APPROVAL_ACTIONS
        recommendation: dict[str, Any] = {"action": action, "requires_approval": requires}
        if control.command:
            recommendation["command"] = control.command
        if control.rollback:
            recommendation["rollback"] = control.rollback
        if requires and not recommendation.get("rollback"):
            recommendation["rollback"] = "revert manually after a backup"
        finding = {
            "id": f"F-{index:03d}",
            "title": control.title,
            "category": control.category,
            "severity": control.severity,
            "confidence": control.confidence,
            "evidence": [{
                "source": control.source,
                "locator": control.locator,
                "excerpt": control.excerpt[:EXCERPT_MAX],
                "redacted": REDACTION_ENABLED,
                "source_type": control.source_type,
            }],
            "impact": control.impact,
            "recommendation": recommendation,
            "false_positive_notes": control.false_positive_notes,
            "not_observed": list(dict.fromkeys(control.not_observed)),
            "observations": {
                "key": control.key,
                "status": control.status,
                "value": control.value,
                "weight": control.weight,
                **control.observations,
            },
        }
        findings.append(finding)

    counts = {level: 0 for level in ("critical", "high", "medium", "low")}
    for item in findings:
        counts[item["severity"]] += 1
    verdict = "incident" if counts["critical"] else "attention" if counts["high"] or counts["medium"] else "stable"
    score, score_status, assessed, total, lost = score_controls(controls)
    drift = drift_report(baseline, controls, score, host) if baseline else None

    notes: list[str] = list(host.notes)
    for control in controls:
        if control.status == "unknown":
            notes.append(f"not assessed: {control.title} — {control.excerpt}")
    notes = list(dict.fromkeys(note for note in notes if note))
    sources = sorted(host.sources)
    triage.mark_origin(findings)
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "scan": {
            "id": scan_id,
            "tool": TOOL,
            "host": host_name(host),
            "started_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "finished_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "window": {
                "from": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "to": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "sources": sources,
            "limits": {
                "bytes_read": host.bytes_read,
                "lines_read": host.lines_read,
                "truncated": host.truncated,
                "controls_total": len(controls),
                "controls_assessed": sum(1 for control in controls if control.assessed),
                "assessed_weight": assessed,
                "total_weight": total,
            },
        },
        "findings": findings,
        "summary": {
            "verdict": verdict,
            "counts": counts,
            "correlations": [],
            "not_observed": notes,
            "score": score,
            "score_status": score_status,
            "score_interpretation": _score_interpretation(score),
            "assessed_weight": assessed,
            "total_weight": total,
            "lost_points": round(lost, 1),
            "baseline": {
                "path": str(baseline.get("path", "")) if baseline else None,
                "created_at": baseline["created_at"] if baseline else None,
                "host": baseline["host"] if baseline else None,
            } if baseline else None,
            "drift": drift,
        },
    }
    return result


def _score_interpretation(score: int | None) -> str:
    if score is None:
        return "not calculated: insufficient control coverage"
    if score >= 90:
        return "good posture on the controls assessed"
    if score >= 70:
        return "reasonable posture, with pending fixes"
    if score >= 40:
        return "weak posture; prioritize high/critical findings"
    return "critical posture; handle critical findings first"


# ---------------------------------------------------------------- Markdown

def render_markdown(result: dict[str, Any]) -> str:
    scan = result["scan"]
    summary = result["summary"]
    counts = summary["counts"]
    score = summary["score"]
    score_text = f"{score}/100" if score is not None else "not calculated"
    coverage = "?"
    if summary["total_weight"]:
        coverage = f"{round(100 * summary['assessed_weight'] / summary['total_weight'])}%"
    lines = [
        f"# Security posture — {scan['host']}",
        "",
        f"**Score:** {score_text} — {summary['score_interpretation']}",
        f"**Coverage:** {coverage} of the control weight",
        f"**Verdict:** {summary['verdict']}",
        f"**When:** {scan['started_at']}",
        f"**Findings:** " + " · ".join(
            f"{SEVERITY_LABEL[level].lower()} {counts[level]}"
            for level in ("critical", "high", "medium", "low")
        ),
        "",
    ]
    if summary["drift"]:
        drift = summary["drift"]
        delta = drift.get("score_delta")
        delta_text = f"{delta:+d}" if isinstance(delta, int) else "?"
        lines += [
            f"**Drift:** {drift['changed']} change(s), score {delta_text} "
            f"({drift['regressions']} regression(s), {drift['improvements']} improvement(s))",
            "",
        ]

    actionable = [
        item for item in result["findings"]
        if item["recommendation"]["action"] in {"patch", "isolate"}
    ]
    if actionable:
        lines += [
            "## Prioritized fixes (review and approve)", "",
            "| # | Fix | Sev | Weight | Action |", "|---|---|---|---|---|",
        ]
        for index, item in enumerate(actionable[:5], 1):
            lines.append(
                f"| {index} | {item['title']} | {SEVERITY_LABEL[item['severity']]} | "
                f"{item['observations'].get('weight', '?')} | {item['recommendation']['action']} |"
            )
        lines.append("")
    else:
        lines += [
            "## Prioritized fixes", "",
            "No direct fix was suggested without additional context.", "",
        ]

    needs_review = [
        item for item in result["findings"]
        if item["recommendation"]["action"] not in {"patch", "isolate"}
    ]
    if needs_review:
        lines += ["## Checks before fixing", ""]
        for item in needs_review:
            lines.append(
                f"- **{SEVERITY_LABEL[item['severity']]} — {item['title']}**: "
                f"check required before choosing the fix "
                f"(`{item['recommendation']['action']}`)."
            )
        lines.append("")

    lines += ["## Findings", ""]
    if not result["findings"]:
        lines += ["No finding above the threshold in the controls assessed.", ""]
    for item in result["findings"]:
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
        if item["recommendation"].get("command"):
            lines.append(f"  - Command: `{item['recommendation']['command']}`")
        if item["recommendation"].get("rollback"):
            lines.append(f"  - Rollback: {item['recommendation']['rollback']}")
        if item.get("false_positive_notes"):
            lines.append(f"- **False positive:** {item['false_positive_notes']}")
        for note in item.get("not_observed", []):
            lines.append(f"- **Not observed:** {note}")
        lines.append("")

    if summary["drift"]:
        drift = summary["drift"]
        lines += ["## Drift since the baseline", ""]
        if drift.get("host_note"):
            lines.append(f"> {drift['host_note']}")
            lines.append("")
        if not drift["items"]:
            lines.append("No value change since the baseline.")
        else:
            lines += ["| Control | Before | Now | Direction |", "|---|---|---|---|"]
            for item in drift["items"]:
                lines.append(
                    f"| `{item['key']}` | `{item['before']}` | `{item['after']}` | {item['direction']} |"
                )
        lines.append("")

    lines += ["## Not observed", ""]
    if summary["not_observed"]:
        lines += [f"- {note}" for note in summary["not_observed"]]
    else:
        lines.append("- nothing relevant")
    lines += [
        "",
        "> Read-only audit. No configuration was changed.",
        "> The score is heuristic and covers only the controls assessed; it is not a certification.",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- CLI

def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only posture audit of a Linux host.",
        epilog="Example: ./harden_check.py --format md --output /tmp/posture.md",
    )
    parser.add_argument("--root", type=Path, default=Path("/"),
                        help="alternative root for an offline audit (disables commands)")
    parser.add_argument("--app-root", type=Path,
                        help="application directory to check .env/config permissions")
    parser.add_argument("--ssh-config", help="sshd_config path relative to the root")
    parser.add_argument("--baseline", type=Path, help="baseline JSON to compare drift")
    parser.add_argument("--write-baseline", type=Path, help="writes the current inventory as a baseline")
    parser.add_argument("--no-commands", action="store_true", help="does not run external commands")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--output", type=Path, help="output file (default: stdout)")
    parser.add_argument("--now", help="fixes the scan instant (ISO 8601), useful for reproducibility")
    parser.add_argument("--host", default="", help="host identifier")
    parser.add_argument("--scan-id", help="scan ID (default: gaara-YYYYMMDD-0001)")
    parser.add_argument("--redact", choices=("on", "off"), default="on")
    parser.add_argument("--redact-off-reason", help="mandatory justification for --redact off")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    global REDACTION_ENABLED
    if args.redact == "off" and not args.redact_off_reason:
        print("error: --redact off requires --redact-off-reason", file=sys.stderr)
        return 2
    if args.redact == "off":
        REDACTION_ENABLED = False
        triage.REDACTION_ENABLED = False
        triage.redact = lambda text: triage.sanitize(text.replace("\r", " ").replace("\n", " "))  # noqa: E731
        print("warning: redaction disabled; do not share the output", file=sys.stderr)

    try:
        now = parse_now(args.now)
    except ValueError:
        print(f"error: invalid --now: {args.now}", file=sys.stderr)
        return 2
    if args.host:
        os.environ["GAARA_HOST"] = args.host
    root = args.root.expanduser().resolve()
    if not root.is_dir():
        print(f"error: --root is not a directory: {root}", file=sys.stderr)
        return 1
    if args.app_root is not None:
        app_root = args.app_root.expanduser().resolve()
        if not app_root.is_dir():
            print(f"error: --app-root is not a directory: {app_root}", file=sys.stderr)
            return 2
    else:
        app_root = None

    baseline = None
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
            baseline["path"] = str(args.baseline)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

    host = Host(root, args.no_commands, now)
    controls = run_checks(host, app_root, args.ssh_config)
    scan_id = args.scan_id or f"gaara-{now.strftime('%Y%m%d')}-0001"
    result = finalize(host, controls, scan_id=scan_id, now=now, baseline=baseline)

    errors = triage.validate(result)
    if errors:
        for error in errors:
            print(f"schema: {error}", file=sys.stderr)
        return 1

    if args.write_baseline:
        try:
            write_baseline(args.write_baseline, host, result["summary"]["score"], controls, now)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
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
