#!/usr/bin/env python3
"""f2b_guard.py — action layer for Fail2ban, with allowlist and auditing.

This is the **only** script in the skill that changes the system. It implements the
protocol in references/safe-operations.md:

- mandatory, fail-closed allowlist (invalid config = no action);
- single IP only, validated jail, present in `allowed_jails`;
- mandatory TTL, with a per-severity cap and a global 72 h cap;
- dry-run by default; `--execute` requires a single-use nonce minted in an
  interactive terminal by `approve.py` (a name typed into a flag proves nothing);
- append-only audit log in JSONL, mode 0600, with intent and result;
- unban and sweep only touch bans created by this tool;
- a scheduled sweep can run unattended, but only when the operator sets
  `allow_unattended_sweep` in the config; it removes nothing but expired bans;
- never uses a shell and never uses `sudo`.

Usage:
    ./f2b_guard.py check --jail sshd
    ./f2b_guard.py check --jail sshd --ip 203.0.113.45
    ./f2b_guard.py ban --ip 203.0.113.45 --jail sshd --severity high \
        --confidence high --reason "312 SSH failures" --evidence "auth.log:1234"
    ./f2b_guard.py ban ... --request-out /tmp/ban.json   # dry-run, writes the request
    ./approve.py /tmp/ban.json                           # human, in a terminal
    ./f2b_guard.py ban ... --execute --approval <nonce>
    ./f2b_guard.py unban --ip 203.0.113.45 --jail sshd --reason "false positive"
    ./f2b_guard.py sweep
    ./f2b_guard.py sweep --execute --approval <nonce>
    ./f2b_guard.py sweep --execute          # only with allow_unattended_sweep in the config

Exit codes:
    0  success (or a valid dry-run)
    1  execution, client, verification or audit error
    2  policy refusal or incorrect usage
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import approval  # noqa: E402

TOOL = "f2b_guard"
TOOL_VERSION = "1.0"
CONFIG_VERSION = 1
HARD_MAX_TTL = 72 * 3600
MAX_REASON = 500
MAX_EVIDENCE = 1000
MAX_DETAIL = 1000
MAX_APPROVER = 64
MAX_SWEEP_HARD = 100
JAIL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

REQUIRED_ALLOWLIST = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fe80::/10",
    "224.0.0.0/4",
    "ff00::/8",
    "fc00::/7",
)
DEFAULT_TTL = {"medium": 3600, "high": 86400, "max": HARD_MAX_TTL}
SEVERITY_MAX = {"medium": 4 * 3600, "high": HARD_MAX_TTL, "critical": HARD_MAX_TTL}
KNOWN_CONFIG_KEYS = {
    "version", "client", "socket", "timeout", "allowed_jails", "allowlist",
    "protected_ips", "operator_ips", "ttl", "max_sweep", "audit_path",
    "allow_unattended_sweep",
}
UNATTENDED_APPROVER = "unattended-sweep"
KNOWN_TTL_KEYS = {"medium", "high", "max"}
STATUS_LABEL = {
    "planned": "planned (nothing was changed)",
    "ok": "executed and verified",
    "error": "error",
    "refused": "refused by policy",
    "already_banned": "was already banned — nothing to do",
    "not_banned": "was not banned — state already compliant",
    "blocked": "blocked by policy",
}


# ------------------------------------------------------------- exceptions

class ConfigError(Exception):
    """Missing, unreadable or invalid configuration."""


class PolicyError(Exception):
    """The action violates the allowlist, TTL, scope or approval protocol."""


class AuditError(Exception):
    """The audit trail could not be read or written safely."""


class ClientError(Exception):
    """The Fail2ban client failed, does not exist or returned unexpected output."""


# -------------------------------------------------------------------- time

def parse_iso(value: str, field_name: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise PolicyError(f"{field_name} is invalid: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def iso_z(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_duration(value: str) -> int:
    text = value.strip().lower()
    match = re.fullmatch(r"(\d+)([smhd])", text)
    if match:
        amount, unit = int(match.group(1)), match.group(2)
        factor = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        seconds = amount * factor
    elif text.isdigit():
        seconds = int(text)
    else:
        raise PolicyError(f"Invalid TTL: {value!r} (use 900, 30m, 4h or 1d)")
    if seconds <= 0:
        raise PolicyError("TTL must be greater than zero; a permanent ban is forbidden")
    return seconds


def format_duration(seconds: int) -> str:
    if seconds % 86400 == 0:
        return f"{seconds // 86400}d"
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


# ----------------------------------------------------------- data and redaction

_SECRET_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
     "[PRIVATE-KEY]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|client[_-]?secret)"
                r"\s*[=:]\s*(\"[^\"]*\"|'[^']*'|\S+)"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)(--?(?:password|passwd|token|secret|api[_-]?key|access[_-]?key))\s+(\S+)"),
     r"\1 [REDACTED]"),
    (re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*[^\r\n]+"),
     r"\1: [REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "[JWT]"),
    (re.compile(r"://[^/\s:@]+:[^/\s@]+@"), "://[REDACTED]@"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "[EMAIL]"),
]


def sanitize(text: str) -> str:
    """Neutralizes control characters coming from config, argv or the client."""
    out: list[str] = []
    for char in text.replace("\r", " ").replace("\n", " "):
        code = ord(char)
        if char == "\t":
            out.append(" ")
        elif code < 32 or code == 127:
            out.append(f"\\x{code:02x}")
        else:
            out.append(char)
    return "".join(out)


def redact(text: str, limit: int = MAX_DETAIL) -> str:
    value = str(text)
    for pattern, replacement in _SECRET_RULES:
        value = pattern.sub(replacement, value)
    value = sanitize(value)
    if len(value) > limit:
        value = value[:limit].rstrip() + "... [TRUNCATED]"
    return value


def safe_detail(*parts: str) -> str:
    joined = " ".join(part.strip() for part in parts if part and part.strip())
    return redact(joined, MAX_DETAIL)


# ---------------------------------------------------------------- policy

@dataclass
class Config:
    path: Path
    client: str
    socket: str | None
    timeout: int
    allowed_jails: tuple[str, ...]
    allowlist: tuple[ipaddress._BaseNetwork, ...]
    protected_ips: tuple[ipaddress._BaseNetwork, ...]
    operator_ips: tuple[ipaddress._BaseNetwork, ...]
    ttl_medium: int
    ttl_high: int
    max_ttl: int
    max_sweep: int
    allow_unattended_sweep: bool
    audit_path: Path

    def client_argv(self, args: Sequence[str]) -> list[str]:
        argv = [self.client]
        if self.socket:
            argv += ["-s", self.socket]
        return argv + list(args)


def _parse_networks(values: Any, field_name: str) -> tuple[ipaddress._BaseNetwork, ...]:
    if not isinstance(values, list):
        raise ConfigError(f"{field_name} must be a list")
    networks: list[ipaddress._BaseNetwork] = []
    for index, raw in enumerate(values, 1):
        if not isinstance(raw, str) or not raw.strip():
            raise ConfigError(f"{field_name}[{index}] must be an IP or CIDR as text")
        text = raw.strip()
        try:
            network = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            raise ConfigError(f"{field_name}[{index}] is invalid: {text!r}") from exc
        if network.prefixlen == 0:
            raise ConfigError(f"{field_name}[{index}] cannot be 0.0.0.0/0 or ::/0")
        networks.append(network)
    return tuple(networks)


def load_config(path: Path) -> Config:
    if not path.exists():
        raise ConfigError(
            f"config not found: {path}. Copy assets/config.example.json to "
            "assets/config.json and review allowlist/audit_path."
        )
    if path.is_symlink():
        raise ConfigError(f"config cannot be a symlink: {path}")
    try:
        if path.stat().st_size > 64 * 1024:
            raise ConfigError(f"config too large (64 KiB limit): {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"could not read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {path}: line {exc.lineno}, column {exc.colno}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("the config root must be a JSON object")

    unknown = sorted(set(raw) - KNOWN_CONFIG_KEYS)
    if unknown:
        raise ConfigError(f"unknown keys in the config: {', '.join(unknown)}")
    missing = sorted({"version", "client", "allowed_jails", "allowlist", "audit_path"} - set(raw))
    if missing:
        raise ConfigError(f"missing required keys: {', '.join(missing)}")
    if raw["version"] != CONFIG_VERSION or isinstance(raw["version"], bool):
        raise ConfigError(f"version must be {CONFIG_VERSION}")

    client = raw["client"]
    if not isinstance(client, str) or not client.strip():
        raise ConfigError("client must be a path or an executable name")
    if any(ch in client for ch in ("\x00", "\n", "\r")):
        raise ConfigError("client contains an invalid character")
    if Path(client.strip()).name in {"sudo", "su", "doas", "pkexec"}:
        raise ConfigError("client cannot be a privilege elevator; use the binary or the socket")

    socket = raw.get("socket")
    if socket is not None:
        if not isinstance(socket, str) or not socket.strip():
            raise ConfigError("socket must be null or a path")
        if not os.path.isabs(socket):
            raise ConfigError("socket must be an absolute path")
        if any(ch in socket for ch in ("\x00", "\n", "\r")):
            raise ConfigError("socket contains an invalid character")

    timeout = raw.get("timeout", 10)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 60:
        raise ConfigError("timeout must be an integer between 1 and 60 seconds")

    allowed_jails = raw["allowed_jails"]
    if not isinstance(allowed_jails, list) or not allowed_jails:
        raise ConfigError("allowed_jails must be a non-empty list")
    jails: list[str] = []
    for index, jail in enumerate(allowed_jails, 1):
        if not isinstance(jail, str) or not JAIL_RE.fullmatch(jail):
            raise ConfigError(f"allowed_jails[{index}] is invalid: {jail!r}")
        if jail in jails:
            raise ConfigError(f"duplicate jail in allowed_jails: {jail}")
        jails.append(jail)

    allowlist = _parse_networks(raw["allowlist"], "allowlist")
    allowlist_text = {str(network) for network in allowlist}
    missing_ranges = [item for item in REQUIRED_ALLOWLIST if item not in allowlist_text]
    if missing_ranges:
        raise ConfigError(
            "allowlist does not contain the mandatory ranges: " + ", ".join(missing_ranges)
        )

    protected = _parse_networks(raw.get("protected_ips", []), "protected_ips")
    operator = _parse_networks(raw.get("operator_ips", []), "operator_ips")

    ttl = raw.get("ttl", DEFAULT_TTL)
    if not isinstance(ttl, dict):
        raise ConfigError("ttl must be an object")
    unknown_ttl = sorted(set(ttl) - KNOWN_TTL_KEYS)
    if unknown_ttl:
        raise ConfigError(f"unknown keys in ttl: {', '.join(unknown_ttl)}")
    merged_ttl = {**DEFAULT_TTL, **ttl}
    for key in KNOWN_TTL_KEYS:
        value = merged_ttl[key]
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ConfigError(f"ttl.{key} must be a positive integer")
    max_ttl = merged_ttl["max"]
    if max_ttl > HARD_MAX_TTL:
        raise ConfigError(f"ttl.max cannot exceed {HARD_MAX_TTL}s (72h)")
    if merged_ttl["medium"] > max_ttl or merged_ttl["high"] > max_ttl:
        raise ConfigError("ttl.medium and ttl.high cannot exceed ttl.max")

    max_sweep = raw.get("max_sweep", 10)
    if not isinstance(max_sweep, int) or isinstance(max_sweep, bool) or not 1 <= max_sweep <= MAX_SWEEP_HARD:
        raise ConfigError(f"max_sweep must be an integer between 1 and {MAX_SWEEP_HARD}")

    unattended = raw.get("allow_unattended_sweep", False)
    if not isinstance(unattended, bool):
        raise ConfigError("allow_unattended_sweep must be true or false")

    audit_path = raw["audit_path"]
    if not isinstance(audit_path, str) or not audit_path.strip():
        raise ConfigError("audit_path must be a path")
    if not os.path.isabs(audit_path):
        raise ConfigError("audit_path must be absolute")
    if any(ch in audit_path for ch in ("\x00", "\n", "\r")):
        raise ConfigError("audit_path contains an invalid character")

    return Config(
        path=path,
        client=client.strip(),
        socket=socket,
        timeout=timeout,
        allowed_jails=tuple(jails),
        allowlist=allowlist,
        protected_ips=protected,
        operator_ips=operator,
        ttl_medium=merged_ttl["medium"],
        ttl_high=merged_ttl["high"],
        max_ttl=max_ttl,
        max_sweep=max_sweep,
        allow_unattended_sweep=unattended,
        audit_path=Path(audit_path),
    )


def validate_ip(value: str) -> ipaddress._BaseAddress:
    text = value.strip()
    if "/" in text:
        raise PolicyError(f"only a single IP is allowed, not a network/CIDR: {value}")
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise PolicyError(f"invalid IP: {value!r}") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        raise PolicyError("mapped IPv6 is not allowed; use the canonical IPv4")
    return address


def validate_correlation(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not text or len(text) > 100:
        raise PolicyError("--correlation-id must have 1 to 100 characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise PolicyError("--correlation-id contains a control character")
    return text


def validate_jail_name(jail: str) -> str:
    if not JAIL_RE.fullmatch(jail):
        raise PolicyError(f"invalid jail name: {jail!r}")
    return jail


def validate_jail(config: Config, jail: str) -> str:
    validate_jail_name(jail)
    if jail not in config.allowed_jails:
        raise PolicyError(
            f"jail {jail!r} is not in allowed_jails "
            f"({', '.join(config.allowed_jails)})"
        )
    return jail


def ssh_client_ips() -> set[ipaddress._BaseAddress]:
    found: set[ipaddress._BaseAddress] = set()
    for var in ("SSH_CONNECTION", "SSH_CLIENT"):
        value = os.environ.get(var, "").strip()
        if not value:
            continue
        candidate = value.split()[0]
        try:
            found.add(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return found


def _matching_network(
    ip: ipaddress._BaseAddress,
    networks: Iterable[ipaddress._BaseNetwork],
) -> ipaddress._BaseNetwork | None:
    for network in networks:
        if network.version == ip.version and ip in network:
            return network
    return None


def target_policy(config: Config, ip: ipaddress._BaseAddress) -> dict[str, str]:
    """Returns {'allowed': 'true'|'false', 'reason': ...}. Fail-closed."""
    allow_net = _matching_network(ip, config.allowlist)
    if allow_net is not None:
        return {"allowed": "false", "reason": f"IP in the allowlist ({allow_net})",
                "ssh_session": "unknown"}

    protected_net = _matching_network(ip, config.protected_ips)
    if protected_net is not None:
        return {"allowed": "false", "reason": f"protected IP ({protected_net})",
                "ssh_session": "unknown"}

    operator_net = _matching_network(ip, config.operator_ips)
    if operator_net is not None:
        return {"allowed": "false", "reason": f"operator IP ({operator_net})",
                "ssh_session": "unknown"}

    if ip in ssh_client_ips():
        return {"allowed": "false", "reason": "it is the IP of the current SSH session",
                "ssh_session": "true"}

    return {"allowed": "true", "reason": "outside the allowlist, protected_ips and the SSH session",
            "ssh_session": "false"}


def resolve_ttl(config: Config, severity: str, raw_ttl: str | None) -> int:
    if severity == "low":
        raise PolicyError("low severity does not authorize a ban; use monitoring")
    if severity == "critical" and raw_ttl is None:
        raise PolicyError("critical severity requires an explicit --ttl (human decision)")
    if raw_ttl is None:
        ttl = config.ttl_medium if severity == "medium" else config.ttl_high
    else:
        ttl = parse_duration(raw_ttl)
    cap = min(config.max_ttl, SEVERITY_MAX[severity])
    if ttl > cap:
        raise PolicyError(
            f"TTL {format_duration(ttl)} exceeds the maximum for {severity} "
            f"({format_duration(cap)})"
        )
    return ttl


def validate_prose(value: str, field_name: str, limit: int) -> str:
    text = value.strip()
    if not text:
        raise PolicyError(f"{field_name} cannot be empty")
    if len(text) > limit:
        raise PolicyError(f"{field_name} exceeds {limit} characters")
    return text


def validate_approver(approved_by: str | None) -> str:
    """A name is only ever a label now; `authorize()` holds the actual proof."""
    if approved_by is None or not approved_by.strip():
        raise PolicyError("--approved-by with the name of the approver is required")
    approver = approved_by.strip()
    if len(approver) > MAX_APPROVER:
        raise PolicyError(f"--approved-by exceeds {MAX_APPROVER} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in approver):
        raise PolicyError("--approved-by contains a control character")
    return approver


def authorize(args: argparse.Namespace, action: str, params: dict[str, Any],
              now: datetime) -> tuple[str | None, str]:
    """Return (approver, digest); consumes the nonce when executing.

    A dry-run returns the digest so the human can approve it. A non-interactive
    caller cannot mint a nonce, so `--approved-by` alone no longer authorizes
    anything: it can only confirm the name already inside the record.
    """
    digest = approval.digest(action, params)
    if not args.execute:
        return None, digest
    nonce = (getattr(args, "approval", None) or "").strip()
    if not nonce:
        raise PolicyError(
            "--execute requires --approval <nonce>, minted by a human in an interactive "
            "terminal: python3 scripts/approve.py <request.json>"
        )
    try:
        record = approval.consume(nonce, digest, directory=args.state_dir, now=now)
    except approval.ApprovalError as exc:
        raise PolicyError(str(exc)) from exc
    approver = str(record.get("by", "")).strip()
    if args.approved_by and args.approved_by.strip() != approver:
        raise PolicyError("--approved-by does not match the approver named in the approval record")
    return validate_approver(approver), digest


def approval_block(args: argparse.Namespace, action: str, params: dict[str, Any],
                   digest: str) -> dict[str, Any]:
    block: dict[str, Any] = {
        "required": True,
        "digest": digest,
        "state_dir": str(approval.state_dir(args.state_dir)),
        "how": "python3 scripts/approve.py <request.json>, in an interactive terminal",
    }
    if args.request_out:
        path = Path(args.request_out).expanduser()
        approval.write_request(path, action, params, digest)
        block["request_path"] = str(path)
    return block


# ----------------------------------------------------------------- client

def client_available(config: Config) -> bool:
    if os.sep in config.client:
        return Path(config.client).is_file() and os.access(config.client, os.X_OK)
    return shutil.which(config.client) is not None


def run_client(config: Config, args: Sequence[str]) -> tuple[list[str], int, str, str]:
    argv = config.client_argv(args)
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=config.timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ClientError(f"client not found: {config.client}") from exc
    except PermissionError as exc:
        raise ClientError(f"no permission to execute: {config.client}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ClientError(f"client exceeded the {config.timeout}s timeout") from exc
    except OSError as exc:
        raise ClientError(f"failed to execute {config.client}: {exc}") from exc
    return argv, proc.returncode, proc.stdout or "", proc.stderr or ""


@dataclass
class JailStatus:
    jail: str
    banned: tuple[ipaddress._BaseAddress, ...]
    currently_banned: int
    raw: str


def parse_status(jail: str, output: str) -> JailStatus:
    count: int | None = None
    banned: list[ipaddress._BaseAddress] | None = None
    for line in output.splitlines():
        stripped = line.strip()
        match = re.search(r"Currently banned:\s*(\d+)\s*$", stripped)
        if match:
            count = int(match.group(1))
            continue
        marker = "Banned IP list:"
        position = stripped.find(marker)
        if position >= 0:
            tail = stripped[position + len(marker):].strip()
            parsed: list[ipaddress._BaseAddress] = []
            invalid: list[str] = []
            for token in tail.replace(",", " ").split():
                try:
                    parsed.append(ipaddress.ip_address(token))
                except ValueError:
                    invalid.append(token)
            if invalid:
                raise ClientError(
                    f"banned list with an invalid token in jail {jail}: "
                    + ", ".join(safe_detail(token) for token in invalid[:5])
                )
            banned = parsed
    if banned is None:
        if count == 0:
            banned = []
        else:
            raise ClientError(f"output without 'Banned IP list:' for jail {jail}")
    if count is None:
        count = len(banned)
    if count != len(banned):
        raise ClientError(
            f"inconsistent output for jail {jail}: "
            f"Currently banned={count}, list with {len(banned)} IP(s)"
        )
    return JailStatus(jail=jail, banned=tuple(banned), currently_banned=count, raw=output)


def get_status(config: Config, jail: str) -> JailStatus:
    _, code, stdout, stderr = run_client(config, ["status", jail])
    if code != 0:
        raise ClientError(
            f"fail2ban-client status {jail} falhou (exit {code}): {safe_detail(stderr, stdout)}"
        )
    return parse_status(jail, stdout)


# -------------------------------------------------------------------- audit

def _refuse_unsafe_audit_path(path: Path) -> None:
    if path.is_symlink():
        raise AuditError(f"audit_path cannot be a symlink: {path}")
    if path.exists() and not path.is_file():
        raise AuditError(f"audit_path is not a regular file: {path}")


def _refuse_unsafe_audit_dir(path: Path) -> None:
    parent = path.parent
    if parent.is_symlink():
        raise AuditError(f"audit directory cannot be a symlink: {parent}")
    try:
        stat_result = parent.stat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise AuditError(f"could not inspect {parent}: {exc}") from exc
    if stat_result.st_mode & 0o002 and not stat_result.st_mode & 0o1000:
        raise AuditError(f"audit directory is writable by any user: {parent}")


def prepare_audit(path: Path) -> None:
    parent = path.parent
    try:
        _refuse_unsafe_audit_dir(path)
        if not parent.exists():
            parent.mkdir(parents=True, mode=0o700)
        _refuse_unsafe_audit_path(path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
        os.chmod(path, 0o600)
    except OSError as exc:
        raise AuditError(f"could not prepare {path}: {exc}") from exc


def append_audit(path: Path, record: dict[str, Any]) -> None:
    _refuse_unsafe_audit_path(path)
    payload = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o600)
    except OSError as exc:
        raise AuditError(f"failed to write the audit log to {path}: {exc}") from exc


def record_result(
    config: Config,
    record: dict[str, Any],
    rollback: Sequence[str],
    report: dict[str, Any],
    fmt: str,
) -> bool:
    """Writes the result. If the audit log fails, warns and shows the rollback."""
    try:
        append_audit(config.audit_path, record)
        return True
    except AuditError as exc:
        message = f"the action may have been executed, but the audit log failed: {exc}"
        print(f"error: {message}", file=sys.stderr)
        if rollback:
            print(f"rollback: {shlex.join([str(item) for item in rollback])}", file=sys.stderr)
        report.update({"status": "error", "detail": safe_detail(message)})
        emit(report, fmt)
        return False


def read_audit(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    _refuse_unsafe_audit_dir(path)
    _refuse_unsafe_audit_path(path)
    records: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise AuditError(f"invalid audit log at {path}:{number}: {exc}") from exc
                if not isinstance(item, dict):
                    raise AuditError(f"invalid audit log at {path}:{number}: record is not an object")
                if item.get("tool") != TOOL:
                    continue
                records.append(item)
    except OSError as exc:
        raise AuditError(f"could not read the audit log {path}: {exc}") from exc
    return records


def active_bans(records: Sequence[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """Last verified ban per (IP, jail), closed by a confirmed unban."""
    active: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        if record.get("phase") != "result":
            continue
        action = record.get("action")
        result = record.get("result")
        ip = record.get("ip")
        jail = record.get("jail")
        if not isinstance(ip, str) or not isinstance(jail, str):
            continue
        key = (ip, jail)
        if action == "ban" and result == "ok":
            expires_at = record.get("expires_at")
            if not isinstance(expires_at, str):
                raise AuditError(f"ban without expires_at in the audit log: {ip} / {jail}")
            try:
                parse_iso(expires_at, "expires_at from the audit log")
            except PolicyError as exc:
                raise AuditError(str(exc)) from exc
            active[key] = record
        elif action == "unban" and result in ("ok", "not_banned"):
            active.pop(key, None)
    return active


def find_active_ban(
    records: Sequence[dict[str, Any]], ip: str, jail: str
) -> dict[str, Any] | None:
    return active_bans(records).get((ip, jail))


# ------------------------------------------------------------------ report

def _escape_md(value: Any) -> str:
    text = str(value).replace("\\", "\\\\")
    text = text.replace("`", "\\`").replace("|", "\\|")
    return text.replace("<", "&lt;").replace(">", "&gt;")


def _cell(value: Any) -> str:
    # Cells often contain inline code; only the pipe breaks the table.
    return str(value).replace("|", "\\|")


def _table(rows: Sequence[tuple[str, str]]) -> str:
    lines = ["| Field | Value |", "|---|---|"]
    for field_name, value in rows:
        lines.append(f"| {_cell(field_name)} | {_cell(value)} |")
    return "\n".join(lines)


def _command_block(argv: Sequence[str]) -> str:
    return "```bash\n" + shlex.join([str(item) for item in argv]) + "\n```"


def _approval_hint(report: dict[str, Any]) -> list[str]:
    """How to get this exact action approved by a human, not by a flag."""
    block = report.get("approval") or {}
    digest = str(block.get("digest", ""))
    if not digest:
        return []
    lines = [
        "## Approval required",
        "",
        "This was a simulation. To execute exactly the action above, a human must",
        "approve it in their own terminal: `--approved-by` alone authorizes nothing.",
        "",
    ]
    request_path = block.get("request_path")
    if request_path:
        lines += [
            "1. The request was written to:",
            "",
            f"   `{request_path}`",
            "",
            "2. In an interactive terminal, run:",
            "",
            "```bash",
            f"python3 scripts/approve.py {shlex.quote(str(request_path))}",
            "```",
        ]
    else:
        lines += [
            "1. Re-run this simulation with `--request-out /tmp/action.json` to write the request.",
            "",
            "2. In an interactive terminal, run:",
            "",
            "```bash",
            "python3 scripts/approve.py /tmp/action.json",
            "```",
        ]
    lines += [
        "",
        "3. Repeat the command with the nonce that human received:",
        "",
        "```bash",
        "--execute --approval <nonce>",
        "```",
        "",
        f"Digest: `{digest}`",
        "",
        "The nonce authorizes one execution of these parameters within ten minutes.",
        "If any parameter changes, the approval is refused.",
        "",
    ]
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    action = report.get("action")
    mode = report.get("mode", "")
    title = {
        "check": "Jail check",
        "ban": "IP ban",
        "unban": "IP unban",
        "sweep": "Expired-TTL sweep",
    }.get(action, action or "Report")
    lines = [f"# {title}", ""]
    if action != "check":
        mode_label = "EXECUTION" if mode == "execute" else "SIMULATION — nothing was changed on the system"
        lines += [f"**Mode:** {mode_label}", f"**Status:** {STATUS_LABEL.get(str(report.get('status')), report.get('status'))}", ""]
    else:
        lines += [f"**Status:** {STATUS_LABEL.get(str(report.get('status')), report.get('status'))}", ""]

    if action == "check":
        rows = [
            ("Jail", f"`{report.get('jail')}`"),
            ("Currently banned", str(report.get("currently_banned"))),
            ("Client", f"`{report.get('client')}`"),
            ("Config", f"`{report.get('config_path')}`"),
        ]
        if report.get("ip"):
            rows.append(("Target IP", f"`{report['ip']}`"))
            rows.append(("Is the IP banned?", "yes" if report.get("ip_banned") else "no"))
            policy = report.get("policy") or {}
            rows.append(("Ban policy", "allowed" if policy.get("allowed") == "true" else f"blocked — {policy.get('reason', '')}"))
        lines += [_table(rows), ""]
        banned = report.get("banned") or []
        lines += ["**Banned list**", ""]
        lines += [", ".join(f"`{ip}`" for ip in banned) if banned else "_(empty)_", ""]
        return "\n".join(lines).rstrip() + "\n"

    if action in ("ban", "unban"):
        rows = [
            ("IP", f"`{report.get('ip')}`"),
            ("Jail", f"`{report.get('jail')}`"),
        ]
        if action == "ban":
            rows += [
                ("Severity", str(report.get("severity"))),
                ("Confidence", str(report.get("confidence"))),
                ("TTL", f"{format_duration(report.get('ttl', 0))} ({report.get('ttl')}s)"),
                ("Expires at", f"`{report.get('expires_at')}`"),
            ]
        if report.get("ban_correlation_id"):
            rows.append(("Source ban", f"`{report['ban_correlation_id']}`"))
        if action == "ban":
            rows.append(("Allowlist", report.get("policy", {}).get("reason", "")))
        rows += [
            ("Client", f"`{report.get('client')}`"),
            ("Auditoria", f"`{report.get('audit_path')}`"),
            ("Approval", str(report.get("approved_by") or "pending")),
        ]
        if report.get("client_exit") is not None:
            rows.append(("Client exit", str(report.get("client_exit"))))
        if report.get("verified") is not None:
            rows.append(("Verified state", "yes" if report.get("verified") else "no"))
        lines += [_table(rows), ""]
        if report.get("reason"):
            lines += [f"**Reason:** {_escape_md(report['reason'])}", ""]
        if report.get("evidence"):
            lines += [f"**Evidence:** {_escape_md(report['evidence'])}", ""]
        if report.get("detail"):
            lines += [f"**Detail:** {_escape_md(report['detail'])}", ""]
        lines += ["**Exact command**", "", _command_block(report.get("command") or []), ""]
        lines += ["**Rollback**", ""]
        if report.get("rollback"):
            lines += [_command_block(report["rollback"]), ""]
        else:
            lines += ["_(none — nothing was changed)_", ""]
        if mode != "execute":
            lines += _approval_hint(report)
        return "\n".join(lines).rstrip() + "\n"

    # sweep
    mode_name = report.get("approval_mode")
    approver = str(report.get("approved_by") or "pending")
    if mode_name:
        approver = f"{approver} ({mode_name})"
    rows = [
        ("Limit of this run", str(report.get("limit"))),
        ("Expired bans found", str(report.get("due_total"))),
        ("Over the limit", str(report.get("skipped"))),
        ("Audit log", f"`{report.get('audit_path')}`"),
        ("Approval", approver),
    ]
    lines += [_table(rows), ""]
    due = report.get("due") or []
    lines += ["**Expired bans**", ""]
    if due:
        lines += ["| IP | Jail | Expired at | correlation_id |", "|---|---|---|---|"]
        for item in due:
            lines.append(f"| `{_cell(item.get('ip'))}` | `{_cell(item.get('jail'))}` | `{_cell(item.get('expires_at'))}` | `{_cell(item.get('correlation_id'))}` |")
    else:
        lines.append("_(none)_")
    lines.append("")
    results = report.get("results") or []
    if results:
        lines += ["**Results**", "", "| IP | Jail | Result | Detail |", "|---|---|---|---|"]
        for item in results:
            lines.append(
                f"| `{_cell(item.get('ip'))}` | `{_cell(item.get('jail'))}` | {_cell(STATUS_LABEL.get(str(item.get('status')), item.get('status')))} | {_cell(item.get('detail', ''))} |"
            )
        lines.append("")
    if mode != "execute":
        lines += _approval_hint(report)
    return "\n".join(lines).rstrip() + "\n"


def emit(report: dict[str, Any], fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report), end="")


# ----------------------------------------------------------------- commands

def new_correlation_id(now: datetime) -> str:
    return f"gaara-{now.strftime('%Y%m%d')}-{os.urandom(3).hex()}"


def _base_report(action: str, config: Config, mode: str) -> dict[str, Any]:
    return {
        "tool": TOOL,
        "version": TOOL_VERSION,
        "action": action,
        "mode": mode,
        "client": config.client,
        "config_path": str(config.path),
        "audit_path": str(config.audit_path),
    }


def cmd_check(args: argparse.Namespace, config: Config, now: datetime) -> int:
    jail = validate_jail(config, args.jail)
    ip = validate_ip(args.ip) if args.ip else None
    report = _base_report("check", config, "read-only")
    report.update({"jail": jail, "status": "ok"})
    try:
        status = get_status(config, jail)
    except ClientError as exc:
        report.update({"status": "error", "detail": safe_detail(str(exc))})
        emit(report, args.format)
        return 1
    report.update({
        "banned": [str(item) for item in status.banned],
        "currently_banned": status.currently_banned,
    })
    code = 0
    if ip is not None:
        policy = target_policy(config, ip)
        report.update({
            "ip": str(ip),
            "ip_banned": ip in status.banned,
            "policy": policy,
        })
        if policy["allowed"] != "true":
            report["status"] = "blocked"
            code = 2
    emit(report, args.format)
    return code


def cmd_ban(args: argparse.Namespace, config: Config, now: datetime) -> int:
    ip = validate_ip(args.ip)
    jail = validate_jail(config, args.jail)
    severity = args.severity
    if severity not in ("medium", "high", "critical"):
        raise PolicyError(f"invalid severity for a ban: {severity}")
    confidence = args.confidence
    if confidence not in ("medium", "high"):
        raise PolicyError("low confidence does not authorize a ban; investigate further")
    reason = validate_prose(args.reason, "--reason", MAX_REASON)
    evidence = validate_prose(args.evidence, "--evidence", MAX_EVIDENCE)
    ttl = resolve_ttl(config, severity, args.ttl)
    policy = target_policy(config, ip)
    if policy["allowed"] != "true":
        raise PolicyError(f"ban refused: {policy['reason']}")

    params = {"ip": str(ip), "jail": jail, "severity": severity,
              "confidence": confidence, "ttl": ttl, "reason": reason, "evidence": evidence}
    approver, digest = authorize(args, "ban", params, now)
    expires_at = now + timedelta(seconds=ttl)
    correlation = validate_correlation(args.correlation_id) or new_correlation_id(now)
    command = config.client_argv(["set", jail, "banip", str(ip)])
    rollback = config.client_argv(["set", jail, "unbanip", str(ip)])

    report = _base_report("ban", config, "execute" if args.execute else "dry-run")
    report.update({
        "status": "planned",
        "ip": str(ip),
        "jail": jail,
        "severity": severity,
        "confidence": confidence,
        "ttl": ttl,
        "expires_at": iso_z(expires_at),
        "reason": redact(reason, MAX_REASON),
        "evidence": redact(evidence, MAX_EVIDENCE),
        "policy": policy,
        "approved_by": approver,
        "approval_digest": digest,
        "approval": approval_block(args, "ban", params, digest),
        "correlation_id": correlation,
        "command": command,
        "rollback": rollback,
        "client_available": client_available(config),
    })

    if not args.execute:
        emit(report, args.format)
        return 0

    status = get_status(config, jail)
    report["banned_before"] = [str(item) for item in status.banned]
    if ip in status.banned:
        report["status"] = "already_banned"
        report["detail"] = "the IP was already banned before this action; nothing was changed"
        report["rollback"] = []
        emit(report, args.format)
        return 2

    prepare_audit(config.audit_path)
    intent = {
        "ts": iso_z(now),
        "tool": TOOL,
        "version": TOOL_VERSION,
        "phase": "intent",
        "correlation_id": correlation,
        "action": "ban",
        "ip": str(ip),
        "jail": jail,
        "severity": severity,
        "confidence": confidence,
        "ttl": ttl,
        "expires_at": iso_z(expires_at),
        "reason": redact(reason, MAX_REASON),
        "evidence": redact(evidence, MAX_EVIDENCE),
        "approved_by": approver,
        "approval_digest": digest,
        "approval_nonce": args.approval,
        "command": command,
        "rollback": rollback,
    }
    append_audit(config.audit_path, intent)

    try:
        _, code, stdout, stderr = run_client(config, ["set", jail, "banip", str(ip)])
    except ClientError as exc:
        detail = safe_detail(str(exc))
        record = {
            **intent,
            "ts": iso_z(datetime.now(timezone.utc)),
            "phase": "result",
            "result": "error",
            "detail": detail,
        }
        if not record_result(config, record, rollback, report, args.format):
            return 1
        report.update({"status": "error", "detail": detail})
        emit(report, args.format)
        return 1

    report["client_exit"] = code
    verified = False
    verify_detail = ""
    try:
        after = get_status(config, jail)
        verified = ip in after.banned
        verify_detail = "IP confirmed in the banned list" if verified else "IP does not appear in the banned list"
    except ClientError as exc:
        verify_detail = f"state not verifiable: {safe_detail(str(exc))}"

    client_detail = safe_detail((stderr or "").strip(), (stdout or "").strip())
    if code != 0 and verified:
        verify_detail += f"; client returned exit {code}, but the state confirms the ban"
    result = "ok" if verified else "error"
    detail = safe_detail(verify_detail, client_detail)
    record = {
        **intent,
        "ts": iso_z(datetime.now(timezone.utc)),
        "phase": "result",
        "result": result,
        "client_exit": code,
        "verified_banned": verified,
        "detail": detail,
    }
    if not record_result(config, record, rollback, report, args.format):
        return 1
    report.update({"status": result, "verified": verified, "detail": detail})
    emit(report, args.format)
    if code != 0 and verified:
        print(f"warning: client returned exit {code}, but the ban was confirmed", file=sys.stderr)
    return 0 if verified else 1


def cmd_unban(args: argparse.Namespace, config: Config, now: datetime) -> int:
    ip = validate_ip(args.ip)
    jail = validate_jail_name(args.jail)
    reason = validate_prose(args.reason, "--reason", MAX_REASON)

    records = read_audit(config.audit_path)
    origin = find_active_ban(records, str(ip), jail)
    if origin is None:
        raise PolicyError(
            "there is no active ban created by this tool for this IP/jail; "
            "manually unbanning an external ban is not allowed"
        )

    params = {"ip": str(ip), "jail": jail, "reason": reason}
    approver, digest = authorize(args, "unban", params, now)
    correlation = validate_correlation(args.correlation_id) or new_correlation_id(now)
    ban_correlation = str(origin.get("correlation_id", ""))
    command = config.client_argv(["set", jail, "unbanip", str(ip)])
    rollback = config.client_argv(["set", jail, "banip", str(ip)])

    report = _base_report("unban", config, "execute" if args.execute else "dry-run")
    report.update({
        "status": "planned",
        "ip": str(ip),
        "jail": jail,
        "reason": redact(reason, MAX_REASON),
        "ban_correlation_id": ban_correlation,
        "approved_by": approver,
        "approval_digest": digest,
        "approval": approval_block(args, "unban", params, digest),
        "correlation_id": correlation,
        "command": command,
        "rollback": rollback,
        "client_available": client_available(config),
    })

    if not args.execute:
        emit(report, args.format)
        return 0

    prepare_audit(config.audit_path)
    status = get_status(config, jail)
    report["banned_before"] = [str(item) for item in status.banned]
    intent = {
        "ts": iso_z(now),
        "tool": TOOL,
        "version": TOOL_VERSION,
        "phase": "intent",
        "correlation_id": correlation,
        "action": "unban",
        "ip": str(ip),
        "jail": jail,
        "ban_correlation_id": ban_correlation,
        "reason": redact(reason, MAX_REASON),
        "evidence": f"audit:{ban_correlation}",
        "approved_by": approver,
        "approval_digest": digest,
        "approval_nonce": args.approval,
        "command": command,
        "rollback": rollback,
    }

    if ip not in status.banned:
        detail = "IP was not banned; state already compliant"
        append_audit(config.audit_path, intent)
        record = {
            **intent,
            "ts": iso_z(datetime.now(timezone.utc)),
            "phase": "result",
            "result": "not_banned",
            "verified_banned": False,
            "detail": detail,
        }
        if not record_result(config, record, [], report, args.format):
            return 1
        report.update({"status": "not_banned", "verified": False, "detail": detail})
        report["rollback"] = []
        emit(report, args.format)
        return 0

    append_audit(config.audit_path, intent)
    try:
        _, code, stdout, stderr = run_client(config, ["set", jail, "unbanip", str(ip)])
    except ClientError as exc:
        detail = safe_detail(str(exc))
        record = {
            **intent,
            "ts": iso_z(datetime.now(timezone.utc)),
            "phase": "result",
            "result": "error",
            "detail": detail,
        }
        if not record_result(config, record, rollback, report, args.format):
            return 1
        report.update({"status": "error", "detail": detail})
        emit(report, args.format)
        return 1

    report["client_exit"] = code
    verified = False
    verify_detail = ""
    try:
        after = get_status(config, jail)
        verified = ip not in after.banned
        verify_detail = "IP absent from the banned list" if verified else "IP is still in the banned list"
    except ClientError as exc:
        verify_detail = f"state not verifiable: {safe_detail(str(exc))}"

    client_detail = safe_detail((stderr or "").strip(), (stdout or "").strip())
    if code != 0 and verified:
        verify_detail += f"; client returned exit {code}, but the state confirms the removal"
    result = "ok" if verified else "error"
    detail = safe_detail(verify_detail, client_detail)
    record = {
        **intent,
        "ts": iso_z(datetime.now(timezone.utc)),
        "phase": "result",
        "result": result,
        "client_exit": code,
        "verified_banned": False if verified else True,
        "detail": detail,
    }
    if not record_result(config, record, rollback, report, args.format):
        return 1
    report.update({"status": result, "verified": verified, "detail": detail})
    emit(report, args.format)
    if code != 0 and verified:
        print(f"warning: client returned exit {code}, but the removal was confirmed", file=sys.stderr)
    return 0 if verified else 1


def cmd_sweep(args: argparse.Namespace, config: Config, now: datetime) -> int:
    limit = args.limit if args.limit is not None else config.max_sweep
    if not 1 <= limit <= MAX_SWEEP_HARD:
        raise PolicyError(f"--limit must be between 1 and {MAX_SWEEP_HARD}")

    records = read_audit(config.audit_path)
    active = active_bans(records)
    due: list[dict[str, Any]] = []
    for (ip, jail), record in active.items():
        try:
            expires = parse_iso(str(record["expires_at"]), "expires_at from the audit log")
        except PolicyError as exc:
            raise AuditError(str(exc)) from exc
        if expires <= now:
            due.append({
                "ip": ip,
                "jail": jail,
                "expires_at": iso_z(expires),
                "correlation_id": str(record.get("correlation_id", "")),
            })
    due.sort(key=lambda item: (item["expires_at"], item["ip"], item["jail"]))
    due_total = len(due)
    selected = due[:limit]

    # The digest covers the exact due list: a ban that expires between
    # approval and execution changes the action, so the approval is refused
    # and the human is asked again rather than having unseen IPs removed.
    params = {"limit": limit,
              "due": [[item["ip"], item["jail"], item["expires_at"]] for item in selected]}
    digest = approval.digest("sweep", params)
    approver: str | None = None
    approval_mode: str | None = None
    if args.execute:
        nonce = (getattr(args, "approval", None) or "").strip()
        if nonce:
            approver, digest = authorize(args, "sweep", params, now)
            approval_mode = "nonce"
        elif config.allow_unattended_sweep:
            # The sweep only removes bans this tool created and whose TTL has
            # already expired, so it can only reduce blocking. A scheduled run
            # needs no human, and the audit log records the mode.
            if args.approved_by and args.approved_by.strip():
                raise PolicyError(
                    "--approved-by names a person; the unattended sweep is authorized "
                    "by configuration, not by a human, so the name would be a fiction"
                )
            approver = UNATTENDED_APPROVER
            approval_mode = "unattended"
        else:
            raise PolicyError(
                "--execute requires --approval <nonce>, minted by a human in an "
                "interactive terminal: python3 scripts/approve.py <request.json>. "
                "Set allow_unattended_sweep in the config only if a scheduled sweep may "
                "remove expired bans unattended."
            )

    report = _base_report("sweep", config, "execute" if args.execute else "dry-run")
    if approval_mode == "unattended":
        approval_info: dict[str, Any] = {
            "required": False,
            "mode": "unattended",
            "digest": digest,
            "how": "allow_unattended_sweep in the config; only bans whose TTL expired",
        }
    else:
        approval_info = {**approval_block(args, "sweep", params, digest),
                         "mode": approval_mode or "nonce"}
    report.update({
        "status": "planned",
        "approved_by": approver,
        "approval_digest": digest,
        "approval": approval_info,
        "approval_mode": approval_mode,
        "limit": limit,
        "due_total": due_total,
        "skipped": max(0, due_total - len(selected)),
        "due": selected,
        "results": [],
    })
    if not args.execute:
        emit(report, args.format)
        return 0

    if not selected:
        report["status"] = "ok"
        emit(report, args.format)
        return 0

    prepare_audit(config.audit_path)
    failures = 0
    for item in selected:
        try:
            ip = validate_ip(item["ip"])
            jail = validate_jail_name(item["jail"])
        except PolicyError as exc:
            raise AuditError(f"invalid audit log in the sweep: {exc}") from exc
        correlation = new_correlation_id(now)
        command = config.client_argv(["set", jail, "unbanip", str(ip)])
        rollback = config.client_argv(["set", jail, "banip", str(ip)])
        intent = {
            "ts": iso_z(now),
            "tool": TOOL,
            "version": TOOL_VERSION,
            "phase": "intent",
            "correlation_id": correlation,
            "action": "unban",
            "ip": str(ip),
            "jail": jail,
            "ban_correlation_id": item["correlation_id"],
            "reason": "expired TTL (sweep)",
            "evidence": f"audit:{item['correlation_id']}",
            "approved_by": approver,
            "approval_digest": digest,
            "approval_nonce": args.approval,
            "approval_mode": approval_mode,
            "command": command,
            "rollback": rollback,
        }
        try:
            status = get_status(config, jail)
        except ClientError as exc:
            detail = safe_detail(str(exc))
            append_audit(config.audit_path, intent)
            record = {
                **intent,
                "ts": iso_z(datetime.now(timezone.utc)),
                "phase": "result",
                "result": "error",
                "detail": detail,
            }
            if not record_result(config, record, [], report, args.format):
                return 1
            report["results"].append({"ip": str(ip), "jail": jail, "status": "error", "detail": detail})
            failures += 1
            continue

        if ip not in status.banned:
            detail = "IP was not banned; state already compliant"
            append_audit(config.audit_path, intent)
            record = {
                **intent,
                "ts": iso_z(datetime.now(timezone.utc)),
                "phase": "result",
                "result": "not_banned",
                "verified_banned": False,
                "detail": detail,
            }
            if not record_result(config, record, [], report, args.format):
                return 1
            report["results"].append({"ip": str(ip), "jail": jail, "status": "not_banned", "detail": detail})
            continue

        append_audit(config.audit_path, intent)
        try:
            _, code, stdout, stderr = run_client(config, ["set", jail, "unbanip", str(ip)])
        except ClientError as exc:
            detail = safe_detail(str(exc))
            record = {
                **intent,
                "ts": iso_z(datetime.now(timezone.utc)),
                "phase": "result",
                "result": "error",
                "detail": detail,
            }
            if not record_result(config, record, rollback, report, args.format):
                return 1
            report["results"].append({"ip": str(ip), "jail": jail, "status": "error", "detail": detail})
            failures += 1
            continue

        verified = False
        try:
            after = get_status(config, jail)
            verified = ip not in after.banned
            verify_detail = "IP removed and verified" if verified else "IP is still banned"
        except ClientError as exc:
            verify_detail = f"state not verifiable: {safe_detail(str(exc))}"
        client_detail = safe_detail((stderr or "").strip(), (stdout or "").strip())
        if code != 0 and verified:
            verify_detail += f"; client returned exit {code}, but the removal was confirmed"
        result = "ok" if verified else "error"
        detail = safe_detail(verify_detail, client_detail)
        record = {
            **intent,
            "ts": iso_z(datetime.now(timezone.utc)),
            "phase": "result",
            "result": result,
            "client_exit": code,
            "verified_banned": False if verified else True,
            "detail": detail,
        }
        if not record_result(config, record, rollback, report, args.format):
            return 1
        report["results"].append({
            "ip": str(ip), "jail": jail,
            "status": result if verified else "error",
            "detail": detail,
        })
        if not verified:
            failures += 1

    report["status"] = "error" if failures else "ok"
    emit(report, args.format)
    return 1 if failures else 0


# -------------------------------------------------------------------- CLI

def default_config_path() -> Path:
    env = os.environ.get("GAARA_F2B_CONFIG")
    if env:
        return Path(env).expanduser()
    return Path(__file__).resolve().parent.parent / "assets" / "config.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="f2b_guard.py",
        description="Fail2ban ban/unban/check with allowlist, TTL and auditing.",
        epilog=(
            "Dry-run is the default. To change the system: --execute --approval <nonce>, "
            "where the nonce was minted by a human in an interactive terminal with "
            "scripts/approve.py. A sweep may run without a nonce only when the config sets "
            "allow_unattended_sweep. Exit: 0 success, 1 error, 2 policy refusal."
        ),
    )
    parser.add_argument("--config", type=Path, default=default_config_path(),
                        help="JSON config (default: assets/config.json or $GAARA_F2B_CONFIG)")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--now", help="fixes the UTC instant (ISO 8601), for tests")
    parser.add_argument("--state-dir",
                        help="approval record directory (default: $GAARA_STATE_HOME or XDG state)")
    parser.add_argument("--request-out",
                        help="write the approval request JSON to this path (mode 0600)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="jail state and IP policy")
    check.add_argument("--jail", required=True)
    check.add_argument("--ip")

    ban = subparsers.add_parser("ban", help="proposes/executes a ban of one IP")
    ban.add_argument("--ip", required=True)
    ban.add_argument("--jail", required=True)
    ban.add_argument("--severity", required=True, choices=("low", "medium", "high", "critical"))
    ban.add_argument("--confidence", required=True, choices=("high", "medium", "low"))
    ban.add_argument("--reason", required=True)
    ban.add_argument("--evidence", required=True)
    ban.add_argument("--ttl", help="TTL: 900, 30m, 4h, 1d; default per severity")
    ban.add_argument("--execute", action="store_true")
    ban.add_argument("--approval", help="nonce from scripts/approve.py (required with --execute)")
    ban.add_argument("--approved-by", help="must match the approver in the record when given")
    ban.add_argument("--correlation-id")

    unban = subparsers.add_parser("unban", help="removes a ban created by this tool")
    unban.add_argument("--ip", required=True)
    unban.add_argument("--jail", required=True)
    unban.add_argument("--reason", required=True)
    unban.add_argument("--execute", action="store_true")
    unban.add_argument("--approval", help="nonce from scripts/approve.py (required with --execute)")
    unban.add_argument("--approved-by", help="must match the approver in the record when given")
    unban.add_argument("--correlation-id")

    sweep = subparsers.add_parser("sweep", help="removes expired bans created by this tool")
    sweep.add_argument("--limit", type=int)
    sweep.add_argument("--execute", action="store_true")
    sweep.add_argument("--approval",
                       help="nonce from scripts/approve.py, or omit it when the config sets "
                            "allow_unattended_sweep")
    sweep.add_argument("--approved-by",
                       help="must match the approver in the record; refused for an "
                            "unattended sweep")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config.expanduser())
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    now = datetime.now(timezone.utc)
    if args.now:
        try:
            now = parse_iso(args.now, "--now")
        except PolicyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    try:
        if args.command == "check":
            return cmd_check(args, config, now)
        if args.command == "ban":
            return cmd_ban(args, config, now)
        if args.command == "unban":
            return cmd_unban(args, config, now)
        if args.command == "sweep":
            return cmd_sweep(args, config, now)
        parser.error(f"unknown command: {args.command}")
    except PolicyError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except (AuditError, ClientError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
