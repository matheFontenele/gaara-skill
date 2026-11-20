#!/usr/bin/env python3
"""approval.py — single-use, short-lived approval records for the action layer.

`f2b_guard.py` is the only script here that changes a system, and until 3.7.0
its `--approved-by` was a string the caller typed. A string cannot prove that a
human approved: an agent that can run commands can also write any name into a
flag. This module moves the evidence to a place the agent does not control in
practice — an interactive terminal.

Protocol:

1. The scanner produces a *digest* of the exact action: action name plus every
   parameter that changes what will run (IP, jail, TTL, reason, evidence, the
   due list of a sweep). Nothing about the host, nothing about the clock.
2. A human runs `approve.py` in their own terminal. It refuses when stdin is
   not a TTY, so a non-interactive call from an agent cannot mint a record even
   if it copies the exact syntax. The human sees the request and types "yes".
3. The record is written under XDG state (`~/.local/state/gaara/approvals/`,
   mode 0600, directory 0700) with a nonce, the approver name, the digest and
   an expiry of ten minutes by default.
4. `f2b_guard --execute --approval <nonce>` consumes the record: digest must
   match the action being executed, the record must be unexpired and unused.
   Consumption is atomic (an O_EXCL marker), so a second execution with the
   same nonce fails even if two processes race.

What this does and does not prove: it proves that a human, at a terminal, saw
this digest and typed yes within the last ten minutes. It does not prove the
human read the dry-run, and it does not survive a harness that hands the agent
a pseudo-terminal. The harness permission prompt remains the real boundary;
`doctor.py` reports whether that boundary is configured.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA = 1
TOOL = "approve"
DEFAULT_MINUTES = 10
MAX_MINUTES = 60
NONCE_BYTES = 18
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


class ApprovalError(Exception):
    """The approval record is missing, malformed, expired, used or mismatched."""


def iso_z(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str) -> datetime:
    text = value.strip().replace("Z", "+00:00")
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ApprovalError(f"invalid timestamp: {value}") from exc
    if moment.tzinfo is None:
        raise ApprovalError(f"timestamp without a timezone: {value}")
    return moment.astimezone(timezone.utc)


def state_dir(override: str | Path | None = None) -> Path:
    """Where approval records live; the same rule save_log_report.py uses."""
    if override:
        return Path(override).expanduser()
    env = os.environ.get("GAARA_STATE_HOME")
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base).expanduser() / "gaara"


def approvals_dir(override: str | Path | None = None) -> Path:
    return state_dir(override) / "approvals"


def digest(action: str, params: dict[str, Any]) -> str:
    """Stable hash of everything that changes what the action does.

    Sorted keys and a compact separator so that the dry-run, the request file
    and the execute path all hash the same bytes. Timestamps are deliberately
    excluded: the digest must survive the seconds between approval and action,
    and expiry is enforced by the record, not by the hash.
    """
    payload = json.dumps({"action": action, "params": params},
                         sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def new_nonce() -> str:
    # Hex on purpose: token_urlsafe can start with "-", and a nonce that looks
    # like a flag is rejected by argparse before the script ever sees it.
    return secrets.token_hex(NONCE_BYTES)


def _write_private(path: Path, content: str) -> None:
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
    except Exception:
        path.unlink(missing_ok=True)
        raise


def mint(digest_hex: str, approver: str, *, minutes: int = DEFAULT_MINUTES,
         directory: str | Path | None = None,
         now: datetime | None = None) -> dict[str, Any]:
    """Write one approval record. The caller must have verified a human TTY."""
    if not re.fullmatch(r"[0-9a-f]{64}", digest_hex or ""):
        raise ApprovalError("the digest must be 64 lowercase hexadecimal characters")
    name = (approver or "").strip()
    if not name:
        raise ApprovalError("the approver name is required")
    if len(name) > 80 or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ApprovalError("the approver name is invalid")
    if not 1 <= int(minutes) <= MAX_MINUTES:
        raise ApprovalError(f"--minutes must be between 1 and {MAX_MINUTES}")

    moment = now or datetime.now(timezone.utc)
    expires = moment + timedelta(minutes=int(minutes))
    folder = approvals_dir(directory)
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)

    nonce = new_nonce()
    record = {
        "schema": SCHEMA,
        "tool": TOOL,
        "nonce": nonce,
        "digest": digest_hex,
        "by": name,
        "issued_at": iso_z(moment),
        "expires_at": iso_z(expires),
        "consumed_at": None,
    }
    target = folder / f"{nonce}.json"
    _write_private(target, json.dumps(record, indent=2) + "\n")
    return {**record, "path": str(target)}


def write_request(path: Path, action: str, params: dict[str, Any], digest_hex: str,
                  now: datetime | None = None) -> None:
    """Write the request file a human hands to approve.py (mode 0600).

    It is only a proposal: minting still requires a TTY, and execution
    recomputes the digest from its own parameters, so editing this file
    between approval and execution cannot widen the action.
    """
    moment = now or datetime.now(timezone.utc)
    payload = {
        "schema": SCHEMA,
        "tool": "f2b_guard",
        "action": action,
        "params": params,
        "digest": digest_hex,
        "created_at": iso_z(moment),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    _write_private(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def load(nonce: str, directory: str | Path | None = None) -> dict[str, Any]:
    if not NONCE_RE.fullmatch(nonce or ""):
        raise ApprovalError("invalid approval nonce format")
    target = approvals_dir(directory) / f"{nonce}.json"
    try:
        record = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ApprovalError(
            f"no approval record for nonce {nonce}: an approval must be minted by "
            "a human in an interactive terminal (scripts/approve.py)"
        ) from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ApprovalError(f"approval record is unreadable: {exc}") from exc
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        raise ApprovalError("approval record has an unexpected schema")
    return record


def consume(nonce: str, digest_hex: str, *, directory: str | Path | None = None,
            now: datetime | None = None) -> dict[str, Any]:
    """Validate and burn one record. Raises ApprovalError on any mismatch."""
    record = load(nonce, directory)
    moment = now or datetime.now(timezone.utc)
    if record.get("digest") != digest_hex:
        raise ApprovalError(
            "this approval was minted for a different action; the parameters changed "
            "since the human approved it"
        )
    try:
        expires = parse_iso(str(record.get("expires_at")))
    except ApprovalError as exc:
        raise ApprovalError(f"approval record has an invalid expiry: {exc}") from exc
    if moment > expires:
        raise ApprovalError(f"the approval expired at {iso_z(expires)}; ask a human to approve again")

    marker = approvals_dir(directory) / f"{nonce}.used"
    try:
        _write_private(marker, iso_z(moment) + "\n")
    except FileExistsError as exc:
        raise ApprovalError("this approval was already used; each approval authorizes one action") from exc
    return {**record, "consumed_at": iso_z(moment)}


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="approve.py",
        description="Mint a single-use approval for f2b_guard.py, in an interactive terminal.",
        epilog=("Refuses when stdin is not a TTY. The record is valid for 10 minutes "
                "by default and authorizes exactly one action."),
    )
    parser.add_argument("request", nargs="?", help="request JSON written by f2b_guard --request-out")
    parser.add_argument("--digest", help="the digest printed by the dry-run (if no request file)")
    parser.add_argument("--by", help="your name as approver (prompted when omitted)")
    parser.add_argument("--minutes", type=int, default=DEFAULT_MINUTES)
    parser.add_argument("--state-dir", help="override the state directory (tests)")
    args = parser.parse_args(argv)

    if not sys.stdin.isatty():
        print("refused: approval must be typed in an interactive terminal; "
              "a non-interactive call cannot mint an approval", file=sys.stderr)
        return 2

    digest_hex = (args.digest or "").strip()
    if args.request:
        try:
            request = json.loads(Path(args.request).expanduser().read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read the request file: {exc}", file=sys.stderr)
            return 2
        if not isinstance(request, dict) or request.get("schema") != SCHEMA:
            print("error: the request file is not an approval request", file=sys.stderr)
            return 2
        recomputed = digest(str(request.get("action", "")), request.get("params") or {})
        declared = str(request.get("digest", ""))
        if recomputed != declared:
            print("refused: the request file was modified after the dry-run; "
                  "run the dry-run again", file=sys.stderr)
            return 2
        digest_hex = declared
        print(f"action   {request.get('action')}")
        for key, value in sorted((request.get("params") or {}).items()):
            print(f"  {key:<10} {json.dumps(value, ensure_ascii=False)}")
        print(f"digest   {digest_hex}")

    if not digest_hex:
        print("error: pass a request file or --digest", file=sys.stderr)
        return 2

    approver = (args.by or "").strip()
    if not approver:
        approver = input("your name as approver: ").strip()
    answer = input('type "yes" to approve this exact action: ').strip().lower()
    if answer != "yes":
        print("refused: nothing was approved", file=sys.stderr)
        return 2

    try:
        record = mint(digest_hex, approver, minutes=args.minutes, directory=args.state_dir)
    except ApprovalError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"approved by {record['by']} until {record['expires_at']} (UTC)")
    print(f"nonce: {record['nonce']}")
    print("give the nonce to the operator; it authorizes one execution of this action")
    return 0


if __name__ == "__main__":
    sys.exit(main())
