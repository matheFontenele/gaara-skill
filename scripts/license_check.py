#!/usr/bin/env python3
"""license_check.py — verifies an offline Gaara license, with no network at all.

A license file is a small JSON document:

    {"payload": {...}, "signature": "<base64url Ed25519 signature>"}

The signature covers the canonical form of `payload` — `json.dumps` with sorted
keys, no whitespace and UTF-8 encoding — so the bytes that were signed can be
rebuilt on any machine, in any language. Verification uses `ed25519.py`, which
is part of this package and imports nothing outside the standard library.

What this proves: the file was signed with the private key matching the public
key used here. What it does not prove: that the copy of the skill in front of
you is unmodified — unless the license names the package digest, in which case
`--package` compares it.

Nothing is sent anywhere. There is no license server, no telemetry and no
expiry that stops the buyer from using what was already delivered: after
`updates_until` the license stays valid and only new versions stop being
covered (see `LICENSE` §5).

Usage:
    python3 license_check.py
    python3 license_check.py buyer.json
    python3 license_check.py buyer.json --key assets/license-public-key.txt
    python3 license_check.py buyer.json --package gaara-3.6.0.tar.gz
    python3 license_check.py buyer.json --json

Exit codes: 0 valid | 1 signature or terms do not hold | 2 usage or unreadable file.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Any

import ed25519

VERSION = "1.0.0"
LICENSE_FORMAT = "gaara-license/1"
PRODUCT = "gaara"
EDITIONS = {"developer": "Developer", "practice": "Practice"}
MAX_INPUT_BYTES = 1024 * 1024

REQUIRED_FIELDS = ("format", "product", "edition", "seats", "buyer",
                   "issued_at", "updates_until", "license_id")

DEFAULT_KEY = Path(__file__).resolve().parent.parent / "assets" / "license-public-key.txt"
DEFAULT_LICENSE = Path("buyer.json")

HEX_32 = re.compile(r"^[0-9a-fA-F]{64}$")


# ------------------------------------------------------------------ parsing

def canonical_payload(payload: dict[str, Any]) -> bytes:
    """The exact bytes the signature covers. Changing this breaks every license."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def decode_key(text: str) -> bytes:
    """Reads a 32-byte key from hex or base64url, ignoring `#` comments and a label."""
    tokens: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" in line:
            line = line.split(":", 1)[1].strip()
        tokens += line.split()
    if len(tokens) != 1:
        raise ValueError(f"expected one key in the file, found {len(tokens)}")
    token = tokens[0]
    if HEX_32.match(token):
        return bytes.fromhex(token)
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"the key is neither hex nor base64url: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"the key is {len(raw)} bytes, an Ed25519 key is 32")
    return raw


def decode_signature(value: str) -> bytes:
    padded = value.strip() + "=" * (-len(value.strip()) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"the signature is not base64url: {exc}") from exc
    if len(raw) != 64:
        raise ValueError(f"the signature is {len(raw)} bytes, an Ed25519 signature is 64")
    return raw


def _parse_date(value: Any, field: str, errors: list[str]) -> date | None:
    if not isinstance(value, str):
        errors.append(f"`{field}` must be a date written as YYYY-MM-DD")
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        errors.append(f"`{field}` is not a date written as YYYY-MM-DD: {value!r}")
        return None


def validate_structure(payload: Any) -> list[str]:
    """Checks the fields a license must carry, independently of the signature."""
    if not isinstance(payload, dict):
        return ["the payload is not a JSON object"]
    errors: list[str] = []
    missing = [field for field in REQUIRED_FIELDS if field not in payload]
    if missing:
        errors.append("missing field(s): " + ", ".join(missing))
        return errors

    if payload["format"] != LICENSE_FORMAT:
        errors.append(f"unsupported format {payload['format']!r}; "
                      f"this checker reads {LICENSE_FORMAT}")
    if str(payload["product"]).lower() != PRODUCT:
        errors.append(f"this is not a Gaara license: product is {payload['product']!r}")

    edition = str(payload["edition"]).lower()
    if edition not in EDITIONS:
        errors.append("`edition` must be one of: " + ", ".join(sorted(EDITIONS)))

    seats = payload["seats"]
    if isinstance(seats, bool) or not isinstance(seats, int) or seats < 1:
        errors.append("`seats` must be a whole number of at least 1")

    buyer = payload["buyer"]
    if not isinstance(buyer, str) or not buyer.strip():
        errors.append("`buyer` must name the licensee")

    license_id = payload["license_id"]
    if not isinstance(license_id, str) or not license_id.strip():
        errors.append("`license_id` must identify the license")

    issued = _parse_date(payload["issued_at"], "issued_at", errors)
    updates = _parse_date(payload["updates_until"], "updates_until", errors)
    if issued and updates and updates < issued:
        errors.append("`updates_until` is before `issued_at`")
    return errors


def load_license(path: Path) -> tuple[dict[str, Any], bytes, list[str]]:
    """Returns the document, the exact payload bytes and structural errors."""
    raw = path.read_bytes()
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"the file is larger than {MAX_INPUT_BYTES} bytes")
    document = json.loads(raw.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError("the file is not a JSON object")
    payload = document.get("payload")
    if payload is None:
        raise ValueError("the file has no `payload`")
    if not isinstance(document.get("signature"), str):
        raise ValueError("the file has no `signature`")
    return document, canonical_payload(payload), validate_structure(payload)


# ------------------------------------------------------------------ checking

def check(document: dict[str, Any], public_key: bytes, *,
          package: Path | None = None, today: date | None = None) -> dict[str, Any]:
    """Verifies one license document. Pure function: no I/O beyond `package`."""
    payload = document.get("payload") or {}
    errors = validate_structure(payload)
    warnings: list[str] = []
    result: dict[str, Any] = {"valid": False, "errors": errors, "warnings": warnings,
                              "license": summary(payload), "signature_verified": False,
                              "structure_ok": not errors, "package": None}
    if errors:
        return result

    try:
        signature = decode_signature(document["signature"])
    except ValueError as exc:
        result["errors"].append(str(exc))
        return result

    if not ed25519.verify(public_key, canonical_payload(payload), signature):
        result["errors"].append(
            "the signature does not verify against this key: the file was changed, "
            "or it was issued by a different key")
        return result
    result["signature_verified"] = True

    now = today or date.today()
    updates_until = datetime.strptime(payload["updates_until"], "%Y-%m-%d").date()
    if updates_until < now:
        warnings.append(
            f"updates ended on {payload['updates_until']}: this license still covers the "
            f"version you received, but not new versions")

    expected = str(payload.get("package_sha256") or "")
    if package is not None:
        try:
            digest = hashlib.sha256(package.read_bytes()).hexdigest()
        except OSError as exc:
            result["errors"].append(f"could not read the package: {exc}")
            return result
        result["package"] = {"path": str(package), "sha256": digest,
                             "expected": expected, "matched": None}
        if not expected:
            warnings.append("the license names no package digest, so this file's contents "
                            "were not checked against it")
        elif digest.lower() != expected.lower():
            result["errors"].append(
                "this package is not the one the license was issued for: "
                f"sha256 is {digest[:16]}…, the license names {expected[:16]}…")
        else:
            result["package"]["matched"] = True
    elif expected:
        warnings.append("the license names a package digest; pass --package FILE "
                        "to check the copy you are using")

    result["valid"] = not result["errors"]
    return result


def summary(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "product": payload.get("product"),
        "edition": payload.get("edition"),
        "seats": payload.get("seats"),
        "buyer": payload.get("buyer"),
        "issued_at": payload.get("issued_at"),
        "updates_until": payload.get("updates_until"),
        "license_id": payload.get("license_id"),
        "package_sha256": payload.get("package_sha256"),
    }


# ------------------------------------------------------------------ reporting

def render(result: dict[str, Any], path: Path, key_path: Path) -> str:
    license_ = result["license"]
    edition = EDITIONS.get(str(license_.get("edition", "")).lower(), "?")
    seats = license_.get("seats")
    seat_text = f"{seats} seat" + ("" if seats == 1 else "s")

    if not result["signature_verified"]:
        # Everything in the file is a claim by whoever produced it. Show it, but
        # label it: a reader who skims the seat count and stops has been misled.
        lines = [f"INVALID  {path}",
                 f"  Signature  Ed25519 did NOT verify against {key_path}"]
        if result.get("structure_ok"):
            lines += [f"  Claimed    Gaara · edition {edition} · {seat_text}",
                      f"  Claimed    licensed to {license_.get('buyer')}",
                      f"  Claimed    updates through {license_.get('updates_until')}",
                      "",
                      "These values are what the file says, not what the signature "
                      "proves."]
        for error in result["errors"]:
            lines.append(f"  Error      {error}")
        return "\n".join(lines)

    lines = [
        f"{'VALID    ' if result['valid'] else 'INVALID  '}{path}",
        f"  Product   Gaara · edition {edition} · {seat_text}",
        f"  Licensed  {license_.get('buyer')}",
        f"  Issued    {license_.get('issued_at')} · updates through "
        f"{license_.get('updates_until')}",
        f"  License   {license_.get('license_id')}",
        f"  Signature Ed25519 verified against {key_path}",
    ]
    package = result.get("package")
    if package and package.get("matched"):
        lines.append(f"  Package   digest matched ({package['sha256'][:16]}…)")
    for warning in result["warnings"]:
        lines.append(f"  Warning   {warning}")
    for error in result["errors"]:
        lines.append(f"  Error     {error}")
    lines += [
        "",
        "A valid signature proves this file was signed by the key holder. It does not",
        "prove that the copy of the skill you are running is unmodified, unless the",
        "license names the package digest and you passed --package.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify an offline Gaara license. Uses no network and no third-party package.")
    parser.add_argument("license_path", nargs="?", default=str(DEFAULT_LICENSE),
                        help="the license file (default: buyer.json)")
    parser.add_argument("--key", default=None,
                        help=f"public key file (default: {DEFAULT_KEY})")
    parser.add_argument("--package", default=None,
                        help="the .tar.gz or directory digest to compare with the license")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--quiet", action="store_true", help="print nothing on success")
    args = parser.parse_args(argv)

    path = Path(args.license_path)
    key_path = Path(args.key) if args.key else DEFAULT_KEY
    if not path.is_file():
        print(f"error: no license file at {path}", file=sys.stderr)
        return 2
    if args.package and not Path(args.package).is_file():
        # A mistyped path is a usage mistake. Reporting it as an invalid license
        # would tell a buyer with a good license that their license is bad.
        print(f"error: no package at {args.package}", file=sys.stderr)
        return 2
    if not key_path.is_file():
        print(f"error: no public key at {key_path}\n"
              f"       pass one with --key, or ask the seller for it", file=sys.stderr)
        return 2
    try:
        public_key = decode_key(key_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"error: could not read the public key: {exc}", file=sys.stderr)
        return 2
    try:
        document, _, _ = load_license(path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: could not read the license file: {exc}", file=sys.stderr)
        return 2

    result = check(document, public_key,
                   package=Path(args.package) if args.package else None)

    if args.json:
        print(json.dumps({"path": str(path), "key": str(key_path), **result},
                         ensure_ascii=False, indent=2))
    elif not args.quiet or not result["valid"]:
        print(render(result, path, key_path))
    return 0 if result["valid"] else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
