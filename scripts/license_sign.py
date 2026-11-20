#!/usr/bin/env python3
"""license_sign.py — issues Gaara licenses. Seller-side tool.

The private key never ships: this script is in the repository so the seller can
issue a license from a clean checkout on any machine, and it is useless to
anyone without that key. Buyers only need `license_check.py`.

Two commands:

    keygen  writes a new Ed25519 key pair. The public key is meant to be
            published (`assets/license-public-key.txt`); the private key must
            stay outside the repository and outside every backup that syncs.
    issue   signs a payload and writes the license document.

Usage:
    python3 license_sign.py keygen --private ~/gaara-license/private.txt
    python3 license_sign.py keygen --private ~/gaara/private.txt --public assets/license-public-key.txt
    python3 license_sign.py issue --private ~/gaara/private.txt \\
        --payload order.json --out buyer.json --package gaara-3.6.0.tar.gz

The payload is a JSON object with the fields `license_check.py` requires:
format, product, edition, seats, buyer, issued_at, updates_until, license_id.
`issue` refuses to sign one that the checker would reject.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import ed25519
import license_check as lc

REPO_ROOT = Path(__file__).resolve().parent.parent


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _write_key(path: Path, label: str, raw: bytes, comment: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# {comment}\n{label}: {_encode(raw)}\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # a filesystem without POSIX permissions is not a reason to fail


def _inside_repo(path: Path) -> bool:
    try:
        path.resolve().relative_to(REPO_ROOT)
    except ValueError:
        return False
    return True


def cmd_keygen(args: argparse.Namespace) -> int:
    private_path = Path(args.private).expanduser()
    public_path = Path(args.public).expanduser()
    if private_path.exists() and not args.force:
        print(f"error: {private_path} already exists; pass --force to replace it. "
              f"Replacing the key invalidates every license already issued.",
              file=sys.stderr)
        return 2
    if _inside_repo(private_path) and not args.force:
        print(f"error: {private_path} is inside the repository. A private key in the "
              f"repository is one commit away from being published. Write it elsewhere, "
              f"or pass --force if you really mean it.", file=sys.stderr)
        return 2

    seed = secrets.token_bytes(32)
    public = ed25519.public_key(seed)
    _write_key(private_path, "ed25519-private-seed", seed,
               "Gaara license private key. Keep it out of the repository and out of "
               "synced backups. Anyone holding it can issue licenses.")
    _write_key(public_path, "ed25519-public-key", public,
               "Gaara license public key. Publish this file; it verifies licenses "
               "and signs nothing.")
    print(f"private key  {private_path}")
    print(f"public key   {public_path}")
    print("Publish only the public key. Back up the private key somewhere you control.")
    return 0


def cmd_issue(args: argparse.Namespace) -> int:
    private_path = Path(args.private).expanduser()
    payload_path = Path(args.payload)
    out_path = Path(args.out)

    try:
        seed = lc.decode_key(private_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"error: could not read the private key: {exc}", file=sys.stderr)
        return 2
    try:
        payload: Any = json.loads(payload_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"error: could not read the payload: {exc}", file=sys.stderr)
        return 2

    if not isinstance(payload, dict):
        print("error: the payload must be a JSON object", file=sys.stderr)
        return 2

    if args.package:
        package = Path(args.package)
        try:
            payload["package_sha256"] = hashlib.sha256(package.read_bytes()).hexdigest()
        except OSError as exc:
            print(f"error: could not read the package: {exc}", file=sys.stderr)
            return 2
    if args.days:
        payload.setdefault("issued_at", date.today().isoformat())
        try:
            issued = date.fromisoformat(str(payload["issued_at"]))
            payload.setdefault("updates_until",
                               (issued + timedelta(days=args.days)).isoformat())
        except ValueError:
            pass  # validate_structure reports the bad date below

    errors = lc.validate_structure(payload)
    if errors:
        print("error: this payload would not pass license_check.py:", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1

    signature = ed25519.sign(seed, lc.canonical_payload(payload))
    document = {"payload": payload, "signature": _encode(signature)}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")

    # Verify what was written, with the key derived from the seed used to sign:
    # a signature that does not round-trip is a bug, not a license.
    if not ed25519.verify(ed25519.public_key(seed), lc.canonical_payload(payload), signature):
        print("error: the signature does not verify against its own key; "
              "the license was written but must not be delivered", file=sys.stderr)
        return 1

    print(f"wrote {out_path}")
    print(f"  license   {payload['license_id']}")
    print(f"  buyer     {payload['buyer']}")
    print(f"  edition   {payload['edition']} · {payload['seats']} seat(s)")
    print(f"  updates   through {payload['updates_until']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Issue Gaara licenses (seller tool).")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create a new Ed25519 key pair")
    keygen.add_argument("--private", required=True, help="where to write the private seed")
    keygen.add_argument("--public", default=str(REPO_ROOT / "assets" / "license-public-key.txt"),
                        help="where to write the public key (default: the package's assets/)")
    keygen.add_argument("--force", action="store_true",
                        help="replace an existing key, or write the private key inside the repo")
    keygen.set_defaults(func=cmd_keygen)

    issue = sub.add_parser("issue", help="sign a payload into a license file")
    issue.add_argument("--private", required=True, help="the private seed file")
    issue.add_argument("--payload", required=True, help="JSON object with the license fields")
    issue.add_argument("--out", required=True, help="where to write the license (buyer.json)")
    issue.add_argument("--package", default=None,
                       help="file whose sha256 the license should name")
    issue.add_argument("--days", type=int, default=None,
                       help="fill issued_at/updates_until as today + N days when absent")
    issue.set_defaults(func=cmd_issue)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
