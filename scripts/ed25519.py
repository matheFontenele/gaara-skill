#!/usr/bin/env python3
"""ed25519.py — Ed25519 signatures with the standard library only.

Why this file exists: a license has to be verifiable on a machine with no
network, no `pip install` and no `cryptography` package. Ed25519 fits that
constraint better than RSA — 32-byte public keys, 64-byte signatures and one
verification equation, with no ASN.1 parsing of a key blob.

This is RFC 8032 §5.1 implemented directly, using the slow extended-coordinate
formulas. It is **not constant-time** and must not be used to sign on a machine
an attacker controls; verification does not need that property. The arithmetic
follows the reference implementation in the RFC rather than inventing anything.

Usage:
    python3 ed25519.py selftest
"""

from __future__ import annotations

import hashlib

# Curve constants (RFC 8032 §5.1).
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

IDENTITY = (0, 1, 1, 0)


def _sha512_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _recover_x(y: int, sign: int) -> int | None:
    """Solves x² = (y²−1)/(dy²+1) and returns x with the requested parity."""
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Point addition in extended coordinates, for the curve with a = −1."""
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % P
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % P
    c = 2 * p1[3] * p2[3] * D % P
    d = 2 * p1[2] * p2[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = IDENTITY
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % P == 0 and \
           (p1[1] * p2[2] - p2[1] * p1[2]) % P == 0


def _compress(point: tuple[int, int, int, int]) -> bytes:
    z_inv = pow(point[2], P - 2, P)
    x = point[0] * z_inv % P
    y = point[1] * z_inv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


BASE_Y = 4 * pow(5, P - 2, P) % P
BASE_X = _recover_x(BASE_Y, 0)
BASE = (BASE_X, BASE_Y, 1, BASE_X * BASE_Y % P)


def public_key(seed: bytes) -> bytes:
    """Derives the 32-byte public key from a 32-byte private seed."""
    if len(seed) != 32:
        raise ValueError("the private seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _compress(_mul(scalar, BASE))


def sign(seed: bytes, message: bytes) -> bytes:
    """Returns the 64-byte signature of `message`. Not constant-time."""
    if len(seed) != 32:
        raise ValueError("the private seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    public = _compress(_mul(scalar, BASE))

    r = _sha512_int(prefix + message) % L
    encoded_r = _compress(_mul(r, BASE))
    k = _sha512_int(encoded_r + public + message) % L
    s = (r + k * scalar) % L
    return encoded_r + s.to_bytes(32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Checks a signature against a public key. Returns False on any malformed input."""
    if len(public) != 32 or len(signature) != 64:
        return False
    point_a = _decompress(public)
    point_r = _decompress(signature[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = _sha512_int(signature[:32] + public + message) % L
    left = _mul(s, BASE)
    right = _add(point_r, _mul(k, point_a))
    return _equal(left, right)


# RFC 8032 §7.1, test vector 1: an empty message.
RFC8032_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC8032_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC8032_SIGNATURE = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)

# RFC 8032 §7.1, test vector 2: the single byte 0x72.
RFC8032_MESSAGE2 = bytes.fromhex("72")
RFC8032_PUBLIC2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
RFC8032_SEED2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
RFC8032_SIGNATURE2 = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
)


def _selftest() -> int:
    checks = [
        ("vector 1 public key", public_key(RFC8032_SEED) == RFC8032_PUBLIC),
        ("vector 1 signature", sign(RFC8032_SEED, b"") == RFC8032_SIGNATURE),
        ("vector 1 verify", verify(RFC8032_PUBLIC, b"", RFC8032_SIGNATURE)),
        ("vector 2 public key", public_key(RFC8032_SEED2) == RFC8032_PUBLIC2),
        ("vector 2 signature", sign(RFC8032_SEED2, RFC8032_MESSAGE2) == RFC8032_SIGNATURE2),
        ("vector 2 verify", verify(RFC8032_PUBLIC2, RFC8032_MESSAGE2, RFC8032_SIGNATURE2)),
        ("tampered message rejected",
         not verify(RFC8032_PUBLIC, b"x", RFC8032_SIGNATURE)),
        ("rotated signature rejected", not verify(
            RFC8032_PUBLIC, b"", RFC8032_SIGNATURE[:32] + RFC8032_SIGNATURE[:32])),
    ]
    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    import sys

    if len(sys.argv) == 2 and sys.argv[1] == "selftest":
        sys.exit(_selftest())
    print(__doc__)
    sys.exit(0)
