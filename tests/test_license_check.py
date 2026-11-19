#!/usr/bin/env python3
"""Tests for the offline license: the signature proves one thing and no more.

The failure this file mostly guards against is not a crash. It is a checker
that prints "verified" from a code path that did not verify anything, or a
reader who sees "15 seats" in the header of a document nobody signed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
CHECK = SCRIPTS / "license_check.py"
SIGN = SCRIPTS / "license_sign.py"
sys.path.insert(0, str(SCRIPTS))

import ed25519  # noqa: E402
import license_check as lc  # noqa: E402

SEED = bytes(range(32))
PUBLIC = ed25519.public_key(SEED)
OTHER_SEED = bytes(range(32, 64))
OTHER_PUBLIC = ed25519.public_key(OTHER_SEED)

TODAY = date(2026, 11, 19)


def payload(**overrides):
    base = {
        "format": lc.LICENSE_FORMAT,
        "product": "gaara",
        "edition": "developer",
        "seats": 1,
        "buyer": "Matheus Fontenele <buyer@example.invalid>",
        "issued_at": "2026-11-19",
        "updates_until": "2027-11-19",
        "license_id": "GAARA-2026-0001",
    }
    base.update(overrides)
    return base


def encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def signed(document_payload=None, seed=SEED):
    body = document_payload if document_payload is not None else payload()
    return {"payload": body, "signature": encode(ed25519.sign(seed, lc.canonical_payload(body)))}


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *map(str, args)],
                          capture_output=True, text=True, timeout=120, check=False)


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vector_1(self) -> None:
        self.assertEqual(ed25519.public_key(ed25519.RFC8032_SEED), ed25519.RFC8032_PUBLIC)
        self.assertEqual(ed25519.sign(ed25519.RFC8032_SEED, b""), ed25519.RFC8032_SIGNATURE)
        self.assertTrue(ed25519.verify(ed25519.RFC8032_PUBLIC, b"", ed25519.RFC8032_SIGNATURE))

    def test_rfc8032_vector_2(self) -> None:
        self.assertEqual(ed25519.public_key(ed25519.RFC8032_SEED2), ed25519.RFC8032_PUBLIC2)
        self.assertEqual(ed25519.sign(ed25519.RFC8032_SEED2, ed25519.RFC8032_MESSAGE2),
                         ed25519.RFC8032_SIGNATURE2)

    def test_a_changed_message_is_rejected(self) -> None:
        signature = ed25519.sign(SEED, b"seats=1")
        self.assertFalse(ed25519.verify(PUBLIC, b"seats=15", signature))

    def test_another_key_cannot_verify_it(self) -> None:
        signature = ed25519.sign(SEED, b"seats=1")
        self.assertFalse(ed25519.verify(OTHER_PUBLIC, b"seats=1", signature))

    def test_a_flipped_bit_in_the_signature_is_rejected(self) -> None:
        signature = bytearray(ed25519.sign(SEED, b"x"))
        signature[0] ^= 1
        self.assertFalse(ed25519.verify(PUBLIC, b"x", bytes(signature)))

    def test_malformed_lengths_are_rejected_without_raising(self) -> None:
        self.assertFalse(ed25519.verify(b"", b"x", b""))
        self.assertFalse(ed25519.verify(PUBLIC, b"x", b"\x00" * 63))
        self.assertFalse(ed25519.verify(b"\x00" * 31, b"x", b"\x00" * 64))

    def test_scalar_above_the_group_order_is_rejected(self) -> None:
        """Malleability: S + L is a second valid-looking encoding of the same signature."""
        signature = ed25519.sign(SEED, b"x")
        s = int.from_bytes(signature[32:], "little") + ed25519.L
        malleable = signature[:32] + s.to_bytes(32, "little")
        self.assertFalse(ed25519.verify(PUBLIC, b"x", malleable))

    def test_selftest_command_passes(self) -> None:
        completed = run(SCRIPTS / "ed25519.py", "selftest")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)


class CheckTests(unittest.TestCase):
    def test_a_valid_license_verifies(self) -> None:
        result = lc.check(signed(), PUBLIC, today=TODAY)
        self.assertTrue(result["valid"], result["errors"])
        self.assertTrue(result["signature_verified"])
        self.assertEqual(result["license"]["seats"], 1)

    def test_changing_the_seat_count_breaks_the_signature(self) -> None:
        document = signed()
        document["payload"]["seats"] = 15
        result = lc.check(document, PUBLIC, today=TODAY)
        self.assertFalse(result["valid"])
        self.assertFalse(result["signature_verified"])
        self.assertIn("does not verify", " ".join(result["errors"]))

    def test_a_different_key_does_not_verify(self) -> None:
        result = lc.check(signed(), OTHER_PUBLIC, today=TODAY)
        self.assertFalse(result["valid"])

    def test_key_order_in_the_file_does_not_matter(self) -> None:
        body = dict(reversed(list(payload().items())))
        result = lc.check(signed(body), PUBLIC, today=TODAY)
        self.assertTrue(result["valid"], result["errors"])

    def test_the_update_window_ending_is_a_warning_not_a_failure(self) -> None:
        """LICENSE §5: after the window the buyer keeps what was delivered."""
        result = lc.check(signed(), PUBLIC, today=date(2030, 1, 1))
        self.assertTrue(result["valid"])
        self.assertIn("updates ended", " ".join(result["warnings"]))

    def test_structure_failures_are_named(self) -> None:
        cases = {
            "seats": 0,
            "edition": "enterprise",
            "product": "other",
            "format": "gaara-license/2",
            "updates_until": "2020-01-01",
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                result = lc.check(signed(payload(**{field: value})), PUBLIC, today=TODAY)
                self.assertFalse(result["valid"])
                self.assertFalse(result["structure_ok"])

    def test_a_boolean_is_not_a_seat_count(self) -> None:
        result = lc.check(signed(payload(seats=True)), PUBLIC, today=TODAY)
        self.assertFalse(result["valid"])

    def test_a_package_digest_must_match_when_given(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "gaara.tar.gz"
            archive.write_bytes(b"package contents")
            digest = hashlib.sha256(b"package contents").hexdigest()

            match = lc.check(signed(payload(package_sha256=digest)), PUBLIC,
                             package=archive, today=TODAY)
            self.assertTrue(match["valid"], match["errors"])
            self.assertTrue(match["package"]["matched"])

            mismatch = lc.check(signed(payload(package_sha256="0" * 64)), PUBLIC,
                                package=archive, today=TODAY)
            self.assertFalse(mismatch["valid"])
            self.assertIn("not the one the license was issued for", " ".join(mismatch["errors"]))

    def test_a_digest_without_a_package_is_declared(self) -> None:
        result = lc.check(signed(payload(package_sha256="a" * 64)), PUBLIC, today=TODAY)
        self.assertTrue(result["valid"])
        self.assertIn("--package", " ".join(result["warnings"]))


class CommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self._tmp.name)
        self.key = self.directory / "public.txt"
        self.key.write_text(f"# public\ned25519-public-key: {encode(PUBLIC)}\n")
        self.license = self.directory / "buyer.json"
        self.license.write_text(json.dumps(signed(), indent=2))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_a_valid_license_exits_zero(self) -> None:
        completed = run(CHECK, self.license, "--key", self.key)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("VALID", completed.stdout)
        self.assertIn("1 seat", completed.stdout)

    def test_a_tampered_license_exits_one_and_never_says_verified(self) -> None:
        document = json.loads(self.license.read_text())
        document["payload"]["seats"] = 15
        self.license.write_text(json.dumps(document))

        completed = run(CHECK, self.license, "--key", self.key)
        self.assertEqual(completed.returncode, 1)
        self.assertIn("did NOT verify", completed.stdout)
        self.assertNotIn("Signature Ed25519 verified", completed.stdout)
        # the forged value is shown only under a label that says it proves nothing
        self.assertIn("Claimed", completed.stdout)

    def test_a_missing_key_is_a_usage_error(self) -> None:
        completed = run(CHECK, self.license, "--key", self.directory / "nope.txt")
        self.assertEqual(completed.returncode, 2)
        self.assertIn("no public key", completed.stderr)

    def test_a_missing_license_is_a_usage_error(self) -> None:
        completed = run(CHECK, self.directory / "absent.json", "--key", self.key)
        self.assertEqual(completed.returncode, 2)

    def test_malformed_json_is_a_usage_error_not_an_invalid_license(self) -> None:
        self.license.write_text("{not json")
        completed = run(CHECK, self.license, "--key", self.key)
        self.assertEqual(completed.returncode, 2)

    def test_json_output_is_machine_readable(self) -> None:
        completed = run(CHECK, self.license, "--key", self.key, "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        data = json.loads(completed.stdout)
        self.assertTrue(data["valid"])
        self.assertEqual(data["license"]["license_id"], "GAARA-2026-0001")

    def test_quiet_prints_nothing_when_valid(self) -> None:
        completed = run(CHECK, self.license, "--key", self.key, "--quiet")
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout.strip(), "")

    def test_a_package_path_that_does_not_exist_is_a_usage_error(self) -> None:
        completed = run(CHECK, self.license, "--key", self.key,
                        "--package", self.directory / "absent.tar.gz")
        self.assertEqual(completed.returncode, 2)
        self.assertIn("no package", completed.stderr)

    def test_a_verified_signature_failing_another_check_is_not_called_valid(self) -> None:
        """The header must agree with the exit code and with the Error line."""
        with tempfile.TemporaryDirectory() as directory:
            result = lc.check(signed(), PUBLIC, package=Path(directory), today=TODAY)
        self.assertTrue(result["signature_verified"])
        self.assertFalse(result["valid"])
        text = lc.render(result, Path("buyer.json"), Path("public.txt"))
        self.assertTrue(text.startswith("INVALID"), text.splitlines()[0])
        self.assertIn("Signature Ed25519 verified", text)
        self.assertIn("could not read the package", text)

    def test_no_network_module_is_imported(self) -> None:
        """A license check that phones home is not an offline license check."""
        for name in ("license_check.py", "ed25519.py"):
            source = (SCRIPTS / name).read_text()
            for module in ("urllib", "socket", "http.client", "requests", "ssl"):
                self.assertNotIn(f"import {module}", source, f"{name} imports {module}")
                self.assertNotIn(f"from {module}", source, f"{name} imports {module}")


class SignTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_keygen_then_issue_is_verifiable_end_to_end(self) -> None:
        private = self.directory / "private.txt"
        public = self.directory / "public.txt"
        self.assertEqual(run(SIGN, "keygen", "--private", private,
                             "--public", public).returncode, 0)

        order = self.directory / "order.json"
        order.write_text(json.dumps({k: v for k, v in payload().items()
                                     if k not in {"issued_at", "updates_until"}}))
        out = self.directory / "buyer.json"
        completed = run(SIGN, "issue", "--private", private, "--payload", order,
                        "--out", out, "--days", "365")
        self.assertEqual(completed.returncode, 0, completed.stderr)

        checked = run(CHECK, out, "--key", public)
        self.assertEqual(checked.returncode, 0, checked.stdout)
        self.assertIn("VALID", checked.stdout)

    def test_keygen_refuses_a_private_key_inside_the_repository(self) -> None:
        completed = run(SIGN, "keygen", "--private", ROOT / "tmp-private-key.txt",
                        "--public", self.directory / "public.txt")
        self.assertEqual(completed.returncode, 2)
        self.assertIn("inside the repository", completed.stderr)
        self.assertFalse((ROOT / "tmp-private-key.txt").exists())

    def test_keygen_refuses_to_silently_replace_a_key(self) -> None:
        private = self.directory / "private.txt"
        private.write_text("existing")
        completed = run(SIGN, "keygen", "--private", private,
                        "--public", self.directory / "public.txt")
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(private.read_text(), "existing")

    def test_issue_refuses_a_payload_the_checker_would_reject(self) -> None:
        private = self.directory / "private.txt"
        run(SIGN, "keygen", "--private", private,
            "--public", self.directory / "public.txt")
        bad = self.directory / "bad-order.json"
        bad.write_text(json.dumps({**payload(), "seats": 0}))
        completed = run(SIGN, "issue", "--private", private, "--payload", bad,
                        "--out", self.directory / "buyer.json")
        self.assertEqual(completed.returncode, 1)
        self.assertIn("would not pass", completed.stderr)


if __name__ == "__main__":
    unittest.main()
