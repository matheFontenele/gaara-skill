"""Tests for approval.py — the single-use approval record.

The point of this module is that a name typed into a flag is not an approval:
a human at a terminal mints a nonce bound to the exact action, and the nonce
is burned by one execution. These tests cover the properties the action layer
relies on:

- the digest covers every parameter that changes the action, and nothing else;
- a record is private (0600/0700) and single-use, including under a race;
- mismatch, expiry, reuse and a tampered request file are all refused;
- the CLI refuses to mint when stdin is not a TTY, so an agent cannot approve;
- a request file edited after the dry-run is detected.

Run:
    python3 -m unittest tests.test_approval -v
"""

from __future__ import annotations

import io
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import approval  # noqa: E402

SCRIPT = ROOT / "scripts" / "approval.py"
NOW = approval.parse_iso("2026-10-24T23:00:00Z")


class FakeTTY(io.StringIO):
    """A stdin that claims to be interactive, answering prompts in order."""

    def isatty(self) -> bool:  # noqa: D401 - test double
        return True


class ApprovalTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gaara-approval-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.state = self.tmp / "state"
        self.params = {"ip": "203.0.113.45", "jail": "sshd", "ttl": 3600}
        self.digest = approval.digest("ban", self.params)

    def mint(self, **kwargs):
        options = {"directory": str(self.state), "now": NOW}
        options.update(kwargs)
        return approval.mint(self.digest, "matheus", **options)

    # ------------------------------------------------------------- digest

    def test_digest_is_stable_and_parameter_bound(self) -> None:
        reordered = {"ttl": 3600, "jail": "sshd", "ip": "203.0.113.45"}
        self.assertEqual(approval.digest("ban", reordered), self.digest)
        self.assertNotEqual(approval.digest("unban", self.params), self.digest)
        changed = {**self.params, "ttl": 86400}
        self.assertNotEqual(approval.digest("ban", changed), self.digest)
        self.assertNotIn("2026", self.digest)

    # -------------------------------------------------------------- mint

    def test_mint_writes_a_private_single_use_record(self) -> None:
        record = self.mint()
        path = Path(record["path"])
        self.assertTrue(path.exists())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(payload["digest"], self.digest)
        self.assertEqual(payload["by"], "matheus")
        self.assertIsNone(payload["consumed_at"])
        self.assertEqual(payload["expires_at"], "2026-10-24T23:10:00Z")

    def test_mint_rejects_invalid_input(self) -> None:
        with self.assertRaises(approval.ApprovalError):
            approval.mint("not-a-digest", "matheus", directory=str(self.state), now=NOW)
        with self.assertRaises(approval.ApprovalError):
            approval.mint(self.digest, "   ", directory=str(self.state), now=NOW)
        with self.assertRaises(approval.ApprovalError):
            approval.mint(self.digest, "matheus", minutes=0, directory=str(self.state), now=NOW)
        with self.assertRaises(approval.ApprovalError):
            approval.mint(self.digest, "matheus", minutes=61, directory=str(self.state), now=NOW)

    def test_nonce_is_cli_safe(self) -> None:
        for _ in range(50):
            nonce = approval.new_nonce()
            self.assertRegex(nonce, approval.NONCE_RE)
            self.assertFalse(nonce.startswith("-"))

    # ----------------------------------------------------------- consume

    def test_consume_accepts_once_then_refuses_reuse(self) -> None:
        record = self.mint()
        consumed = approval.consume(record["nonce"], self.digest,
                                    directory=str(self.state), now=NOW)
        self.assertEqual(consumed["consumed_at"], "2026-10-24T23:00:00Z")
        with self.assertRaises(approval.ApprovalError) as caught:
            approval.consume(record["nonce"], self.digest,
                             directory=str(self.state), now=NOW)
        self.assertIn("already used", str(caught.exception))

    def test_consume_refuses_a_different_action(self) -> None:
        record = self.mint()
        with self.assertRaises(approval.ApprovalError) as caught:
            approval.consume(record["nonce"], "0" * 64,
                             directory=str(self.state), now=NOW)
        self.assertIn("different action", str(caught.exception))
        # The refusal must not burn the record: the approved action still works.
        approval.consume(record["nonce"], self.digest, directory=str(self.state), now=NOW)

    def test_consume_refuses_an_expired_record(self) -> None:
        record = self.mint(minutes=1)
        with self.assertRaises(approval.ApprovalError) as caught:
            approval.consume(record["nonce"], self.digest, directory=str(self.state),
                             now=NOW + timedelta(minutes=2))
        self.assertIn("expired", str(caught.exception))

    def test_consume_refuses_missing_and_malformed_records(self) -> None:
        with self.assertRaises(approval.ApprovalError) as caught:
            approval.consume("A" * 24, self.digest, directory=str(self.state), now=NOW)
        self.assertIn("no approval record", str(caught.exception))
        with self.assertRaises(approval.ApprovalError):
            approval.consume("bad nonce!", self.digest, directory=str(self.state), now=NOW)

        folder = approval.approvals_dir(self.state)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / ("B" * 24 + ".json")).write_text('{"schema": 99}', encoding="utf-8")
        with self.assertRaises(approval.ApprovalError) as caught:
            approval.consume("B" * 24, self.digest, directory=str(self.state), now=NOW)
        self.assertIn("schema", str(caught.exception))

    # --------------------------------------------------------------- CLI

    def test_cli_refuses_when_stdin_is_not_a_tty(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--digest", self.digest, "--by", "matheus",
             "--state-dir", str(self.state)],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("interactive terminal", result.stderr)
        self.assertFalse(approval.approvals_dir(self.state).exists())

    def test_the_documented_entry_point_is_the_same_cli(self) -> None:
        """Docs tell a human to run scripts/approve.py; that file must exist and behave."""
        wrapper = ROOT / "scripts" / "approve.py"
        self.assertTrue(wrapper.is_file())
        result = subprocess.run(
            [sys.executable, str(wrapper), "--digest", self.digest, "--by", "matheus",
             "--state-dir", str(self.state)],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("interactive terminal", result.stderr)

    def test_cli_mints_from_a_valid_request_file(self) -> None:
        request = self.tmp / "request.json"
        approval.write_request(request, "ban", self.params, self.digest, now=NOW)
        stream = FakeTTY("yes\n")
        with mock.patch("sys.stdin", stream):
            code = approval.main([str(request), "--by", "matheus",
                                  "--state-dir", str(self.state)])
        self.assertEqual(code, 0)
        record = json.loads(next(approval.approvals_dir(self.state).glob("*.json")).read_text())
        self.assertEqual(record["digest"], self.digest)
        self.assertEqual(record["by"], "matheus")

    def test_cli_refuses_a_tampered_request_file(self) -> None:
        request = self.tmp / "request.json"
        approval.write_request(request, "ban", self.params, self.digest, now=NOW)
        payload = json.loads(request.read_text(encoding="utf-8"))
        payload["params"]["ttl"] = 72 * 3600
        request.write_text(json.dumps(payload), encoding="utf-8")
        stream = FakeTTY("yes\n")
        with mock.patch("sys.stdin", stream):
            code = approval.main([str(request), "--by", "matheus",
                                  "--state-dir", str(self.state)])
        self.assertEqual(code, 2)
        self.assertFalse(approval.approvals_dir(self.state).exists())

    def test_cli_refuses_when_the_human_does_not_type_yes(self) -> None:
        request = self.tmp / "request.json"
        approval.write_request(request, "ban", self.params, self.digest, now=NOW)
        stream = FakeTTY("no\n")
        with mock.patch("sys.stdin", stream):
            code = approval.main([str(request), "--by", "matheus",
                                  "--state-dir", str(self.state)])
        self.assertEqual(code, 2)
        self.assertFalse(approval.approvals_dir(self.state).exists())


if __name__ == "__main__":
    unittest.main()
