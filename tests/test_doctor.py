"""Tests for doctor.py — the environment and harness-permission probe.

The doctor is only useful if its verdicts are conservative. These tests pin
the three-valued answer per harness:

- `configured`: a visible rule or documented default makes the harness ask;
- `not_configured`: a rule (or the documented base policy) allows the guard;
- `unknown`: the file is missing, unparsable, a hook is uninspected, or the
  harness has no documented policy (Hermes).

They also cover the JSONC reader, because both OpenCode schemas allow comments
and trailing commas.

Run:
    python3 -m unittest tests.test_doctor -v
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import doctor  # noqa: E402


class JsoncTest(unittest.TestCase):
    def test_parses_comments_and_trailing_commas(self) -> None:
        text = '''{
          // a line comment
          "a": "http://example.com/x", /* block */
          "b": [1, 2,],
        }'''
        self.assertEqual(doctor.parse_jsonc(text), {"a": "http://example.com/x", "b": [1, 2]})

    def test_rejects_broken_json(self) -> None:
        with self.assertRaises(ValueError):
            doctor.parse_jsonc('{"a": }')


class HarnessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gaara-doctor-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.project = self.tmp / "project"
        self.project.mkdir()
        env = {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home / ".config"),
               "CODEX_HOME": str(self.home / ".codex"), "HERMES_HOME": str(self.home / ".hermes")}
        patcher = mock.patch.dict(os.environ, env, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        which = mock.patch("doctor.shutil.which", return_value=None)
        self.which = which.start()
        self.addCleanup(which.stop)

    def write(self, relative: str, content: str) -> Path:
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def opencode(self, rules: list[dict]) -> dict:
        self.write(".config/opencode/opencode.jsonc",
                   json.dumps({"permissions": rules}))
        return doctor.check_opencode(self.project)

    # ---------------------------------------------------------- opencode

    def test_opencode_ask_rule_is_configured(self) -> None:
        entry = self.opencode([
            {"action": "shell", "resource": "*", "effect": "ask"},
        ])
        self.assertTrue(entry["detected"])
        self.assertEqual(entry["approval"], "configured")
        self.assertEqual(entry["config_format"], "v2")

    def test_opencode_allow_after_ask_is_not_configured(self) -> None:
        entry = self.opencode([
            {"action": "shell", "resource": "*", "effect": "ask"},
            {"action": "shell", "resource": "*f2b_guard.py*", "effect": "allow"},
        ])
        self.assertEqual(entry["approval"], "not_configured")
        self.assertIn("allows this guard script", entry["reason"])

    def test_opencode_without_shell_rule_is_not_configured(self) -> None:
        entry = self.opencode([
            {"action": "read", "resource": "*.env", "effect": "ask"},
        ])
        self.assertEqual(entry["approval"], "not_configured")
        self.assertIn("base policy", entry["reason"])

    def test_opencode_v1_schema_is_read(self) -> None:
        self.write(".config/opencode/opencode.json",
                   json.dumps({"permission": {"bash": {"*": "ask"}}}))
        entry = doctor.check_opencode(self.project)
        self.assertEqual(entry["approval"], "configured")
        self.assertEqual(entry["config_format"], "v1")

    def test_opencode_agent_override_wins(self) -> None:
        self.write(".config/opencode/opencode.json",
                   json.dumps({"permission": {"bash": {"*": "ask"}},
                               "agent": {"build": {"permission": {"bash": {"*": "allow"}}}}}))
        entry = doctor.check_opencode(self.project)
        self.assertEqual(entry["approval"], "not_configured")

    def test_opencode_without_config_or_binary_is_not_detected(self) -> None:
        entry = doctor.check_opencode(self.project)
        self.assertFalse(entry["detected"])
        self.assertEqual(entry["approval"], "unknown")

    # ------------------------------------------------------------ claude

    def test_claude_ask_rule_is_configured(self) -> None:
        self.write(".claude/settings.json", json.dumps(
            {"permissions": {"ask": ["Bash(*f2b_guard.py*)"]}}))
        entry = doctor.check_claude(self.project)
        self.assertTrue(entry["detected"])
        self.assertEqual(entry["approval"], "configured")

    def test_claude_allow_rule_is_not_configured(self) -> None:
        self.write(".claude/settings.json", json.dumps(
            {"permissions": {"allow": ["Bash(*f2b_guard.py*)"]}}))
        entry = doctor.check_claude(self.project)
        self.assertEqual(entry["approval"], "not_configured")

    def test_claude_bypass_mode_is_not_configured(self) -> None:
        self.write(".claude/settings.json", json.dumps(
            {"permissions": {"defaultMode": "bypassPermissions"}}))
        entry = doctor.check_claude(self.project)
        self.assertEqual(entry["approval"], "not_configured")

    def test_claude_hook_alone_is_unknown(self) -> None:
        self.write(".claude/settings.json", json.dumps(
            {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": []}]}}))
        entry = doctor.check_claude(self.project)
        self.assertEqual(entry["approval"], "unknown")
        self.assertTrue(entry["hook_present"])

    def test_claude_defaults_to_asking(self) -> None:
        self.write(".claude/settings.json", "{}")
        entry = doctor.check_claude(self.project)
        self.assertEqual(entry["approval"], "configured")
        self.assertTrue(entry.get("implicit"))

    # ------------------------------------------------------------- codex

    def test_codex_never_is_not_configured(self) -> None:
        self.write(".codex/config.toml", 'approval_policy = "never"\n')
        entry = doctor.check_codex()
        self.assertEqual(entry["approval"], "not_configured")

    def test_codex_untrusted_is_configured(self) -> None:
        self.write(".codex/config.toml",
                   'approval_policy = "untrusted"\nsandbox_mode = "read-only"\n')
        entry = doctor.check_codex()
        self.assertEqual(entry["approval"], "configured")
        self.assertEqual(entry["policy"], "untrusted")

    def test_codex_absent_is_not_detected(self) -> None:
        entry = doctor.check_codex()
        self.assertFalse(entry["detected"])
        self.assertEqual(entry["approval"], "unknown")

    def test_codex_danger_full_access_is_reported(self) -> None:
        self.write(".codex/config.toml",
                   'approval_policy = "untrusted"\nsandbox_mode = "danger-full-access"\n')
        entry = doctor.check_codex()
        self.assertIn("danger-full-access", entry["warning"])

    # ------------------------------------------------------------ hermes

    def test_hermes_is_always_unknown_when_present(self) -> None:
        (self.home / ".hermes").mkdir()
        entry = doctor.check_hermes()
        self.assertTrue(entry["detected"])
        self.assertEqual(entry["approval"], "unknown")
        self.assertIn("/yolo", entry["reason"])


class ReportTest(unittest.TestCase):
    def test_verdict_is_attention_when_a_detected_harness_is_not_configured(self) -> None:
        harnesses = {
            "opencode": {"detected": True, "approval": "not_configured", "reason": ""},
            "hermes": {"detected": False, "approval": "unknown", "reason": ""},
        }
        python = {"status": "ok"}
        state = {"status": "ok"}
        license_ = {"status": "ok"}
        with mock.patch.object(doctor, "check_python", return_value=python), \
             mock.patch.object(doctor, "check_state", return_value=state), \
             mock.patch.object(doctor, "check_license", return_value=license_), \
             mock.patch.object(doctor, "probe_tool", return_value={"name": "git", "available": True}), \
             mock.patch.object(doctor, "check_logs", return_value=[]), \
             mock.patch.object(doctor, "in_container", return_value="host"), \
             mock.patch.object(doctor, "check_opencode", return_value=harnesses["opencode"]), \
             mock.patch.object(doctor, "check_claude", return_value={"detected": False, "approval": "unknown", "reason": ""}), \
             mock.patch.object(doctor, "check_codex", return_value={"detected": False, "approval": "unknown", "reason": ""}), \
             mock.patch.object(doctor, "check_hermes", return_value=harnesses["hermes"]):
            report = doctor.build_report(Path("."), None)
        self.assertEqual(report["verdict"], "attention")
        self.assertIn("approval:opencode", report["attention"])
        self.assertNotIn("approval:hermes", report["attention"])

    def test_report_never_carries_unrelated_config_values(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gaara-doctor-codex-"))
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        (tmp / ".codex").mkdir()
        (tmp / ".codex" / "config.toml").write_text(
            'approval_policy = "untrusted"\napi_key = "sk-secret-value-1234567890"\n',
            encoding="utf-8")
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(tmp / ".codex")}):
            entry = doctor.check_codex()
        self.assertNotIn("sk-secret-value", json.dumps(entry))
        self.assertEqual(entry["approval"], "configured")


if __name__ == "__main__":
    unittest.main()
