"""Tests for the shipped harness adapters.

An adapter is a configuration file a buyer copies into their harness, so a
typo ships silently and the doctor then reports `not_configured` on a machine
whose owner believes they configured it. These tests read the real files in
`adapters/` and put them through the same code the doctor uses:

- each OpenCode schema parses and makes the guard ask;
- the Claude Code settings are recognised as an ask rule;
- the PreToolUse hook answers `ask` for the guard and stays silent otherwise;
- the Codex file parses and sets an approval policy.

Run:
    python3 -m unittest tests.test_adapters -v
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import doctor  # noqa: E402

ADAPTERS = ROOT / "adapters"
HOOK = ADAPTERS / "claude-pretooluse-ask.py"
GUARD_COMMAND = "python3 /opt/gaara/scripts/f2b_guard.py ban --ip 203.0.113.45 --execute"


class AdapterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gaara-adapters-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.project = self.tmp / "project"
        self.project.mkdir()
        env = {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "CODEX_HOME": str(self.home / ".codex"),
            "HERMES_HOME": str(self.home / ".hermes"),
        }
        patcher = mock.patch.dict(os.environ, env, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        which = mock.patch("doctor.shutil.which", return_value=None)
        self.which = which.start()
        self.addCleanup(which.stop)

    def install(self, source: str, destination: str) -> Path:
        target = self.home / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ADAPTERS / source, target)
        return target

    def test_opencode_v2_makes_the_guard_ask(self) -> None:
        path = self.install("opencode-v2.jsonc", ".config/opencode/opencode.jsonc")
        self.assertIsInstance(doctor.parse_jsonc(path.read_text(encoding="utf-8")), dict)
        entry = doctor.check_opencode(self.project)
        self.assertEqual(entry["approval"], "configured", entry["reason"])
        self.assertEqual(entry["config_format"], "v2")

    def test_opencode_v1_makes_the_guard_ask(self) -> None:
        path = self.install("opencode-v1.jsonc", ".config/opencode/opencode.json")
        self.assertIsInstance(doctor.parse_jsonc(path.read_text(encoding="utf-8")), dict)
        entry = doctor.check_opencode(self.project)
        self.assertEqual(entry["approval"], "configured", entry["reason"])
        self.assertEqual(entry["config_format"], "v1")

    def test_claude_settings_are_an_ask_rule(self) -> None:
        path = self.install("claude-code-settings.json", ".claude/settings.json")
        settings = json.loads(path.read_text(encoding="utf-8"))
        self.assertTrue(settings["permissions"]["ask"])
        entry = doctor.check_claude(self.project)
        self.assertEqual(entry["approval"], "configured", entry["reason"])
        self.assertFalse(entry.get("implicit"))

    def test_hook_asks_for_the_guard(self) -> None:
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": GUARD_COMMAND}})
        result = subprocess.run([sys.executable, str(HOOK)], input=payload,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        decision = json.loads(result.stdout)["hookSpecificOutput"]
        self.assertEqual(decision["hookEventName"], "PreToolUse")
        self.assertEqual(decision["permissionDecision"], "ask")

    def test_hook_stays_silent_for_anything_else(self) -> None:
        cases = [
            {"tool_name": "Bash", "tool_input": {"command": "ls -la"}},
            {"tool_name": "Read", "tool_input": {"file_path": "/etc/passwd"}},
            {"tool_name": "Bash", "tool_input": {}},
        ]
        for payload in cases:
            result = subprocess.run([sys.executable, str(HOOK)], input=json.dumps(payload),
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
        broken = subprocess.run([sys.executable, str(HOOK)], input="not json",
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(broken.returncode, 0)
        self.assertEqual(broken.stdout, "")

    def test_codex_file_sets_a_policy_the_doctor_reads(self) -> None:
        self.install("codex-config.toml", ".codex/config.toml")
        entry = doctor.check_codex()
        self.assertEqual(entry["approval"], "configured", entry["reason"])
        self.assertEqual(entry["policy"], "untrusted")
        self.assertEqual(entry["sandbox"], "read-only")


if __name__ == "__main__":
    unittest.main()
