#!/usr/bin/env python3
"""Claude Code PreToolUse hook: force a human decision for the Gaara guard.

Claude Code sends the tool call as JSON on stdin. This hook looks for the
skill's action layer (`scripts/f2b_guard.py`) and returns
`permissionDecision: "ask"`, so the client shows the command and waits for a
human. Anything else exits 0 with no decision, leaving the normal permission
flow untouched.

What it is not: authentication. The hook decides whether to ask; the human
still decides. A harness configured to skip hooks, or an `allow` rule that
outranks the prompt, defeats it — `scripts/doctor.py` reports that state.

Install (see adapters/README.md):
    copy to ~/.claude/skills/gaara/adapters/claude-pretooluse-ask.py
    merge adapters/claude-code-settings.json into ~/.claude/settings.json
"""

from __future__ import annotations

import json
import sys

GUARD = "f2b_guard.py"
REASON = ("Gaara: this command can change the system. Approve it only after reading "
          "the dry-run; the execution needs a single-use nonce from scripts/approve.py.")


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0
    if not isinstance(payload, dict) or payload.get("tool_name") != "Bash":
        return 0
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return 0
    if GUARD not in command and "--execute" not in command:
        return 0
    decision = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": REASON,
        }
    }
    print(json.dumps(decision))
    return 0


if __name__ == "__main__":
    sys.exit(main())
