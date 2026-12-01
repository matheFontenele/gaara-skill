# Harness adapters — making the approval prompt real

`scripts/f2b_guard.py` can change a system, so it refuses to run without a
single-use nonce minted by `scripts/approve.py` **in an interactive terminal**.
That closes the cheap path — an agent inventing `--approved-by matheus` — but
it does not close the last one: if the harness auto-approves the command, the
nonce is a formality, because the same agent can call `approve.py` under a
pseudo-terminal and then execute.

The real boundary is the harness permission prompt. This directory contains
the smallest configuration, per harness, that forces a human decision before
`f2b_guard.py` runs:

| Harness | File | What it does |
|---|---|---|
| OpenCode (V2) | `opencode-v2.jsonc` | `permissions`: every shell command asks; this guard asks last |
| OpenCode (V1) | `opencode-v1.jsonc` | `permission.bash`: same rule set in the legacy schema |
| Claude Code | `claude-code-settings.json` | `permissions.ask` rule plus a `PreToolUse` hook |
| Claude Code | `claude-pretooluse-ask.py` | the hook: returns `permissionDecision: "ask"` for this guard |
| Codex CLI | `codex-config.toml` | `approval_policy` and `sandbox_mode` |

## Activation vs. approval

These files control **approval** — whether a human is asked before a guarded
action runs. They do not make Gaara load. A skill is invoked by the model from
its `description`, and that is the harness's decision.

For the other half — making the *skill* load on a broad defensive question —
see **[`always-on.md`](always-on.md)**. It is a copy-paste instruction for
`CLAUDE.md`, `AGENTS.md`, `.cursor/rules/`, OpenCode `instructions` and
`GEMINI.md`. It is an instruction, not a hook: it makes the load the default
where the harness reads it, and it is documented precisely because it cannot
guarantee the load. The two halves are independent — install both if you want
the skill to trigger and the action gate to exist.

## Honest limits

- **"Allow always" defeats an `ask` rule.** OpenCode saves an approval as a
  durable `allow` rule; Claude Code has the same idea. Choose "allow once" for
  this script, and review saved approvals if it starts running silently.
- **A hook is code, and the agent can read it.** The Claude hook only decides
  whether to ask; it does not authenticate anybody. It cannot stop a harness
  that was configured to skip hooks entirely.
- **Codex approves globally, not per command.** `untrusted` is the strictest
  setting that still lets routine work run; the command still needs a human,
  but the rule does not name this script.
- **Hermes has no documented per-command policy.** Do not claim approval there.
  `doctor.py` reports `unknown` and that is the correct answer.
- Approval is enforced **by the harness, not by this skill**. The skill can
  make forgery expensive and can report when the environment does not ask;
  it cannot prove that a human approved.

## Install

Run the doctor first; it tells you which harnesses are detected and whether
the rule is visible:

```bash
python3 scripts/doctor.py
```

### OpenCode

Copy the block from `opencode-v2.jsonc` into your `opencode.jsonc` (project or
`~/.config/opencode/`). `doctor.py` reads both schemas: it reports
`configured` only when a rule makes both probe commands ask.

### Claude Code

1. Copy `claude-pretooluse-ask.py` somewhere stable, for example the skill's
   own `adapters/` directory.
2. Merge `claude-code-settings.json` into `~/.claude/settings.json` and fix the
   hook path. The hook runs as `python3 <path>`; the `ask` rule is the
   belt-and-braces part for versions where rule matching differs.
3. Verify with `/hooks` in a session, then run `python3 scripts/doctor.py`.
   A hook alone is reported as `unknown`, because the doctor does not inspect
   hook logic — the `permissions.ask` rule is what turns it into
   `configured`.

### Codex CLI

Append `codex-config.toml` to `~/.codex/config.toml` (or merge the two keys).
`approval_policy = "never"` is the setting that makes the guard's approval
meaningless; the doctor reports it as `not_configured`.

## Verify

```bash
python3 scripts/doctor.py --format json | python3 -m json.tool
```

Exit code `0` means every detected harness forces a decision; `1` means at
least one does not, and the report names which. Treat `unknown` as "not
guaranteed", never as approval.
