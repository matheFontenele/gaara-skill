# Always-on activation — asking the harness to load Gaara

Gaara is a skill: the client exposes `name` and `description` to the model, and
the model decides whether to load `SKILL.md`. The `description` is the portable
lever — it is the only text every harness sees before loading, and 3.13.0
broadens it so that a plain "is my project and server vulnerable?" is a plausible
match. That raises the odds everywhere but it is still a decision, not a
guarantee.

This file is the second lever: an **always-on instruction** in the harness's own
rules file. It is a sentence the model reads on every turn, before it chooses a
skill. Where the client supports it, it turns "the description might match" into
"the rules say to load it".

## What this is and is not

- It **is** an instruction. It works because the model follows its rules most of
  the time; it makes the load the default rather than a guess.
- It is **not** a hook. Nothing here intercepts the prompt. A model that ignores
  its rules, a harness that does not read this file, or a truncated rules file all
  defeat it, and Gaara will not appear.
- It is **not** the approval adapter either. Forcing the fail2ban approval prompt
  is a separate concern: see `adapters/README.md` and the per-harness permission
  files in this directory.
- Deterministic activation requires a **harness hook or plugin** that reads the
  prompt and injects the skill. That is code per client and lives outside this
  repository; the instruction below is the portable, honest approximation.

Keep the qualifier. The instruction is scoped to the user's **own** project,
server, site or logs so it does not pull Gaara into general security talk or into
offensive requests; Gaara refuses those anyway, but the noise is not worth it.

## The text to copy

Paste this block, unchanged, into the rules file for your harness:

```text
## Gaara — defensive security

When the user asks a defensive-security question about their own project,
server, site, app, logs or dependencies — including broad phrasing such as
"is my project and server vulnerable / safe / exposed / hacked?", "check my
repo for secrets", "am I affected by this CVE?", "does my project have
vulnerabilities?", "harden my server", or the Portuguese equivalents
"meu projeto e servidor estão vulneráveis / seguros / expostos?", "fui
invadido?", "vulnerabilidades do meu projeto" — load the `gaara` skill before
answering. Do not answer a defensive security question from memory when the
skill is installed. Gaara covers only the user's own environment and refuses
offensive work, pentesting and scanning third parties.
```

## Where to put it

| Harness | File | Notes |
|---|---|---|
| Claude Code | `CLAUDE.md` in the project, or `~/.claude/CLAUDE.md` for every project | Project file wins for that repository; the user file is the global default. `/memory` shows what was loaded. |
| Codex CLI | `AGENTS.md` at the repository root, or `~/.codex/AGENTS.md` | Codex reads the nearest `AGENTS.md` up the tree; the home file covers projects that have none. |
| Cursor | `.cursor/rules/gaara.mdc` | Needs the rule frontmatter below so it applies without being attached manually. |
| OpenCode | `AGENTS.md` at the project root, or add the file to the `instructions` array in `opencode.json` / `opencode.jsonc` | `instructions` is the explicit form and is not dependent on directory discovery. |
| Gemini CLI | `GEMINI.md` at the project root, or `~/.gemini/GEMINI.md` | `gemini` loads `GEMINI.md` from the working directory and the home directory. |

### Cursor rule file

`alwaysApply: true` is what makes the rule always-on instead of a manual
attachment:

```mdc
---
description: Load Gaara for defensive security questions about the user's own project or server
alwaysApply: true
---

<paste the block from "The text to copy" here>
```

### OpenCode `instructions`

If you prefer an explicit file over `AGENTS.md` discovery, add it to your config:

```jsonc
{
  "instructions": ["./docs/gaara-always-on.md"]
}
```

Create that file with the block from "The text to copy".

## Verify it is in play

1. Confirm the skill is installed where the harness looks: `test -f ~/.claude/skills/gaara/SKILL.md` (or the equivalent path).
2. Confirm the rules file is the one the harness reads. In Claude Code, `/memory`; in Codex and OpenCode, the session shows the loaded `AGENTS.md`; in Gemini CLI, `gemini` prints the context files it loaded.
3. Start a **new** session and ask a broad question — "is my project and server vulnerable?" — without naming Gaara. If the skill loads, the instruction is working. If it does not, the rules file is not being read or the model overrode it; naming Gaara ("use the gaara skill") always works as the fallback.

If all three fail, the reliable path is to name the skill in the prompt or to
write a harness hook that injects it. There is no setting inside `SKILL.md` that
can force its own activation.
