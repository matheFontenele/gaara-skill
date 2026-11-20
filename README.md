# Gaara — defensive security that explains itself

**Gaara is a defensive security copilot for Linux servers and web applications.** It reads the evidence, separates what is urgent from what can wait, and tells you the next safe step — in plain language, with sources and limits.

Most security tools hand you a wall of CVEs and a risk score. Gaara explains **what the problem is, how it could happen, what the impact is, and what to do first** — while keeping a strict read-only default and an explicit approval gate for any change.

> **Version 3.7.0 — English edition.** Commercial license. Works with Claude Code, Codex, Cursor, OpenCode, Gemini CLI and any agent that supports `SKILL.md`.

---

## Why Gaara

- **Plain language first.** Every finding starts with what it means for your system, not with an acronym.
- **Evidence, not alarm.** Confirmed, possible and unverified are kept separate. An IP is not an identity; a CVE match is not a confirmed exploit.
- **Read-only by default.** The analysis scripts do not change the host. A single guarded path exists for Fail2ban bans, with allowlist, TTL, audit and rollback.
- **Sources or it didn't happen.** External claims require a direct link to the primary source and the retrieval date.
- **Honest coverage.** What was not assessed is declared as *not assessed* — never as safe.

---

## What it covers

| Question | What Gaara does |
|---|---|
| "Was there an attack in this log?" | Triages `auth.log`, web access logs and PHP-FPM logs for brute force, credential stuffing, scanning, path traversal and API abuse. |
| "Is my server configured securely?" | Checks SSH, firewall, kernel settings, permissions, TLS, Docker, listening ports, updates and drift against a baseline. |
| "Have I been breached?" | Guides read-only IoC collection, preserves evidence with hashes and a chain of custody, and separates containment from cleanup. |
| "Does my project have vulnerable dependencies?" | Builds a dependency inventory, correlates CVEs via OSV/NVD, checks CISA KEV and EPSS, maps to OWASP Top 10:2025, and exports SBOM (CycloneDX/SPDX) and SARIF. |
| "Is my old PHP still safe?" | Audits legacy code statically and explains the risk of end-of-life runtimes with no patch — containment and migration instead of fictional fixes. |
| "How do I explain this to leadership?" | Produces a short executive summary with priorities, effort, ownership and one next safe step. |
| "Can I block this IP?" | Uses a guarded Fail2ban workflow: dry-run first, allowlist, TTL, anti-lockout checks, audit log and rollback — and a change happens only after a human approves that exact action in their own terminal. |
| "Is my agent set up safely?" | `doctor.py` checks the workstation: Python, tools, readable logs, licence — and whether each AI harness actually asks for approval before the guard runs. |

Also included: emergency CVE triage, MITRE ATT&CK mapping, behavioral detection, guided assessments, incident-response runbooks and a versioned JSON finding schema.

---

## Install

Gaara is sold through MCP Market. After purchase the marketplace delivers the package — there is no public clone and no `npx` fetch.

### With the MCP Market Hub plugin (recommended)

On the Gaara listing, choose **Install skill → Auto-sync** for Claude Code, Claude Cowork or Codex. The plugin keeps the installed copy current when a new version is published.

### From the downloaded archive

**Direct download** gives you the whole skill as a `.tar.gz` whose name carries the version you bought. The download includes a `.sha256` beside it; check it first, then extract so that `SKILL.md` sits at the top of a folder named `gaara` inside your agent's skills directory:

```bash
sha256sum -c gaara-3.7.0.tar.gz.sha256
```

```bash
# Claude Code
mkdir -p ~/.claude/skills/gaara
tar -xzf gaara-3.7.0.tar.gz -C ~/.claude/skills/gaara --strip-components=1

# Codex
mkdir -p ~/.codex/skills/gaara
tar -xzf gaara-3.7.0.tar.gz -C ~/.codex/skills/gaara --strip-components=1

# Cursor
mkdir -p ~/.cursor/skills/gaara
tar -xzf gaara-3.7.0.tar.gz -C ~/.cursor/skills/gaara --strip-components=1

# OpenCode
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/gaara"
tar -xzf gaara-3.7.0.tar.gz -C "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/gaara" --strip-components=1
```

`--strip-components=1` assumes the archive wraps everything in one top-level folder, as multi-file skills usually do. If yours extracts `SKILL.md` directly, drop the flag.

Verify the result, then start a **new session** and ask in natural language:

```bash
test -f ~/.claude/skills/gaara/SKILL.md && echo "Gaara installed"
```

Requirements: Python 3.10+ and standard Linux tools. No root is required for read-only analysis. A manual install is a snapshot — download again to update.

---

## Quick start

Before the first audit, check the environment — it reports which tools and logs are available and whether your agent harness asks before the guarded Fail2ban script can run:

```bash
python3 scripts/doctor.py
```

```text
Analyze /var/log/auth.log and tell me whether someone is trying to break in.

My server is running PHP 5.6 and cannot be upgraded. What is the real risk?

Does this project have known vulnerabilities? Focus on what is reachable.

I think I was breached. What should I do first without destroying evidence?

Explain this finding to someone who is not technical.
```

If the request is too broad, Gaara asks at most three questions: OS/stack, exposure (internet/VPN/internal) and what prompted the question.

---

## How a response looks

Every answer follows the same order:

1. **Summary for you** — what was found and whether it needs action now.
2. **What it means** — the possible consequence, without claiming it already happened.
3. **Confirmed / possible / unverified** — evidence, hypothesis and gap kept apart.
4. **Next safe step** — one concrete action, its goal, effort, and whether it is read-only, network or a change.

For vulnerabilities, Gaara always uses four blocks:

1. **What it is**
2. **How it happens**
3. **What the impact is**
4. **How to prevent or remediate**

Technical details (CVE, CVSS, file:line, sources) come after the explanation, not instead of it.

---

## Safety model

| Control | Behavior |
|---|---|
| Analysis scripts | Read-only: `log_triage.py`, `harden_check.py`, `php_audit.py`, `deps_audit.py`, `secrets_scan.py`, `app_surface.py`, `data_exposure.py`, `advisory_check.py`, `assessment_report.py`, `validate_report.py`, `ir_triage.sh` |
| Network access | Only with explicit `--online` (CVE sources); `advisory_check.py` never uses the network |
| Secret handling | Passwords, tokens, cookies, JWTs, keys and e-mail addresses are redacted before output |
| Changes | Require explicit approval in the same session, minimal scope, TTL, audit and rollback |
| Approval | A single-use nonce minted by a human in their own terminal (`approve.py`); a name typed into a flag authorizes nothing |
| Harness gate | `doctor.py` reports whether the agent harness asks before the guard runs — approval is enforced by the harness, not by this skill |
| Fail2ban | The only write path; dry-run by default, allowlist, anti-lockout checks, `0600` JSONL audit |
| Refused work | Pentesting, exploits, third-party scanning, bypasses, malware reverse engineering, Windows/AD IR |

Gaara does not install tools, edit `sshd_config`, flush jails, disable firewalls, delete logs or run destructive commands. If a capability is unavailable, it says **not executed** and explains what is missing.

> Redaction is an additional protection, not an absolute guarantee. Review output before sharing it.

---

## Repository layout

```text
SKILL.md                  intent router, safety rules, output contract
references/               19 focused modules loaded on demand
scripts/                  20 analysis, reporting, approval and licensing tools
assets/                   configuration examples and the license public key
adapters/                 permission adapters for OpenCode, Claude Code and Codex
docs/                     technical guide and marketplace material
tests/                    525 tests, including golden outputs
```

The paid archive ships `SKILL.md`, `LICENSE`, `README.md`, `CHANGELOG.md`, `references/`, `scripts/`, `assets/` and `adapters/`. `docs/`, `tests/` and the local work log are not part of it.

**Scripts**

| Script | Purpose |
|---|---|
| `log_triage.py` | Auth/web/PHP-FPM log triage, JSON or Markdown |
| `harden_check.py` | Linux posture, score, drift and coverage |
| `php_audit.py` | Static PHP audit, including 5→8 migration blockers |
| `deps_audit.py` | Dependency CVE inventory, SBOM and SARIF |
| `secrets_scan.py` | Committed credentials, reported without ever printing the value |
| `app_surface.py` | Next.js route auth, CORS, headers and client-side variables |
| `data_exposure.py` | Supabase row level security and `service_role` exposure |
| `advisory_check.py` | nginx advisory playbooks: affected range, build module, configuration reachability and distro backport gap, each with its source |
| `assessment_report.py` | Consolidates saved JSON reports; `--audience developer` puts the gaps first |
| `validate_report.py` | Refuses a report whose claims have no evidence |
| `ir_triage.sh` | Read-only incident IoC collection |
| `approve.py` | What the human runs to approve one exact action; refuses when stdin is not a terminal |
| `approval.py` | The record behind it: digest, mint, single-use consume |
| `doctor.py` | Environment check: tools, logs, licence and harness approval posture |
| `f2b_guard.py` | Guarded Fail2ban check/ban/unban/sweep |
| `save_log_report.py` | Writes a redacted report after confirmation |
| `license_check.py` | Verifies a signed license offline; explains what the signature does and does not prove |
| `package_build.py` | Builds the deliverable archive reproducibly, with a manifest inside (seller) |

---

## Scope and limitations

- **Linux and web applications.** Windows, Active Directory and macOS incident response are out of scope.
- **Not a scanner.** Gaara correlates what is installed and configured; it does not exploit or fuzz.
- **Not a certification.** A posture score measures only the controls that were evaluated. Low coverage is reported as insufficient, not as a good grade.
- **Not a replacement for a security professional, backups, monitoring or an incident-response process.** It organizes the problem and helps you decide.
- **Dependency coverage is not absolute.** Docker layers, proprietary binaries, non-PHP code and unknown flaws are declared *not assessed*.
- **Advisory coverage is narrow on purpose.** `advisory_check.py` answers only from the reviewed playbooks that ship with this version — nginx, three CVEs today. An expired playbook, a distribution package whose backport state is unrecorded, or a fact the host did not provide yields `unknown`, which is reported as `attention`, never as clean.

---

## FAQ

**Do I need to know Linux?**
It helps, but it is not required to start. Gaara explains the terms and shows the exact command for you to review.

**Does it work offline?**
Most analysis works offline. CVE lookups require network access (`--online`); without it, Gaara states what was not evaluated.

**Can I use it in production?**
Read-only analysis, yes. Any change must be tested, explicitly approved and have a rollback path.

**Does it change my server on its own?**
No. The only write path is the guarded Fail2ban workflow. It starts with a dry-run, and the human then approves that exact action in their own terminal with `scripts/approve.py`; the resulting single-use nonce is what authorizes `--execute`. A name in a flag is not enough. Run `scripts/doctor.py` to see whether your harness even asks before running the guard.

**Is the security score a certification?**
No. It is an estimate based on the evaluated controls, with declared coverage.

**Which agents are supported?**
Any agent that reads `SKILL.md`, including Claude Code, Codex, Cursor, OpenCode, Gemini CLI and OpenClaw. Skillfish installs to 30+ agents.

**Which language does it answer in?**
The language you write in. English is the default; Portuguese is fully supported.

---

## Support

- Documentation: [`docs/technical-guide.md`](docs/technical-guide.md)
- Issues and questions: open an issue in this repository or use the support channel provided with your purchase.
- When reporting a problem, include the tested version (`git rev-parse --short HEAD`), the agent used, the command and a sanitized excerpt. Never paste secrets, `.env` files or customer data.

---

## License

Commercial license, sold per seat. You may use Gaara in your own organization and in client work, but you may not redistribute, resell or publish the skill files. The full terms are in [`LICENSE`](LICENSE); the editions, seats and update window are in [`docs/licensing.md`](docs/licensing.md).

A license is a signed JSON file verified offline:

```bash
python3 scripts/license_check.py buyer.json
```

Ed25519, standard library only, no network and no license server. The checker prints what the signature proves and what it does not.

Third-party names and trademarks belong to their respective owners.
