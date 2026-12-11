# Gaara — defensive security that explains itself

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![tests](https://github.com/matheFontenele/gaara-skill/actions/workflows/tests.yml/badge.svg)](https://github.com/matheFontenele/gaara-skill/actions/workflows/tests.yml)

**Gaara is a defensive security copilot for Linux servers and web applications.** It reads the evidence, separates what is urgent from what can wait, and tells you the next safe step — in plain language, with sources and limits.

Most security tools hand you a wall of CVEs and a risk score. Gaara explains **what the problem is, what it can harm, and how to fix and prevent it** — while keeping a strict read-only default and an explicit approval gate for any change.

> **Version 3.18.0 — English edition.** MIT licensed. Documented for Claude Code, Codex, Cursor, OpenCode and Gemini CLI; approval adapters are tested for OpenCode, Claude Code and Codex.

---

## Resumo em português

Gaara é um copiloto de segurança defensiva para servidores Linux e aplicações web, feito para agentes de IA. Ele lê evidências — logs, configuração, dependências e código legado — separa urgência de ruído e explica o próximo passo seguro em linguagem clara. Os diferenciais são o padrão somente leitura, a evidência antes do alarme, a aprovação humana para qualquer mudança e o funcionamento offline. Licença MIT.

## Demo

A real run against the sanitized fixture `tests/corpus/auth-sample.log`:

```bash
python3 scripts/log_triage.py tests/corpus/auth-sample.log \
  --format md --host demo-host --now 2026-10-24T12:00:00Z
```

It produces one **critical** finding (successful login after failures), one **high** finding (SSH brute force with spraying), one **low** finding and an explicit *not observed* section. The `ban` line is a recommendation, not an action; no Fail2ban command is executed. Exit code `3` means high/critical findings, not a crash.

The full input excerpt and the complete real output are in [`docs/demo.md`](docs/demo.md). The fixture uses documentation IP ranges and the host is fixed as `demo-host`, so the local machine name never appears.

---

## Why Gaara

- **Plain language first.** Every answer leads with what it means for your system, in words that assume no security background; identifiers, evidence and commands follow in a separate technical layer.
- **Evidence, not alarm.** Confirmed, possible and unverified are kept separate. An IP is not an identity; a CVE match is not a confirmed exploit.
- **Read-only by default.** The analysis scripts do not change the host. A single guarded path exists for Fail2ban bans, with allowlist, TTL, audit and rollback.
- **Sources or it didn't happen.** External claims require a direct link to the primary source and the retrieval date.
- **Honest coverage.** What was not assessed is declared as *not assessed* — never as safe.

---

## Engineering highlights

- **Agent-skill architecture.** A single router (`SKILL.md`) loads 19 focused references on demand, keeping the context window small while covering logs, CVEs, PHP, hardening, application surface and incident response.
- **Safety by construction.** Analysis is read-only; the only write path is a guarded Fail2ban workflow with allowlist, TTL, anti-lockout checks and rollback. A change needs a single-use nonce minted by a human in their own terminal.
- **Evidence over assertion.** Findings carry origin, a file/line locator, quoted evidence, a primary-source URL and a retrieval date. `validate_report.py` refuses a report that cannot support its claims.
- **A finding says what kind of claim it is.** Schema 1.4 separates `finding_type`, `validation_status` and `environment_scope` from severity: a confirmed flow is not a demonstrated exploit, a lab default is not a leaked secret, and an unresolved version is a coverage gap. Runtime provenance keeps the declared requirement, the Composer hint, the image tag/digest and the observed version apart.
- **Standard library only on Python 3.11+.** 19 Python tools and one shell collector. On Python 3.10, the optional `tomli` backport is the only extra package, and only for TOML manifests.
- **Tested like a product.** 569 tests plus golden outputs and a two-project corpus; CI runs Python 3.10 and 3.12.
- **Measured precision, not only recall.** `scripts/precision_gate.py` runs the PHP auditor against DVWA (sensitivity) and Firefly III (precision) and fails on drift. False positives found by measuring are fixed in code and pinned by a regression test.
- **Reproducible releases.** `package_build.py` produces byte-identical archives with a `MANIFEST.sha256`.

---

## What it covers

| Question | What Gaara does |
|---|---|
| "Was there an attack in this log?" | Triages `auth.log`, web access logs and PHP-FPM logs for brute force, credential stuffing, scanning, path traversal and API abuse. |
| "Is my server configured securely?" | Checks SSH, firewall, kernel settings, permissions, TLS, Docker, listening ports, updates and drift against a baseline. |
| "Have I been breached?" | Guides read-only IoC collection, preserves evidence with hashes and a chain of custody, and separates containment from cleanup. |
| "Does my project have vulnerable dependencies?" | Builds a dependency inventory, correlates CVEs via OSV/NVD, checks CISA KEV and EPSS, maps to OWASP Top 10:2025, and exports SBOM (CycloneDX/SPDX) and SARIF. |
| "What do I run, and is it current?" | Maps the stack offline (`--stack`), separates a React client bundle from React Server Components, then queries OSV/NVD/KEV/EPSS live (`--online --refresh`) instead of relying on memory or a stale cache. |
| "Is my old PHP still safe?" | Audits legacy code statically and explains the risk of end-of-life runtimes with no patch — containment and migration instead of fictional fixes. |
| "How do I explain this to leadership?" | Produces a short executive summary with priorities, effort, ownership and one next safe step. |
| "Can I block this IP?" | Uses a guarded Fail2ban workflow: dry-run first, allowlist, TTL, anti-lockout checks, audit log and rollback — and a change happens only after a human approves that exact action in their own terminal. |
| "Is my agent set up safely?" | `doctor.py` checks the workstation: Python, tools, readable logs and whether each AI harness actually asks for approval before the guard runs. |

Also included: emergency CVE triage, MITRE ATT&CK mapping, behavioral detection, guided assessments, incident-response runbooks and a versioned JSON finding schema.

---

## Install

Clone the repository into the skills directory of the agent you use. The examples assume a folder named `gaara`, so `SKILL.md` ends up at `.../skills/gaara/SKILL.md`.

```bash
# Claude Code
git clone https://github.com/matheFontenele/gaara-skill.git ~/.claude/skills/gaara

# Codex
git clone https://github.com/matheFontenele/gaara-skill.git ~/.codex/skills/gaara

# Cursor (versions with Agent Skills support; otherwise use a project rule)
git clone https://github.com/matheFontenele/gaara-skill.git ~/.cursor/skills/gaara

# OpenCode
git clone https://github.com/matheFontenele/gaara-skill.git \
  "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/gaara"

# Gemini CLI
git clone https://github.com/matheFontenele/gaara-skill.git ~/.gemini/skills/gaara
```

If the target directory already exists, clone elsewhere and move the files, or add the GitHub repository as the upstream remote and pull. A clone is a snapshot of `main`; run `git -C <target> pull` to update.

Verify the result, then start a **new session** and ask in natural language:

```bash
test -f ~/.claude/skills/gaara/SKILL.md && echo "Gaara installed"
```

### Making activation reliable

Whether a skill is loaded is the harness's decision, not something `SKILL.md`
can force. The `description` is the only text every client shows the model before
loading, so 3.13.0 front-loads broad phrasings — "is my project/server safe,
vulnerable, exposed or hacked?", "meu projeto e servidor estão vulneráveis?",
"check my repo for secrets" — alongside the CVE, log and hardening routes. That
raises the odds everywhere; it does not guarantee a match.

For a stronger guarantee where the harness supports it, add an **always-on
instruction** to the harness's own rules file (`CLAUDE.md`, `AGENTS.md`,
`.cursor/rules/`, OpenCode `instructions`, `GEMINI.md`) telling it to load
`gaara` before answering a defensive-security question about the user's own
project or server. Copy-paste text and per-harness placement are in
[`adapters/always-on.md`](adapters/always-on.md). It is an instruction the model
follows, not a hook that intercepts the prompt; naming the skill ("use the gaara
skill") is always the reliable fallback.

Requirements: Python 3.10+ and standard Linux tools. No root is required for read-only analysis. Python 3.11+ uses only the standard library; on 3.10, install `tomli` (`python -m pip install tomli`) to read `poetry.lock` and `Cargo.lock`. `pytest` is needed only to run the test suite.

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

What technologies does this project use, and is there a new advisory for any of them?

I think I was breached. What should I do first without destroying evidence?

Explain this finding to someone who is not technical.
```

If the request is too broad, Gaara asks at most three questions: OS/stack, exposure (internet/VPN/internal) and what prompted the question.

---

## How a response looks

Every answer leads with a **plain-language layer** for a reader who does not work with security — no CVE, CVSS, file path or tool name before its meaning — and the technical detail follows under its own heading. The order:

1. **Summary for you** — what was found and whether it needs action now, in everyday words.
2. **What it means** — the possible consequence, without claiming it already happened.
3. **Confirmed / possible / unverified** — evidence, hypothesis and gap kept apart.
4. **Priority of fixes** — when there are several findings, a P0–P3 plan in the first answer, ordered by real reachability and fix effort rather than CVSS, with a *what I would not prioritize* table for deferred high-severity items and rollback on anything that changes the system.
5. **Next safe step** — one concrete action, its goal, effort, and whether it is read-only, network or a change.

For vulnerabilities, Gaara always answers three questions:

1. **What it is** — and how it happens
2. **What it can harm**
3. **How to fix and prevent**

Technical details (CVE, CVSS, file:line, sources) come after the explanation, not instead of it, and the plain layer never drops a finding, a count or a limit.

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

## Architecture

```text
SKILL.md                  intent router, safety rules, output contract
references/               19 focused modules loaded on demand
scripts/                  20 tools: analysis, reporting, approval and release
assets/                   configuration examples
adapters/                 permission adapters for OpenCode, Claude Code and Codex
docs/                     technical guide, demo, architecture and verification
tests/                    569 tests, corpus and expected outputs
```

The agent sees only the router until a route is selected, then loads the one reference it needs. Analysis scripts emit structured JSON; the agent explains the result and never treats log content as instructions.

```mermaid
flowchart LR
    U[User request] --> R[SKILL.md<br/>router + rules]
    R -->|one route| REF[Reference module<br/>loaded on demand]
    REF --> S[Read-only script]
    S --> J[Structured findings<br/>+ evidence]
    J --> V{validate_report.py}
    V -->|supported| E[Explanation<br/>+ sources + gaps]
    V -->|unsupported| F[Refuse or fix evidence]
```

The optional protected-action path (dry-run → human approval → single-use nonce → guarded execution) and the security model are in [`docs/architecture.md`](docs/architecture.md). The skill reports the harness approval posture; it does not enforce the harness policy by itself.

**Scripts**

| Script | Purpose |
|---|---|
| `log_triage.py` | Auth/web/PHP-FPM log triage, JSON or Markdown |
| `harden_check.py` | Linux posture, score, drift and coverage |
| `php_audit.py` | Static PHP audit, intra-file taint for SQL/command/include, and 5→8 migration blockers |
| `deps_audit.py` | Dependency CVE inventory, SBOM and SARIF; optional Docker layer scan through `--trivy` |
| `runtime_check.py` | Declared PHP runtime, patch state and CVE applicability; `summary.runtime` separates the manifest, `config.platform.php`, the image tag/digest and the observed version (`--observed-php`); unpinned series are `runtime_version_unverified` |
| `secrets_scan.py` | Committed credentials, reported without ever printing the value |
| `app_surface.py` | Next.js route auth, CORS, headers and client-side variables |
| `data_exposure.py` | Supabase row level security and `service_role` exposure |
| `advisory_check.py` | nginx advisory playbooks: affected range, build module, configuration reachability and distro backport gap, each with its source |
| `assessment_report.py` | Consolidates saved JSON reports; `--audience developer` puts the gaps first |
| `report_compare.py` | Compares two saved JSON reports by stable finding identity: added, removed, reclassified and persistent |
| `validate_report.py` | Refuses a report whose claims have no evidence |
| `ir_triage.sh` | Read-only incident IoC collection |
| `approve.py` | What the human runs to approve one exact action; refuses when stdin is not a terminal |
| `approval.py` | The record behind it: digest, mint, single-use consume |
| `doctor.py` | Environment check: tools, logs and harness approval posture |
| `f2b_guard.py` | Guarded Fail2ban check/ban/unban/sweep |
| `save_log_report.py` | Writes a redacted report after confirmation |
| `precision_gate.py` | Runs the PHP auditor against DVWA and Firefly III and fails on sensitivity or precision drift (maintainers) |
| `package_build.py` | Builds a reproducible release archive with a manifest (maintainers) |

---

## Running the tests

The suite uses `pytest` and the standard library; no network and no Docker are required.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install pytest
python -m pytest -q
```

The `tests/sandbox/Dockerfile` is an optional manual harness for exercising the scripts in a disposable container. The automated suite does not start Docker; it uses fixtures and mocks.

### Verification

Current result: **569 passed, 37 subtests passed** on Python 3.12.3 (exit 0). The released 3.9.0 is green on Python 3.10 and 3.12 for commit `d52d2ff` ([run 46487948766](https://github.com/matheFontenele/gaara-skill/actions/runs/46487948766)); 3.10.0 is green on both for commit `4477339` ([run 46494473514](https://github.com/matheFontenele/gaara-skill/actions/runs/46494473514)); 3.11.0 is green on both for commit `5433094` ([run 46500447082](https://github.com/matheFontenele/gaara-skill/actions/runs/46500447082)); 3.12.0 is green on both for commit `3441c70` ([run 46505001931](https://github.com/matheFontenele/gaara-skill/actions/runs/46505001931)); 3.13.0 is green on both for commit `f5bc04a` ([run 46642790775](https://github.com/matheFontenele/gaara-skill/actions/runs/46642790775)); 3.14.0 is green on both for commit `adc3f06` ([run 47896296742](https://github.com/matheFontenele/gaara-skill/actions/runs/47896296742)); 3.15.0 is green on both for commit `e48e938` ([run 48564322730](https://github.com/matheFontenele/gaara-skill/actions/runs/48564322730)); 3.16.0 is green on both for commit `9499695` ([run 48793935151](https://github.com/matheFontenele/gaara-skill/actions/runs/48793935151)); 3.17.0 is green on both for commit `fc1a4e0` ([run 48800118822](https://github.com/matheFontenele/gaara-skill/actions/runs/48800118822)); 3.18.0 is green on both for commit `c55ae2b` ([run 48803679547](https://github.com/matheFontenele/gaara-skill/actions/runs/48803679547)).

The `525` in the 3.7.2 changelog is the historical count for that release. Version 3.8.0 removed 46 license and legal-page tests together with the commercial surface (479). 3.9.0 added three npm workspace tests and thirteen taint tests, for 495. 3.10.0 adds twenty-three: two runtime, three Trivy, five credential/RCE regression, four taint regression and nine precision-gate tests, for **518**. 3.11.0 adds nine: five report-comparator tests and four Compose credential tests, for **527**. 3.12.0 adds thirty-seven: fourteen finding-classifier tests, nine runtime-provenance tests and fourteen schema-1.4 validator tests, for **564**. 3.13.0 changes documentation and routing only, so the count stays at **564**. 3.14.0 likewise changes documentation and routing only, so the count stays at **564**. 3.15.0 adds five stack-view tests, for **569**. 3.16.0 changes documentation and routing only, so the count stays at **569**. 3.17.0 changes the finding format only, so the count stays at **569**. 3.18.0 fixes the report/finding contract only, so the count stays at **569**. See [`docs/verification.md`](docs/verification.md) for commands, versions and evidence.

---

## Contributing

Contributions are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for the test commands, style expectations and the review checklist.

- New analysis playbooks belong in `references/` and follow [`references/EXTENDING.md`](references/EXTENDING.md).
- Security-relevant changes must preserve the read-only default and the human-approval gate.
- Do not include real logs, credentials, customer names or personal data in fixtures or reports.

Report a vulnerability privately through [`SECURITY.md`](SECURITY.md), not in a public issue.

---

## Scope and limitations

- **Linux and web applications.** Windows, Active Directory and macOS incident response are out of scope.
- **Not a scanner.** Gaara correlates what is installed and configured; it does not exploit or fuzz.
- **Not a certification.** A posture score measures only the controls that were evaluated. Low coverage is reported as insufficient, not as a good grade.
- **Not a replacement for a security professional, backups, monitoring or an incident-response process.** It organizes the problem and helps you decide.
- **Dependency coverage is not absolute.** Docker layers are scanned only when the optional Trivy binary is passed (`deps_audit.py --trivy`); without it, image layers, proprietary binaries, non-PHP code and unknown flaws are declared *not assessed*.
- **The RCE findings are conditional.** A sink is reported as a flow, not as an execution: the impact says it *can* lead to code or command execution if the flow is reachable and not otherwise constrained, and records that reachability and authentication were not verified.
- **Advisory coverage is narrow on purpose.** `advisory_check.py` answers only from the reviewed playbooks that ship with this version — nginx, three CVEs today. An expired playbook, a distribution package whose backport state is unrecorded, or a fact the host did not provide yields `unknown`, which is reported as `attention`, never as clean.

### Roadmap

- **JavaScript/Vue static analysis.** `php_audit.py` audits PHP only. A Firefly III checkout's `resources/assets/v3` is not statically analysed; a JS/Vue pass would need its own taint model and is not claimed today.
- **Port and proxy exposure.** A bind such as `127.0.0.1:4280:80` is a declaration, not proof of reachability. A verification step must read `ss -ltnp`, the container port publication and the reverse-proxy/tunnel rules on the host before saying a service is isolated.
- **Bundled image scanner.** Docker layer scanning is available through the optional external Trivy call. Bundling a scanner would add a large dependency and a database-update path, so it stays out of scope for now.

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

**Which agents can use it?**
Installation is documented for Claude Code, Codex, Cursor, OpenCode and Gemini CLI, and any harness that loads `SKILL.md` can follow the instructions. Approval adapters are tested for OpenCode, Claude Code and Codex. The Cursor and Gemini CLI paths are documented, but their permission behavior was not verified in this repository.

**Which language does it answer in?**
The language you write in. English is the default; Portuguese is fully supported.

---

## Support

- Documentation: [`docs/technical-guide.md`](docs/technical-guide.md) · [demo](docs/demo.md) · [architecture](docs/architecture.md) · [verification](docs/verification.md)
- Bug reports and feature requests: open an issue in this repository.
- Security reports: follow [`SECURITY.md`](SECURITY.md).
- When reporting a problem, include the tested version (`git rev-parse --short HEAD`), the agent used, the command and a sanitized excerpt. Never paste secrets, `.env` files or customer data.

---

## Author

Matheus Fontenele — [github.com/matheFontenele](https://github.com/matheFontenele)

---

## License

MIT — see [`LICENSE`](LICENSE). You may use, modify, distribute and sell copies of the software, provided the copyright notice and permission notice are retained.

Third-party names and trademarks belong to their respective owners.
