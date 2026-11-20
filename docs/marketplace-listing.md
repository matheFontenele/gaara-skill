# Marketplace listing — copy deck

Ready-to-paste material for the MCP Market seller dashboard. Keep the claims aligned with `SKILL.md` and the README.

---

## Identity

**Product name:** Gaara

**Tagline (60 chars):**
Security answers for apps nobody audited.

**Short description (160 chars):**
Checks the app you built — logins, leaked keys, database rules, raw HTML — and the server it runs on. Plain language, evidence, and what it did not check.

**Category:** Developer Tools / Security

**Secondary categories:** Productivity & Workflow, Learning & Documentation

**License:** Commercial (proprietary). Buyers may use it internally and in client work; no redistribution or resale.

**Install:** delivered by MCP Market after purchase — **Install skill → Auto-sync** (Claude Code, Claude Cowork, Codex) or **Direct download** (`.tar.gz` for any agent). No public repository, no external install command.

**Support:** [add your support channel] — buyers keep access to the version they paid for.

---

## Description field (≤1000 characters)

For the seller dashboard's **Description** box (BuySkills / MCP Market), which accepts markdown and caps at 1000 characters. 877 characters as written.

```markdown
**You shipped an app. Nobody checked it.**

Gaara reads the project you built and the server it runs on, then tells you what is exposed — in language you don't need a security team to understand. Every report opens with **what was not checked**, so "no findings" never reads as "you are safe".

For the app itself:
- **Routes with no login** — a handler that changes data and never asks who is calling.
- **Keys that ship to the browser** — committed credentials, `NEXT_PUBLIC_*` secrets.
- **An open database** — Supabase tables with row level security off, or a policy that gives every row to anyone.
- **Raw HTML** — `dangerouslySetInnerHTML` with no sanitizer in the path.

For the server: log triage, SSH/firewall/TLS posture, dependency CVEs, legacy PHP.

Read-only by default. Each finding carries the file, the line and the argument that would make it a false positive.
```

If the field rejects the bullet list, use the same text with the five bullets joined into one paragraph separated by semicolons.

---

## About

Gaara is a security check for people who shipped software without a security team: the developer who built an app with AI, the one person who also owns the server. It reads the project and the host, then turns routes, keys, database rules, logs, dependencies and configuration into a decision you can act on — in plain language, with evidence and declared limits.

It is built for the person responsible for a site or server who does not work in security all day: the developer, the infrastructure generalist, the small-team lead. Every answer starts with **what this means for you**, then separates confirmed, possible and unverified, and ends with **one next safe step**.

Unlike a scanner that only lists CVEs, Gaara explains the problem, the condition required for exploitation, the possible impact and what to do first — including when no patch exists. Analysis is read-only by default. The only write path is a guarded Fail2ban workflow with allowlist, TTL, audit and rollback.

---

## Key features

- **Application checks** — routes that change data with no login, credentials committed to the repository, `NEXT_PUBLIC_*` values that reach the browser, raw HTML with no sanitizer, and Supabase tables whose row level security is off or open to everyone.
- **Log triage in plain language** — brute force, credential stuffing, scanning, path traversal and API abuse across `auth.log`, web access logs and PHP-FPM.
- **Linux posture and drift** — SSH, firewall, kernel, permissions, TLS, Docker, listening ports and updates, with score coverage made explicit.
- **Dependency intelligence** — inventory from Composer, npm, pip, Cargo and more; CVE correlation via OSV/NVD; CISA KEV and EPSS context; OWASP Top 10:2025 mapping.
- **SBOM and SARIF** — CycloneDX and SPDX inventories plus SARIF 2.1.0 export for CI pipelines.
- **Legacy PHP auditing** — dangerous patterns, secrets, SQL injection and PHP 5→8 migration blockers, including end-of-life runtimes with no patch.
- **Incident response** — read-only IoC collection, evidence hashing, chain of custody and containment guidance.
- **Emergency CVE workflow** — exposure check, patch availability, mitigation and rollback in one flow.
- **Guarded remediation** — dry-run first; a Fail2ban action needs a single-use nonce that a human mints in their own terminal, so a name in a flag cannot authorize anything; every decision is audited.
- **Environment check** — `doctor.py` reports the tools, log paths and licence on the workstation, and whether each AI harness actually asks before the guarded script runs; `adapters/` ships the minimal configuration for OpenCode (both schemas), Claude Code and Codex.
- **Four-block vulnerability explanations** — what it is, how it happens, impact, prevention/remediation.
- **Honest coverage** — what was not assessed is declared, never presented as safe.

---

## Use cases

1. **An app you built with AI and cannot fully read.** Find what is exposed before a customer or a crawler does: open routes, leaked keys, an unprotected table.
2. **A suspicious server on a Friday night.** Triage the last 24 hours of auth and web logs, separate a bot scan from a real intrusion attempt, and get one containment step.
3. **A PHP 5.6 application that cannot be migrated this quarter.** Understand what is exposed, what can be contained today and what migration actually requires.
4. **A dependency alert from a customer or auditor.** Confirm whether the affected version is present, whether the vulnerable path is reachable and what the compatible fix is.
5. **A quarterly server review.** Produce a posture report with priorities for today, this week and this month — plus what is already working.
6. **An incident with no dedicated security team.** Preserve evidence, avoid destroying logs and know when to escalate.
7. **Explaining risk to leadership.** Turn a technical finding into a short, accurate summary with effort, owner and next step.

---

## Pricing

The editions and the reasoning are in [`licensing.md`](licensing.md). Summary:

| Offer | Price | Seats | Update window |
|---|---|---|---|
| **Developer** | **US$ 39** one-time | 1 | 12 months |
| **Practice** | **US$ 499** | up to 5 | 12 months |
| **Practice** (larger) | **US$ 999** | up to 15 | 12 months |

Both editions include the full skill — every reference module, script and the
test suite. The difference is seats and support, not capability. Do not promise
a discount, a release schedule or a feature date that is not already true.

Checkout, taxes and refunds are handled by a merchant of record (Paddle).
Marketplace checkout applies if the listing is sold there instead; the prices
above are the same either way.

## FAQ (for the listing)

**Do I need to be a security expert?**
No. Gaara explains each term on first use and gives you the exact command to review. It is designed for developers and infrastructure generalists, not only security specialists.

**Does it change my server?**
No, not by default. Analysis is read-only. The only write path is the Fail2ban guard: a dry-run, then a human approving that exact action in their own terminal, then a single-use nonce consumed by `--execute`. A name in a flag is not enough.

**Which agents does it work with?**
Any agent that loads `SKILL.md`: Claude Code, Codex, Cursor, OpenCode, Gemini CLI, OpenClaw and similar. Auto-sync installs directly into Claude Code, Claude Cowork and Codex; every other agent uses the downloaded archive.

**Does it need internet access?**
Only for CVE lookups (`--online`). Log triage, posture, PHP auditing and dependency inventory work offline.

**Is it a scanner or a pentest tool?**
No. It does not exploit, fuzz or scan third parties. It correlates what is installed and configured and explains what to do next.

**Does it support Windows or Active Directory?**
No. The scope is Linux servers and web applications.

**Which language does it answer in?**
The language you write in. English is the default; Portuguese is fully supported.

**What is included in updates?**
Fixes and new modules in the 3.x line, delivered through MCP Market. Auto-sync picks them up; manual downloads need a fresh archive.

**What is the refund policy?**
Follow the marketplace policy. If something is broken, open a support issue with the tested version and a sanitized excerpt.

---

## Screenshots / assets to prepare

1. **Hero:** terminal or chat showing a log-triage answer with "Summary for you" and "Next safe step".
2. **Posture report:** horizon plan table (today / this week / this month).
3. **Dependency finding:** four-block vulnerability explanation with a source link.
4. **Safety:** dry-run output of `f2b_guard.py` with rollback and audit.
5. **Coverage:** "what was not assessed" section.
6. **Logo/icon:** 512×512 PNG, dark background, sand-tan accent (Gaara theme), no text smaller than 48 px.

Avoid screenshots with real IPs, hostnames, tokens or customer data. Use documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`).

---

## Publishing checklist

- [ ] English README and technical guide reviewed.
- [ ] `SKILL.md` frontmatter has `name`, `description`, `version`, `license`.
- [ ] API keys, `.env`, audit files and customer data absent from the repo.
- [ ] `TODO.local.md` and internal planning ignored by Git.
- [ ] Full test suite green.
- [ ] Private repository import enabled by MCP Market support (`support@mcpmarket.com`).
- [ ] Skill imported and a version published from the repository.
- [ ] Purchase flow tested end to end on a clean machine: checkout → download → install → new session.
- [ ] Smoke test in at least two agents (Claude Code/Codex/OpenCode).
- [ ] Version `v3.7.0` published in the listing and the tag pushed.
- [ ] Seller account and Stripe Connect verified.
- [ ] Price, license and refund policy set.
- [ ] About, features, use cases and FAQ pasted from this deck.
- [ ] At least three screenshots without sensitive data.
- [ ] Support channel monitored.
