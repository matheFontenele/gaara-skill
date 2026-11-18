# Marketplace listing — copy deck

Ready-to-paste material for the MCP Market seller dashboard. Keep the claims aligned with `SKILL.md` and the README.

---

## Identity

**Product name:** Gaara

**Tagline (60 chars):**
Defensive security that explains itself.

**Short description (160 chars):**
A defensive security copilot for Linux servers and web apps. Triage logs, assess posture, audit dependencies and explain the next safe step — read-only by default.

**Category:** Developer Tools / Security

**Secondary categories:** Productivity & Workflow, Learning & Documentation

**License:** Commercial (proprietary). Buyers may use it internally and in client work; no redistribution or resale.

**Install:** delivered by MCP Market after purchase — **Install skill → Auto-sync** (Claude Code, Claude Cowork, Codex) or **Direct download** (`.tar.gz` for any agent). No public repository, no external install command.

**Support:** [add your support channel] — buyers keep access to the version they paid for.

---

## Description field (≤1000 characters)

For the seller dashboard's **Description** box (BuySkills / MCP Market), which accepts markdown and caps at 1000 characters. 948 characters as written.

```markdown
**Gaara — defensive security that explains itself.**

Turns logs, host configuration, PHP code and dependencies into a decision you can act on: plain language, evidence, sources and stated limits. For developers who run a server without a security team.

- **Log triage** — brute force, credential stuffing, scanning, path traversal and API abuse.
- **Host posture and drift** — SSH, firewall, kernel, TLS, Docker and open ports; coverage stated, not assumed.
- **Dependencies** — CVE correlation via OSV/NVD, CISA KEV and EPSS, OWASP Top 10:2025.
- **Legacy PHP** — dangerous patterns, secrets and PHP 5 to 8 migration blockers.
- **Incident response** — read-only evidence collection, hashing and containment guidance.

Every answer starts with *what this means for you* and ends with **one next safe step**. Read-only by default; the only write path is a Fail2ban workflow with dry-run, allowlist, TTL and audit.

Linux only. Not a pentest tool.
```

If the field rejects the bullet list, use the same text with the five bullets joined into one paragraph separated by semicolons.

---

## About

Gaara is a defensive security copilot for Linux servers and web applications. It turns logs, dependency inventories, PHP code and host configuration into a decision you can act on — in plain language, with evidence, sources and declared limits.

It is built for the person responsible for a site or server who does not work in security all day: the developer, the infrastructure generalist, the small-team lead. Every answer starts with **what this means for you**, then separates confirmed, possible and unverified, and ends with **one next safe step**.

Unlike a scanner that only lists CVEs, Gaara explains the problem, the condition required for exploitation, the possible impact and what to do first — including when no patch exists. Analysis is read-only by default. The only write path is a guarded Fail2ban workflow with allowlist, TTL, audit and rollback.

---

## Key features

- **Log triage in plain language** — brute force, credential stuffing, scanning, path traversal and API abuse across `auth.log`, web access logs and PHP-FPM.
- **Linux posture and drift** — SSH, firewall, kernel, permissions, TLS, Docker, listening ports and updates, with score coverage made explicit.
- **Dependency intelligence** — inventory from Composer, npm, pip, Cargo and more; CVE correlation via OSV/NVD; CISA KEV and EPSS context; OWASP Top 10:2025 mapping.
- **SBOM and SARIF** — CycloneDX and SPDX inventories plus SARIF 2.1.0 export for CI pipelines.
- **Legacy PHP auditing** — dangerous patterns, secrets, SQL injection and PHP 5→8 migration blockers, including end-of-life runtimes with no patch.
- **Incident response** — read-only IoC collection, evidence hashing, chain of custody and containment guidance.
- **Emergency CVE workflow** — exposure check, patch availability, mitigation and rollback in one flow.
- **Guarded remediation** — dry-run first; Fail2ban actions require explicit `--execute --approved-by`; every decision is audited.
- **Four-block vulnerability explanations** — what it is, how it happens, impact, prevention/remediation.
- **Honest coverage** — what was not assessed is declared, never presented as safe.

---

## Use cases

1. **A suspicious server on a Friday night.** Triage the last 24 hours of auth and web logs, separate a bot scan from a real intrusion attempt, and get one containment step.
2. **A PHP 5.6 application that cannot be migrated this quarter.** Understand what is exposed, what can be contained today and what migration actually requires.
3. **A dependency alert from a customer or auditor.** Confirm whether the affected version is present, whether the vulnerable path is reachable and what the compatible fix is.
4. **A quarterly server review.** Produce a posture report with priorities for today, this week and this month — plus what is already working.
5. **An incident with no dedicated security team.** Preserve evidence, avoid destroying logs and know when to escalate.
6. **Explaining risk to leadership.** Turn a technical finding into a short, accurate summary with effort, owner and next step.

---

## Pricing

Recommended launch structure:

| Offer | Price | Notes |
|---|---|---|
| Launch price | **US$ 29** | First 100 buyers; lifetime access to 3.x updates |
| Standard | **US$ 49** | After launch |
| Team / agency | **US$ 149** | Up to 10 seats and use in client work |

Rationale: comparable paid agent skills sit between US$ 19 and US$ 79. Gaara includes 16 reference modules, 8 scripts and a 193-test suite, so it should not be priced as a single prompt. Start at US$ 29 to earn reviews, then move to US$ 49.

Do not promise a discount you cannot honor. MCP Market handles checkout and payouts through Stripe Connect.

---

## FAQ (for the listing)

**Do I need to be a security expert?**
No. Gaara explains each term on first use and gives you the exact command to review. It is designed for developers and infrastructure generalists, not only security specialists.

**Does it change my server?**
No, not by default. Analysis is read-only. The only write path is the Fail2ban guard, and it requires an explicit `--execute --approved-by` after a reviewed dry-run.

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
- [ ] Version `v3.0.0` published in the listing and the tag pushed.
- [ ] Seller account and Stripe Connect verified.
- [ ] Price, license and refund policy set.
- [ ] About, features, use cases and FAQ pasted from this deck.
- [ ] At least three screenshots without sensitive data.
- [ ] Support channel monitored.
