<!-- gaara-module
id: report-templates
version: 2.1.0
requires: [finding-schema, vulnerability-standard]
scripts: []
-->

# Report Templates

> The general rules apply to every template: no secrets, no guessing, no jargon without translation. Every number has a source. Every command is copyable.

---

## General rules

1. **Start with a summary for the person responsible:** what was found, what it may mean and which decision is required.
2. **Separate fact, hypothesis and gap:** observed evidence ≠ confirmed impact ≠ compromise.
3. **Every finding has severity and confidence**, translated into practical language; CVSS/KEV/EPSS do not replace context.
4. **Every log excerpt is redacted** and cited with file and window.
5. **"Not observed" and "not assessed" are different:** say what the tool looked for and what fell outside the scope.
6. **One recommendation per line of action**, with goal, effort and risk; for actions that change something, ask for approval.
7. **No "possibly maybe".** If you do not know, write exactly what is missing to know.
8. **The audience defines the language:** explain acronyms on first occurrence and keep the technical detail in its own section.
9. **Every report opens with the plain-language layer** (`SKILL.md` §8.2, R12): one to three sentences, no CVE, CVSS, file path, tool name or severity code, saying what was looked at, what it means and what to do today. Any table (findings, top fixes, posture detail) is an **index or summary**; it never replaces the three answers (§6) on a finding you detail. A finding is never shipped as a lone table row: the row links to its "what it can harm" and "how to fix and prevent".

---

## 1. Daily digest (triage)

```markdown
# Triage — {host} — {date}

**Window:** {start} → {end}
**Sources:** auth.log, nginx/access.log, nginx/error.log
**Verdict:** {stable | attention | incident in progress}

## One-line summary
{e.g. 41k requests, 3 IPs above the threshold, no indication of success.}

## Findings
| # | Sev | Confidence | Finding | Evidence | Action |
|---|-----|-----------|--------|-----------|------|
| 1 | High | High | SSH brute force from 203.0.113.45 | 312 failures, 02:10–02:41 | Ban 24h (approved) |
| 2 | Medium | Medium | Path scan on /.env, /wp-admin | 88 req, 404 | Monitor |

## Top talkers
| IP | Requests | % | Dominant status | Note |
|----|-------------|---|------------------|------------|

## Authentication
- Failures: {n} ({Δ vs. yesterday})
- Successes: {n}
- New IPs with success: {n} — {list}

## Active bans
| IP | Jail | Since | Expires |
|----|------|-------|--------|

## Not observed
- {e.g. no atypical outbound connection; no new file in the webroot}

## Next step
{single, concrete action}
```

---

## 2. Incident report

```markdown
# Incident {ID} — {short title}

| | |
|---|---|
| **Severity** | Critical |
| **State** | {containing / contained / eradicated / closed} |
| **Detected at** | {timestamp} |
| **Contained at** | {timestamp} |
| **Duration** | {time} |
| **Affected hosts** | {list} |
| **Data involved** | {yes/no — if yes, classify} |

## 1. Executive summary
{3–5 lines. What happened, what was done, what the residual risk is.}

## 2. Timeline
| Time (UTC) | Event | Source |
|-----------|--------|-------|
| 2026-10-21 14:07 | First PHP worker crash | php-fpm.log |
| 2026-10-21 14:09 | Anomalous request to /index.php | access.log |

## 3. Entry vector
- **Primary hypothesis:** {e.g. CVE-2026-109618 — RCE in the PHP core}
- **Confidence:** {high/medium/low}
- **Evidence:** {cite}
- **Discarded hypotheses:** {list + why}

## 4. IoCs

### Network
| Type | Value | Context |
|------|-------|----------|
| IPv4 | 203.0.113.45 | Origin of the attempts |
| Domain | example.invalid | Callback destination |

### Host
| Type | Value | Context |
|------|-------|----------|
| Path | /var/www/html/up.php | Suspected webshell |
| SHA256 hash | {hash} | Collected file |
| Process | /tmp/.x/xmrig | Mining |

### Credentials
- {which credentials must be rotated}

## 5. Scope of the compromise
| Asset | Accessed? | Evidence | Confidence |
|-------|---------|-----------|-----------|

## 6. Actions taken
| Time | Action | Executed by | Result | Rollback |
|------|------|----------|-----------|----------|

## 7. Eradication and recovery
- [ ] Host rebuilt from a clean image
- [ ] Credentials rotated
- [ ] Vector closed (patch / containment / migration)
- [ ] Post-recovery verification (7 days)

## 8. Lessons and preventive actions
| Action | Priority | Deadline | Owner |
|------|-----------|-------|-------------|

## 9. Attachments
- Evidence collected (with hash and chain of custody)
- Logs cut to the incident window
```

---

## 3. Posture / hardening report

```markdown
# Security posture — {host} — {date}

{plain-language layer: 1–3 sentences, no CVE/CVSS/path/score, saying what was checked, whether it needs action now and what it means for the reader (§8.2)}

**Score:** {0–100} ({Δ vs. last assessment})
**Environment:** {OS, version, stack, exposure}

## Top 5 fixes (order of impact)

| # | Fix | Current risk | Effort | Risk of the change | Rollback |
|---|----------|-------------|---------|------------------|----------|
| 1 | Disable root login over SSH | High | 5 min | Low | Revert the line in sshd_config |
| 2 | Restrict access to legacy PHP by IP | Critical | 15 min | Medium (external users) | Remove the allow/deny block |

## Detail

### SSH
| Check | State | Expected | Evidence |
|-------------|--------|----------|-----------|
| PermitRootLogin | `yes` ❌ | `no` | `sshd -T` |
| PasswordAuthentication | `no` ✅ | `no` | `sshd -T` |

### Firewall
{...}

### Runtime and patches
| Component | Version | State | Note |
|-----------|--------|--------|------------|
| PHP | 5.6.40 | EOL ❌ | No fix for CVE-2026-109618 |

### Permissions and secrets
{...}

### TLS
{...}

## Drift since the last assessment
| Item | Before | Now | Action |
|------|-------|-------|------|

## What is working well
{short list — acknowledging what is already correct prevents discouragement}

## Limitations of this assessment
- {e.g. no database access; no traffic baseline}
```

---

## 4. Executive summary (for a non-technical reader)

```markdown
# Security — {system} — {date}

## Situation
{one direct sentence without acronyms: what was observed and the level of action required}

## What it means for the system
{possible consequence, without asserting it happened; explain the conditions}

## What we know and what still needs confirmation
- **Confirmed:** {observed fact and where}
- **Not yet confirmed:** {production use / exposure / active account / exploitation}

## Next safe step
{a specific verification, what it confirms and whether it is read-only}

## What needs a decision
| Decision | Recommendation | Risk/impact of the change |
|---|---|---|

## Limits of this assessment
{what was not analyzed; do not use "there was no attack" if you only analyzed a slice of the log}

## Technical annex
{CVE, CVSS, paths/lines, sources, dates, commands and a link to the technical report}
```

---

## 5. IoC table (reusable standard)

| Type | Value | Context | Confidence | Source |
|------|-------|----------|-----------|-------|
| IPv4 | | | | |
| IPv6 | | | | |
| Domain | | | | |
| URL | | | | |
| User-Agent | | | | |
| SHA256 hash | | | | |
| Path | | | | |
| Process | | | | |
| Account | | | | |

When exporting IoCs, **remove unnecessary personal data** and state the purpose.

---

## 6. Project vulnerabilities

Use the three-answer pattern for **each vulnerability** explained. The report may have a summary and a coverage section, but the explanation of the finding always follows this order.

```markdown
# Dependency assessment — {project} — {date}

## Summary for you
{in plain language: what was found, whether there is urgency and what is not confirmed}

## Vulnerabilities

### {short name of the vulnerability}

#### 1. What it is (and how it happens)
{simple explanation; then the required condition, affected part, exposure and limits — no attack walkthrough; only afterwards cite the CVE/GHSA, with link and date}

#### 2. What it can harm
{concrete impact; what is confirmed and what still needs confirmation}

#### 3. How to fix and prevent
**Fix:** {update, configuration or code}

**Prevent:** {process, test or monitoring}

**Technical detail:** {affected version, fixed version, CVSS, CWE, file:line, source and date}

## Coverage and limits
| Item | Value |
|---|---|
| Dependencies identified | {n} (entries) |
| Dependencies unique | {n} (ecosystem + name + version) |
| Without a resolved version | {n} |
| Manifests read / found | {n} / {n} |
| Sources consulted | OSV {date} · KEV {date} · EPSS {date} · NVD {date} |
| Code assessed | PHP: {n} files · others: not assessed |
| Production | not verified in this run |

## Not assessed
- OWASP A01 (access control) and A06 (design)
- code outside PHP
- Docker image layers
- zero-day and unpublished flaws
- actual exploitation and host compromise

## Next safe step
{a concrete action, with its goal and whether it is read-only/network/change}

> A known vulnerability is not a compromise. Exploitation requires correlation with logs and the host.
```

If there is no finding, do not write "it is secure". Write what was verified, what was not, and what the coverage is.
