<!-- gaara-module
id: severity-matrix
version: 2.0.0
requires: [finding-schema]
scripts: []
-->

# Severity, Confidence and Autonomy Matrix

> Use this file before proposing any action. Severity defines **urgency**; confidence defines **whether you may act**.

---

## 1. Severity levels

| Level | Objective criterion | Examples | Autonomous action | SLA |
|---|---|---|---|---|
| **Critical** | Confirmed or imminent compromise with direct impact on data, availability or host control | RCE with proven execution; active webshell; root/sudo login from a new IP; ongoing exfiltration; exposed and valid database credential | **No destructive action.** Ban/containment only with approval. Escalate to a human immediately | 15 min |
| **High** | Probable or ongoing exploitation, without confirmation of success | Volumetric brute force; LFI returning content; executable file upload; critical CVE with an exposed system and no patch; aggressive scanner hitting a sensitive path with 200 | Ban ≤ 24h **with approval** + report | 4 h |
| **Medium** | Sustained anomalous activity, with no sign of success | Enumeration scan; 404 flood; moderate brute force; aggressive scraping; 5xx spike | Ban ≤ 1h **with approval** | 24 h |
| **Low** | Internet noise or expected behavior | Legitimate crawlers; random 404s; isolated attempts | Record only | Weekly |

### 1.1 Escalation rule

Escalate the level when **any** of these occurs:

- Successful authentication after failures from the same IP.
- 200 response to an exploitation payload.
- Child process of the web server executing a shell or a download.
- Outbound connection from the web service account.
- New or modified file in the webroot outside a deployment window.
- Repeated worker crash (`SIGSEGV`) with no explanation.

### 1.2 Downgrade rule

Only downgrade with a **documented benign explanation**, never for convenience:

- IP belongs to your own monitoring, with a record.
- Identified User-Agent and behavior consistent with what it declares.
- Known deployment or test window.
- Internal health-check traffic.

Record the reason for the downgrade. "I thought it was nothing" is not a justification.

### 1.3 Conditional severity

Severity is always **a single value**. When risk depends on a condition — "if this service is not used" — classify by the **worst case** and write the condition in the recommendation.

Worst case means the worst case **consistent with what was observed**, not the advisory's theoretical maximum. When a fact read in this session disables the path — the guard in use is not the one the advisory targets, the vulnerable function is only reached from a write path, the listener is not exposed — that fact caps severity: the finding is `affected, attack path disabled` and `high` is the ceiling (`advisory-playbooks.md` §4). A CVSS 9.2 with a verified disabled path is a `high` finding, and a summary that calls it critical is wrong even though the CVE record says 9.2.

Do not write "HIGH if…" in the severity field. That breaks the schema and prevents comparison between findings.

### 1.4 External vulnerability layer (CVSS → KEV → EPSS)

For CVEs and dependencies, severity is not only CVSS. The calculation order is fixed:

| Step | Effect |
|---|---|
| Base | CVSS: ≥9.0 critical · 7.0–8.9 high · 4.0–6.9 medium · <4.0 low |
| No CVSS | `medium` with `low` confidence and a stated reason (never `low` out of optimism) |
| **KEV** (confirmed active exploitation) | **+1 level** |
| **EPSS ≥ 0.1 and internet-exposed** | **+1 level** |
| Ceiling | `critical` |

Rules:

- Escalation **only goes up**. Never go down because of low EPSS or absence from KEV; those signals change **priority**, not severity.
- Every step is recorded in `observations.severity_rationale` with the reason and the value that triggered it.
- EPSS does not measure impact: EPSS 0.9 with CVSS 3.0 is still low impact for your asset.
- KEV says "exploited in the field", not "exploited against you". The logs answer that.
- Without CVSS and without a source label, the conservative classification is `medium`, and the response says the data is missing.

See `vuln-sources.md` for the validity of each number and `appsec-assessment.md` §6 for operational priority.

---

## 2. Confidence

| Level | Definition | Example |
|---|---|---|
| **High** | Direct evidence, correlated across two or more sources | `Failed password` in auth.log + 401 in Nginx, same IP, same window |
| **Medium** | Clear pattern, but with a gap | Only the access log available; no error log to confirm |
| **Low** | Isolated sign, with a plausible benign explanation | A single 404 on `/.env` |

### 2.1 Decision matrix

| | High confidence | Medium confidence | Low confidence |
|---|---|---|---|
| **Critical** | Contain + escalate now | Contain + investigate in parallel | Investigate before any action |
| **High** | Ban with approval | Ban with approval, short TTL | Investigate; do not ban |
| **Medium** | Ban with approval | Record + monitor | Record |
| **Low** | Record | Record | Ignore |

**Golden rule:** high severity + low confidence = **investigate**, do not act. Banning on a guess creates downtime and trains the team to ignore alerts.

---

## 3. Worked examples

### Example A — SSH brute force

```
Evidence: 312 lines "Failed password for invalid user" from 203.0.113.45,
          between 02:10 and 02:41 on 24 Oct (auth.log)
          No "Accepted" for the same IP.
```
Severity: **High**. Confidence: **High**. Action: 24h ban with approval.
Rationale: high and sustained volume, but no success → not critical.

### Example B — LFI with a 200 response

```
Evidence: GET /index.php?page=../../../../etc/passwd → 200, 1.2 KB
          GET /index.php?page=php://filter/convert.base64-encode/resource=config → 200
```
Severity: **Critical**. Confidence: **High**. Action: contain + escalate; assume file read.
Rationale: a 200 on a traversal payload is a strong sign of successful exploitation.

### Example C — worker dying

```
Evidence: 47 occurrences of "child ... exited on signal 11 (SIGSEGV)"
          in php-fpm, starting 21 Oct 14:07, previously stable.
```
Severity: **High** (rises to Critical if there is a sign of execution). Confidence: **Medium**.
Action: investigate; cross-check with runtime CVEs; inspect processes and connections.
Rationale: a crash may be an attempt to exploit memory corruption — or an extension bug. Temporal correlation decides.

### Example D — monitoring bot

```
Evidence: 1 req/min from 198.51.100.20 on /health, UA "UptimeRobot/2.0",
          all 200, for 90 days.
```
Severity: **Low**. Confidence: **High** (historical behavior).
Action: record; add to the allowlist if confirmed with the team.
Rationale: historical consistency is the best evidence of benign behavior.

---

## 4. What never to do at each level

| Level | Forbidden |
|---|---|
| Critical | Remediate alone; delete a file; restart a service without preserving evidence; "clean" to see whether it resolves |
| High | Ban without a TTL; mass ban; change service configuration |
| Medium | Ban without citable evidence; ignore and close without a record |
| Low | Create an alert that causes fatigue; notify the user with false urgency |

---

## 5. Deadlines and escalation

| Level | First response | Update | Closure |
|---|---|---|---|
| Critical | 15 min | every 30 min | after eradication + verification |
| High | 4 h | daily | after mitigation |
| Medium | 24 h | — | after action or a decision not to act |
| Low | weekly | — | in the digest |

**Escalate to a human whenever:** scope is uncertain, the action requires more than a ban, or the impact involves personal data (LGPD/GDPR).
