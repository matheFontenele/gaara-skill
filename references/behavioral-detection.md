<!-- gaara-module
id: behavioral-detection
version: 2.0.0
requires: [detection-playbook, severity-matrix, finding-schema]
scripts: [log_triage]
-->

# Behavioral Detection

> A signature answers "did this payload appear?". Behavior answers "is this actor acting outside the norm?". The second question is the one that catches new attacks — and the one that produces the most false positives when done without a baseline.

---

## 1. Why a signature is not enough

| Problem | Consequence |
|---|---|
| The payload changes with every campaign | Yesterday's regex does not catch today's attack |
| Trivial obfuscation (URL-encode, base64, unicode) | A raw-text signature misses the signal |
| Slow, distributed attack | No single request is anomalous |
| Log injection | The attacker writes whatever the regex should find — or not find |

Behavior does not change as fast as payloads. Brute force needs volume; enumeration needs cardinality; exfiltration needs an outbound path.

**But behavior without a baseline is a guess that looks rigorous.** The thresholds in this file are a starting point, not truth.

---

## 2. Baseline before threshold

### 2.1 How to build it

| Item | Rule |
|---|---|
| Window | 7 days minimum; 30 is better. Less than that does not cover a working week |
| Cut | 95th and 99th percentile, **never the mean**. The mean hides the tail, and the tail is where the attack lives |
| Segmentation | By actor (IP, account, API key) **and** by route/service |
| Seasonality | Compare with the same hour and the same day of the week |
| Exceptions | Record deploys, campaigns, backups and load tests. Without them, the baseline lies |
| Review | Recalibrate after an architecture change, not only after time passes |

### 2.2 Poisoned baseline

A patient attacker acts a little each day, for weeks, until "normal" includes the attack. Then they escalate.

Countermeasure: **the first occurrence of an actor is never normal by definition**. An IP, account or key seen for the first time goes under observation, even with low volume. This is the `meta/baseline-poisoning` category.

---

## 3. Detectors

### 3.1 Rate

Count per unit of time. Catches brute force, flooding, aggressive scraping.

- Question: "how many times in how long?"
- Careful: a legitimate retry burst, health check or synchronization.

### 3.2 Cardinality (distinct count)

How many distinct values the actor touched. Catches spraying, ID enumeration, user scanning.

- Question: "how many different users/IDs/routes?"
- Strong signal: many attempts, few per target.
- Careful: a legitimate crawler also has high cardinality — but concentrated on content routes.

### 3.3 Ratio

Proportion between two counters. Catches scanning (404/total), credential stuffing (401/POST), API abuse (429/total).

- Question: "what is the failure proportion over the total?"
- Advantage: independent of absolute volume.
- Careful: a small base distorts it (3 requests, 3 errors = 100%).

### 3.4 Sequence

Event A followed by B within a window. It is the most valuable detector and the most misused.

| Sequence | Reading |
|---|---|
| Failures → `Accepted` | Compromised credential — **critical**, not just a ban |
| `POST /upload` 2xx → `GET` of the file | Probable webshell |
| Path scan → a sensitive path returning 200 **with a body of its own** | Reconnaissance that worked |
| `SIGSEGV` → `sh` child process | Runtime exploitation with execution |
| Login failure → user creation → sudo | Post-compromise escalation |

**Sequence is not causation.** Two events in the same window may be independent. The conclusion needs the link (same IP, same account, same session).

### 3.5 First-seen

A value never seen before: IP, ASN, User-Agent, outbound domain, API key.

- Question: "has this ever appeared before?"
- Powerful against new attacks.
- High noise: the internet is big. Use it as a **confidence raiser**, not as a standalone finding.

### 3.6 Periodicity (beaconing)

Regular intervals with low variation. Catches C2 that disguises itself as normal traffic.

- Method: coefficient of variation of the intervals (`deviation / mean`). CV < 0.15 over ≥ 10 samples is suspicious.
- Careful: monitoring agents, NTP, health checks and telemetry are also periodic. Check the destination and the owner.

### 3.7 Peer group deviation

Compare the actor with its peers, not with the global mean. A database server talking 2 MB/s is normal; a web server talking 2 MB/s is not.

- Group by function: web, database, cache, worker.
- Compare with the group's p99.

### 3.8 Absence

What should exist and does not is also a signal.

- An audit log that stopped arriving.
- A backup that did not run.
- A `SIGSEGV` recorded but no application log in the same window.
- Absence of signal **does not prove absence of compromise** — it may prove the attacker turned the log off.

---

## 4. Windows

A fixed window (top of the minute) hides an attack that straddles it. Use a sliding window.

| Window | Typical use |
|---|---|
| 1 min | Flood, fast scan, error spike |
| 5 min | Moderate brute force, aggressive retry |
| 10 min | Spraying (user cardinality) |
| 1 h | Sustained brute force, API abuse |
| 24 h | Distributed credential stuffing, slow exfiltration |
| 7 d | Baseline, first-seen, peer deviation |

`log_triage.py` uses sliding windows of 1, 5, 10 and 60 minutes for the `detection-playbook.md` thresholds.

---

## 5. Correlation

### 5.1 Correlation key

Choose a stable, meaningful key: IP, account, API key, TLS fingerprint, ASN. Correlating by "hour" is not correlation.

### 5.2 Rule of thumb

| Distinct families for the same actor | Reading |
|---|---|
| 1 | Hypothesis |
| 2 | Probable single actor — raise confidence |
| 3+ | Determined actor — raise the severity of the set |

In `log_triage.py`, actors with two or more findings appear in `summary.correlations`.

### 5.3 Example

`203.0.113.45` appears in a path scan, SSH brute force and LFI with a 200 response. In isolation: medium, high and critical. Together: one actor who performed reconnaissance, tried credentials and read a file — the set is an **incident**, not three separate events.

### 5.4 What not to conclude

- Same IP ≠ same person (NAT, proxy, shared VPS).
- Same window ≠ same campaign.
- Correlation does not replace evidence of execution.

---

## 6. What the log does not see

| Blind spot | Where to look |
|---|---|
| Remote access via RustDesk/AnyDesk | Authentication at the protocol level, outside PAM. Check the service and its configuration |
| Child process of the web server | `ps --forest`, EDR, auditd |
| Outbound connection | `ss -tunp`, firewall, proxy |
| Request body | The access log does not keep the body; you need an app log or a capture |
| C2 over legitimate TLS | Metadata only: SNI, destination, volume, periodicity |
| File change | Integrity (AIDE, git in the webroot, inotify) |

**Absence of a signal in the access log is not an acquittal.** Declare the blind spot in the report.

---

## 7. Implementation in `log_triage.py`

| Detector | Input | Output |
|---|---|---|
| Rate | `auth.log`, `access.log` | `max_5min`, `max_1h`, `max_requests_1min` |
| Cardinality | distinct users per IP | `distinct_users`, `spray_users_10min` |
| Ratio | 404 / total | `not_found`, `max_requests_1min` |
| Sequence | failure→success, POST→GET | critical / high finding |
| Payload | path, UA, referer | traversal, SQLi, RCE, injection |
| Runtime | PHP-FPM | `SIGSEGV`, OOM |
| Correlation | actor | `summary.correlations` |

```bash
./scripts/log_triage.py /var/log/auth.log /var/log/nginx/access.log --since 24h
./scripts/log_triage.py app.log --format md
./scripts/log_triage.py app.log --now 2026-10-24T23:00:00Z --scan-id gaara-20261024-0001
```

v1 limitations:

- Static playbook thresholds; it does not learn a baseline on its own yet.
- It does not read request bodies or host telemetry.
- Beaconing and peer deviation are documented but not implemented in the script.

---

## 8. Calibration

1. Run for 7 days in read-only mode and count false positives per rule.
2. Adjust the threshold, not the severity. Severity is a consequence.
3. Record the adjustment and the date in the change report.
4. Do not chase zero alerts: a threshold set too high trades noise for a blind spot.
5. Review after an incident — the attack that got through shows where the threshold was wrong.

---

## 9. Anti-patterns

| Anti-pattern | Why it is bad |
|---|---|
| "High volume = attack" | Backups and deploys also have high volume |
| "Never seen = malicious" | The internet produces first contact all the time |
| "Same IP = same actor" | NAT and shared VPS |
| "Correlation proves causation" | It proves temporal coincidence, not a link |
| "1-day baseline" | It does not cover seasonality |
| "I tuned it until it stopped alerting" | You may have silenced the attack |
| "The log showed nothing, so it's clean" | The log may be incomplete or turned off |
