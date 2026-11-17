<!-- gaara-module
id: mitre-mapping
version: 2.0.0
requires: [detection-playbook, finding-schema]
scripts: [log_triage]
-->

# MITRE ATT&CK Mapping

> ATT&CK is **vocabulary**, not a verdict. A technique describes *how* an actor acted; it does not prove they acted, nor does it measure impact.

---

## 1. How to use it

- Cite a technique **only** when the observed behavior matches it.
- Prefer the sub-technique when the behavior is specific (`T1110.003` instead of `T1110`).
- Use the `mitre` field from `finding-schema.md`; do not invent an ID.
- ATT&CK covers attacks on systems. **Prompt injection against the agent is not in ATT&CK** — use MITRE ATLAS (`AML.T0051`) and say it is a different framework.
- A technique does not change severity. Severity comes from impact and confidence.

---

## 2. Gaara categories → techniques

| Category | Techniques | When it applies |
|---|---|---|
| `detection/ssh-brute-force` | `T1110.001`, `T1110.003`, `T1078` | Volume failures; spraying by cardinality; `T1078` only on success |
| `detection/credential-stuffing` | `T1110.004`, `T1078` | Many accounts, few attempts, same fingerprint |
| `detection/scan-enumeration` | `T1595`, `T1595.002` | Path, method and version scanning |
| `detection/path-traversal` | `T1190`, `T1005`, `T1552.001` | `../`, LFI, file read; `T1552.001` if a credential is in a file |
| `detection/rce-runtime` | `T1190`, `T1059.004`, `T1105` | Command payload, interpreter crash, download |
| `detection/sql-injection` | `T1190` | SQL payload; `T1005` if extraction is confirmed |
| `detection/upload-webshell` | `T1505.003`, `T1105` | Upload accepted and reachable |
| `detection/cryptomining` | `T1496` | Mining process, pool |
| `detection/exfiltration-c2` | `T1041`, `T1071.001`, `T1571` | Anomalous outbound, beaconing, non-standard port |
| `detection/api-abuse` | `T1499`, `T1110`, `T1078` | Exhaustion, ID enumeration, compromised key |
| `meta/prompt-injection-attempt` | `AML.T0051` (ATLAS) | Instruction planted in a field the agent reads |
| `meta/baseline-poisoning` | `AML.T0020` (ATLAS) | Slow baseline poisoning |
| `ir/persistence` | `T1053`, `T1543`, `T1547` | Cron, systemd, autostart |
| `ir/lateral-movement` | `T1021`, `T1570` | Internal SSH, host-to-host copy |
| `code/*` | — | Static weakness; becomes `detection/*` only if exploited and observed |

> `T1190` (Exploit Public-Facing Application) is the most used label and the easiest to misapply. Use it only when there is an **attempt to exploit an exposed application**, not for any strange request.

`code/*` categories (static code findings) **do not get an ATT&CK technique**: they are weaknesses in code, not observed behavior. If the code is actually exploited, the log produces a `detection/*` finding, and then a technique applies.

---

## 3. Techniques emitted by the scripts

| Script | Techniques |
|---|---|
| `log_triage.py` | `T1110.001`, `T1110.003`, `T1078`, `T1595`, `T1595.002`, `T1190`, `T1005`, `T1059.004`, `T1505.003`, `T1105`, `AML.T0051` |
| `php_audit.py` | — (static code, not observed behavior) |

The field is optional. A finding without a technique is better than a finding with the wrong technique.

---

## 4. What not to do

| Mistake | Why |
|---|---|
| Citing `T1110` for a single password error | It is not brute force; it is noise |
| Citing `T1078` without a successful login | `Valid Accounts` requires the use of a valid credential |
| Citing `T1190` for a scan | A scan is `T1595`; exploitation is another stage |
| Using ATT&CK to inflate the report | A technique is not severity |
| Inventing a sub-technique | A wrong ID destroys credibility more than absence |
| Mixing ATT&CK and ATLAS without saying so | They are different frameworks; state which one |

---

## 5. Scope gaps

This mapping covers Linux servers + web applications. Outside the current scope:

- Cloud (AWS/Azure/GCP) — its own matrix.
- Containers/Kubernetes — its own matrix.
- Windows/AD — outside the skill's scope.
- Mobile and ICS — outside.

If the incident leaves this perimeter, say the mapping is incomplete instead of forcing a technique.

---

## 6. Example

Finding: 130 SSH failures from `203.0.113.45`, 8 distinct users in 31 minutes, no success.

```json
{ "mitre": ["T1110.001", "T1110.003"] }
```

- `T1110.001` — password guessing attempt.
- `T1110.003` — the same attempt distributed across several users (spraying).
- `T1078` does **not** apply: there was no valid login.

If there were an `Accepted password` after the failures, then:

```json
{ "mitre": ["T1110.001", "T1110.003", "T1078"] }
```

And severity would rise to critical — because of the access, not the technique.
