<!-- gaara-module
id: safe-operations
version: 2.0.0
requires: [finding-schema]
scripts: [f2b_guard]
-->

# Safe Operations

> This file governs the **only** layer that changes the system. If this document conflicts with any other, this one wins.

---

## 1. Principles

1. **Smallest possible action.** IP ban before network block; block before configuration change.
2. **Reversible first.** Prefer what has a trivial rollback.
3. **One change at a time.** Two simultaneous changes make it impossible to know what caused what.
4. **Evidence before action.** Preserve the log before touching anything.
5. **Fail-closed.** When in doubt about the allowlist or validation, **do not act**.
6. **Human approval is mandatory** to expand a block, not a formality, and it is proven by a single-use nonce — never by a name typed into a flag. The only exception is `sweep`, which removes bans whose TTL has already expired and which the operator has explicitly allowed to run unattended (see §5.3); it can only reduce blocking.
7. **Remediation is opt-in and item by item.** After an assessment, Gaara may offer help with an action that is explicitly allowed and for which the tool is available. The offer or acceptance to "help" does not replace approval of the exact command.

### 1.1 Offer after an assessment

- Offer only actions related to the findings and the stated purpose; prioritize a small, verifiable and reversible change.
- Check that the executable is available and, when relevant, that the service/jail is available in read-only mode. Do not assume a tool is active because the binary exists.
- Clearly state what Gaara can execute under the current allowlist and what it can only advise on. If there is no capability or permission, do not improvise another mechanism.
- For Fail2ban, `f2b_guard.py` may act only on an existing, configured and allowed jail. It does not install/configure Fail2ban, create a jail or change the firewall.
- The question "want me to help apply it?" is not authorization to execute. After acceptance, run a dry-run and present the complete proposal from §4; only explicit acceptance of that proposal authorizes an action, in the same session.
- Never bundle several changes into a single acceptance. Do one at a time, validate the result and only then discuss the next.
- **Outside the allowlist is not "only offer carefully": it is do not offer execution.** Editing application code, service configuration, the provider firewall, a project file or installing a package is not permitted. In those cases, prepare the diff or command for human review, say it will not be applied by this skill and indicate who should apply it.

---

## 2. Allowlist

### 2.1 Mandatory minimum content

| Range | Reason |
|---|---|
| `127.0.0.0/8`, `::1/128` | Loopback |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | RFC1918 |
| `100.64.0.0/10` | CGNAT (VPN, carrier-grade) |
| `169.254.0.0/16`, `fe80::/10` | Link-local (cloud metadata) |
| `224.0.0.0/4`, `ff00::/8` | Multicast |
| `fc00::/7` | IPv6 ULA |
| Administrative IPs | `operator_ips` / `protected_ips` in the config |
| `$SSH_CONNECTION`, `$SSH_CLIENT` | Detected automatically by the script; they do not need to be in the config |

### 2.2 Rules

- Format: JSON list of IPs/CIDRs, one entry per item (`allowlist` in `assets/config.json`). JSON does not accept comments; use file review and history.
- **Fail-closed:** if the file cannot be read, does not exist or is invalid → **every ban action is refused**.
- The allowlist is **reviewed configuration**, not a runtime adjustment: changes go through review and stay outside an incident.
- Never add an IP to the allowlist during an incident, unless it is the operator themselves being locked out.
- Before banning, also check: source IP in `$SSH_CONNECTION`, database IP, known monitoring IP.

### 2.3 Anti-lockout

Checklist before any ban:

- [ ] IP is not in the allowlist
- [ ] IP is not the remote peer of the current SSH session
- [ ] IP is not the operator's gateway/pseudo-terminal
- [ ] Alternative access exists (provider console, VPN, second IP)
- [ ] The TTL is short enough to fail safely

---

## 3. TTL

| Severity | Default TTL | Maximum without escalation |
|---|---|---|
| Low | 0 (do not ban) | — |
| Medium | 1 h | 4 h |
| High | 24 h | 72 h |
| Critical | no default; requires an explicit TTL | 72 h with explicit approval |

Rules:

- **No permanent ban** by automatic agent decision.
- Every ban has a recorded expiry; `sweep` removes expired ones.
- A repeat offense does not automatically duplicate the TTL — it requires a new analysis.
- Banning an entire network (`/24`, ASN) is **forbidden**. The tool accepts only a single IP; if the user asks for a network, refuse and explain the lockout risk.

---

## 4. Approval protocol

Before executing, present **exactly** this:

```
PROPOSED ACTION
  Dry-run:   python3 scripts/f2b_guard.py --request-out /tmp/ban.json ban \
             --ip 203.0.113.45 --jail sshd --severity high --confidence high \
             --reason "..." --evidence "..."
  Effect:    blocks the IP in the sshd jail for 24h
  Target:    203.0.113.45 — outside the allowlist, not your session
  Evidence:  312 SSH failures between 02:10 and 02:41 (auth.log)
  Confidence: high
  Risk:      if it is a shared IP (NAT/proxy), other users lose access
  Approval:  the human runs `python3 scripts/approve.py /tmp/ban.json`
             in their own terminal and types `yes`
  Execution: the same ban command plus `--execute --approval <nonce>`
  Rollback:  the unban command, following the same three steps
  Audit:     /var/log/gaara/audit.jsonl
```

The `f2b_guard.py` dry-run prints the digest and writes the request file; this block is a summary of it. Execute only after the same human has approved that digest. Silence is not approval. "Whatever" is not approval. "Yes, go ahead" given before the dry-run is not approval of the parameters.

### 4.1 Three steps, and why each one exists

1. **Dry-run with `--request-out`.** Prints the exact command, TTL, digest and rollback, and writes `/tmp/ban.json` (mode `0600`) containing the action and its parameters. The request carries `reason` and `evidence` verbatim, so treat it as sensitive and delete it once the nonce has been issued.
2. **The human approves, in their own terminal.**
   ```bash
   python3 scripts/approve.py /tmp/ban.json
   ```
   It shows the action and digest, asks for `yes`, and returns a nonce valid for ten minutes and for one execution. `approve.py` **refuses when stdin is not a TTY**, so an agent cannot mint a nonce on the human's behalf — not even by calling the script itself.
3. **Execution.** The guard is called again with `--execute --approval <nonce>` and the same parameters. The nonce is burned on use.

`--approved-by` alone authorizes nothing. When present, it only has to match the approver recorded in the nonce, so the audit log cannot claim a person who did not approve.

### 4.2 What the nonce does and does not prove

- The digest covers every parameter that changes the action — IP, jail, severity, TTL, reason, evidence, and, for `sweep`, the exact list of bans due. Change one and the approval is refused rather than silently reused.
- The request file is re-hashed at approval time: editing it after the dry-run is detected.
- The nonce is single-use (an exclusive `.used` marker), expires in ten minutes and lives under the state directory (`$GAARA_STATE_HOME`, else `XDG_STATE_HOME/gaara`), mode `0700`.
- It proves that **a human at a terminal approved these exact parameters**. It does not prove that the harness asked, that the human read the output, or that the host is the one they think it is.

### 4.3 The harness is the real gate

Approval is enforced **by the harness, not by this skill**. If the harness auto-approves commands, an agent can run `approve.py` under a pseudo-terminal and the nonce becomes a formality.

Before the first execution, run:

```bash
python3 scripts/doctor.py
```

It reports each detected harness as `configured`, `not_configured` or `unknown`. If this environment is `not_configured` or `unknown`, say so plainly and treat the execution as not guaranteed to have been approved. `adapters/` contains the minimal configuration per harness that forces the prompt; `unknown` never counts as approval.

---

## 5. Action register

### 5.1 Allowed (with approval)

| Action | Note |
|---|---|
| IP ban in an existing jail | With TTL and allowlist validated |
| IP unban | Only if this agent created the ban; an external ban requires a human decision and a manual command |
| Evidence collection | Copy the log to an incident directory, with a hash |
| Report generation | Always allowed |

### 5.2 Forbidden — always

- `fail2ban-client unban --all`
- `fail2ban-client flush` / `set <jail> flush`
- Editing `/etc/ssh/sshd_config`
- Changing the global firewall (`ufw disable`, `iptables -F`)
- Deleting or rotating logs during an investigation
- `rm`, `truncate`, `shred` in production
- Installing/removing packages
- Restarting a service during evidence collection
- Creating a user, SSH key or scheduled task
- Any offensive command

If the user requests something from this list: explain the risk in one sentence, offer the safe alternative and **do not execute**.

### 5.3 `f2b_guard.py` — the only ban path

The script implements this document. It does not replace Fail2ban: it requires a jail that already exists and is configured on the host.

**Configuration**

```bash
cp assets/config.example.json assets/config.json
chmod 640 assets/config.json
```

The default path is `assets/config.json`; `--config` or `GAARA_F2B_CONFIG` override it. The config is **fail-closed**: missing, unreadable, with an unknown key or without the mandatory allowlist ranges → no action.

| Key | Rule |
|---|---|
| `client` | `fail2ban-client` executable; arguments go in a list, without a shell |
| `socket` | optional; absolute socket path, used as `-s` |
| `allowed_jails` | closed list for `check` and `ban`; a jail outside it is refused |
| `allowlist` | must contain the minimum ranges from §2.1 |
| `protected_ips` / `operator_ips` | IPs/CIDRs that can never be banned |
| `ttl` | `medium`, `high` and the global ceiling `max` (maximum 72 h) |
| `max_sweep` | how many expired bans to remove per run (1–100) |
| `allow_unattended_sweep` | `false` by default. When `true`, `sweep --execute` may run without a nonce — see below |
| `audit_path` | absolute; JSONL file created with mode `0600` |

**Commands**

```bash
# read-only
python3 scripts/f2b_guard.py check --jail sshd
python3 scripts/f2b_guard.py check --jail sshd --ip 203.0.113.45

# 1. dry-run (the default): shows the command, TTL, digest and rollback,
#    and writes the approval request
python3 scripts/f2b_guard.py --request-out /tmp/ban.json ban \
  --ip 203.0.113.45 --jail sshd --severity high --confidence high \
  --reason "312 SSH failures in 31 min" --evidence "auth.log:1234-1560"

# 2. the human, in their own terminal, types `yes` and receives the nonce
python3 scripts/approve.py /tmp/ban.json

# 3. execute exactly those parameters, once
python3 scripts/f2b_guard.py ban ... --execute --approval <nonce>

# removes only a ban created by this tool (same three steps)
python3 scripts/f2b_guard.py --request-out /tmp/unban.json unban \
  --ip 203.0.113.45 --jail sshd --reason "false positive"
python3 scripts/approve.py /tmp/unban.json
python3 scripts/f2b_guard.py unban ... --execute --approval <nonce>

# removes expired bans; the dry-run lists exactly what it would remove
python3 scripts/f2b_guard.py sweep
python3 scripts/f2b_guard.py sweep --execute --approval <nonce>

# scheduled sweep, only when the operator set allow_unattended_sweep
python3 scripts/f2b_guard.py sweep --execute
```

Global flags (`--config`, `--format json|md`, `--now`) come **before** the subcommand.

**Applied policy**

- Single IP only. CIDR, hostname and mapped IPv6 (`::ffff:...`) are refused.
- `low` does not authorize a ban; `critical` requires an explicit `--ttl`.
- Default TTL: medium 1 h (max. 4 h), high 24 h (max. 72 h); no ban exceeds 72 h.
- `low` confidence does not authorize a ban.
- An IP in the allowlist, in `protected_ips`, in `operator_ips` or in the current SSH session (`$SSH_CONNECTION`/`$SSH_CLIENT`) is refused.
- `ban` on an already banned IP is refused without changing anything.
- `unban` and `sweep` act only on bans recorded as created by this tool. An external ban still requires a human decision and a manual command.
- `unban`/`sweep` validate the jail name but do not require it to still be in `allowed_jails`: removing an approved block reduces impact, and the jail may have left the config.
- State is confirmed by querying the jail after the command. "Command returned 0" is not enough.
- Client failure, timeout, unexpected output and audit failure produce exit `1`; policy violation produces exit `2`.

**Audit and TTL**

Each action writes two JSONL records with the same `correlation_id`: `intent` before the command and `result` after it. The result contains `ok`, `error` or `not_banned`, plus `verified_banned` and `client_exit`. Reason and evidence are redacted before writing.

Fail2ban has no portable per-IP TTL. Expiry lives in `expires_at` in the audit log and is enforced by `sweep`. Therefore:

- run `sweep` periodically (timer/cron). A scheduled run cannot mint a nonce, so it requires an explicit operator decision: `"allow_unattended_sweep": true` in the config. Without it, `sweep --execute` is refused and expired bans stay banned;
- with the flag on, `sweep --execute` records `approved_by: "unattended-sweep"` and `approval_mode: "unattended"`, and `--approved-by` is refused (a human name there would be a fiction). A nonce, when supplied, always wins and is recorded as `approval_mode: "nonce"`;
- the flag authorizes nothing but `sweep`. It does not authorize `ban` or `unban`, and it cannot outlive the config review;
- `sweep` removes only bans **created by the tool** that have already expired;
- if the process that approved the ban does not run the sweep, the IP remains banned — monitor expired bans;
- Fail2ban does not record the origin of the ban. If the same IP/jail is re-banned **manually** before expiry, `sweep` cannot tell the difference and may remove that manual ban when applying the original TTL. Do not manually re-ban an IP managed by the tool; use the tool or handle the case explicitly.

**What the script never does**

`sudo`, shell, `unban --all`, `flush`, jail editing, global firewall, package installation, network ban, permanent ban.

---

## 6. Auditing

### 6.1 Schema

Two lines per decision, same `correlation_id` (broken here for readability; in the file, one line per record):

```jsonl
{"ts":"2026-10-24T21:00:00Z","tool":"f2b_guard","phase":"intent","action":"ban",
 "correlation_id":"gaara-20261024-0001","ip":"203.0.113.45","jail":"sshd",
 "ttl":86400,"expires_at":"2026-10-25T21:00:00Z","reason":"312 SSH failures",
 "evidence":"auth.log:1234-1560","severity":"high","confidence":"high",
 "approved_by":"user","command":["fail2ban-client","set","sshd","banip","203.0.113.45"],
 "rollback":["fail2ban-client","set","sshd","unbanip","203.0.113.45"]}
{"ts":"2026-10-24T21:00:01Z","phase":"result","result":"ok",
 "client_exit":0,"verified_banned":true,"detail":"IP confirmed"}
```

### 6.2 Rules

- Append-only. Never edit an existing record.
- Permission `0600`, owner = the automation user.
- Minimum retention: 90 days.
- One `correlation_id` per decision, not per command; `intent` before, `result` after.
- Failure is also recorded (`result: error` + reason).

---

## 7. Rollback

| Action | Rollback |
|---|---|
| Ban | `python3 scripts/f2b_guard.py unban --ip <ip> --jail <jail> --reason "rollback"` dry-run → `approve.py` → `--execute --approval <nonce>` |
| Evidence copy | Remove the copy after closure (never the original) |
| Config change | Revert from the backup made **before** |
| Report | Correct and reissue; do not delete history |

Rule: if you cannot write the rollback, **you are not authorized to execute**.

---

## 8. Privacy and personal data

- **An IP address is personal data** when associated with an identifiable natural person.
- Typical legal basis: legitimate interest / information security. Adapt to your jurisdiction (for example, LGPD art. 7, IX in Brazil, or GDPR Art. 6(1)(f) in the EU).
- **Minimization:** record what is necessary for the decision, not the entire log.
- **Purpose:** security and fraud prevention. Use for another purpose requires a new legal basis.
- **Retention:** a defined period (90 days for auditing; 6 months for incident evidence, unless a legal obligation says otherwise).
- **Access:** restricted to those who operate security.
- **Sharing:** do not send IPs to external threat-intel services without need and without informing the user.
- **Data-subject request:** forward it to the data controller; do not answer directly.

---

## 9. Evidence

1. Preserve the **original**. Work on a copy.
2. Record a hash (`sha256sum`) at collection time.
3. Note the chain of custody: who collected it, when, from where.
4. Do not "clean" the environment to see whether the problem disappears — that destroys the evidence.
5. In confirmed compromise, rebuilding the host is usually safer than cleaning it.

---

## 10. Secrets

- Redact before any citation: `password=`, `passwd`, `token`, `Authorization`, `Cookie`, `Set-Cookie`, JWT, private keys, connection strings.
- Never paste a secret into a report, ticket or chat.
- If a secret appeared in a log, it must be considered **exposed** and rotated.
- When advising rotation, list the systems that use the credential before suggesting the change.

---

## 11. Change window

- A containment action may occur at any time (it is incident response).
- A hardening action follows the agreed window.
- Outside the window, only what is reversible in less than 5 minutes.
- Every planned change has: goal, command, validation, rollback, owner.
