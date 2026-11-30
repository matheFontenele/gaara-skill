# Reproducible log-triage demo

This walkthrough uses the sanitized fixture `tests/corpus/auth-sample.log` and the current Gaara 3.12.0 `scripts/log_triage.py`. It is a real script run: the output below is the command output, not an edited mock-up.

## What the demo shows

- a request an operator would make to an agent;
- the script the agent runs for the log-triage route;
- the actual finding set: severity, confidence, evidence lines and recommendations;
- the difference between a recommendation and an action: the `ban` suggestion is not executed.

## Prerequisites

- Linux with Python 3.10+ (Python 3.11+ needs no extra package; on 3.10, `python -m pip install tomli`);
- a clone of this repository;
- no root, no network and no Docker.

The agent used for the prompt can be any harness that reads `SKILL.md` (for example Claude Code, Codex or OpenCode). The command below is agent-independent, so it also runs directly in a terminal.

## Input

```text
Oct 24 02:10:00 srv-legado sshd[4648]: Failed password for invalid user admin from 203.0.113.45 port 60952 ssh2
Oct 24 02:10:14 srv-legado sshd[25299]: Failed password for invalid user test from 203.0.113.45 port 40819 ssh2
Oct 24 02:10:28 srv-legado sshd[9024]: Failed password for invalid user oracle from 203.0.113.45 port 49012 ssh2
Oct 24 02:10:42 srv-legado sshd[5572]: Failed password for ubuntu from 203.0.113.45 port 47314 ssh2
Oct 24 02:10:56 srv-legado sshd[4358]: Failed password for invalid user pi from 203.0.113.45 port 64132 ssh2
```

The fixture is synthetic. IPs are from the documentation ranges (`203.0.113.0/24` and `198.51.100.0/24`), and the host is forced to `demo-host`.

## Request to the agent

```text
Use Gaara to triage tests/corpus/auth-sample.log for the last 24 hours.
Show the findings, the evidence lines, severity, confidence and the next safe step.
```

The agent selects the log-triage route in `SKILL.md` and runs `scripts/log_triage.py`.

## Command

```bash
python3 scripts/log_triage.py tests/corpus/auth-sample.log \
  --format md \
  --host demo-host \
  --now 2026-10-24T12:00:00Z
```

`--now` fixes the reference instant so the report is reproducible. `--host` keeps the local machine name out of the output. Exit code `3` is expected when the run finds high or critical findings; it is not a crash.

## Real output

```markdown
# Triage — demo-host

**Verdict:** incident
**Window:** 2026-10-24T02:10:00Z → 2026-10-24T04:00:00Z
**Sources:** tests/corpus/auth-sample.log
**Findings:** critical 1 · high 1 · medium 0 · low 1

## Findings

### [CRITICAL] Successful login after a series of failures (F-001)

- **Category:** `detection/ssh-brute-force`
- **Confidence:** high
- **Evidence:**
  - `auth-sample.log` line 131: `Oct 24 03:00:00 srv-legado sshd[24194]: Failed password for admin from 203.0.113.99 port 42326 ssh2`
  - `auth-sample.log` line 139: `Oct 24 03:01:12 srv-legado sshd[18669]: Accepted password for admin from 203.0.113.99 port 52111 ssh2`
- **Impact:** Authenticated access with a valid credential after failed attempts. Compromised or reused password, or an account under the attacker's control.
- **Recommendation:** escalate
- **Not observed:** no sign of a password change or account creation in the logs provided

### [HIGH] SSH brute force with spraying (F-002)

- **Category:** `detection/ssh-brute-force`
- **Confidence:** high
- **Evidence:**
  - `auth-sample.log` line 1: `Oct 24 02:10:00 srv-legado sshd[4648]: Failed password for invalid user admin from 203.0.113.45 port 60952 ssh2`
- **Impact:** Unauthorized SSH access attempts across multiple users. No success observed.
- **Recommendation:** ban — `fail2ban-client set sshd banip 203.0.113.45`
- **False positive:** Corporate NAT can concentrate several users on the same IP.
- **Not observed:** no Accepted for 203.0.113.45 in the window

### [LOW] Authentication failures below the threshold (F-003)

- **Category:** `detection/ssh-brute-force`
- **Confidence:** medium
- **Evidence:**
  - `auth-sample.log` line 141: `Oct 24 03:02:00 srv-legado sshd[15794]: Failed password for root from 198.51.100.23 port 56959 ssh2`
- **Impact:** Few failed attempts; consistent with a typo or internet background noise.
- **Recommendation:** monitor
- **False positive:** There is no evidence of a coordinated attack.
- **Not observed:** no Accepted for 198.51.100.23 in the window

## Not observed

- no successful login for 198.51.100.23
- no successful login for 203.0.113.45
- no access log: web requests were not assessed

> Times interpreted as UTC. Syslog logs carry no timezone.
```

## How to read it

- **Verdict `incident`** is based on the findings in this fixture, not on a live host.
- **F-001 (critical)** is a successful login after failures. The evidence lines show the failed attempt and the accepted login.
- **F-002 (high)** is SSH brute force with spraying. `ban` is a recommendation that would still require the guarded Fail2ban path and a human-minted nonce.
- **F-003 (low)** is below threshold and stays at `monitor`.
- **Not observed** is part of the result: no successful login for the two attacker IPs and no web log assessment.

## Reproduce from scratch

```bash
git clone https://github.com/matheFontenele/gaara-skill.git
cd gaara-skill
python3 scripts/log_triage.py tests/corpus/auth-sample.log \
  --format md --host demo-host --now 2026-10-24T12:00:00Z
```

No Fail2ban command is run. No real log, credential or customer data is used.
