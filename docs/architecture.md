# Architecture and security model

This page describes the current 3.18.0 behavior. The entry point is `SKILL.md`; the code that performs analysis lives in `scripts/`; the knowledge that is loaded only when needed lives in `references/`.

## Request flow

```mermaid
flowchart LR
    U[User request] --> R[SKILL.md<br/>router, rules, output contract]
    R -->|select one route| REF[One reference module<br/>loaded on demand]
    REF --> S[scripts/*.py or *.sh<br/>read-only analysis]
    S --> J[Structured result<br/>findings, evidence, coverage]
    J --> V{validate_report.py<br/>are the claims supported?}
    V -->|yes| E[Agent explanation<br/>summary, sources, gaps]
    V -->|no| F[Refuse or fix the evidence]
    E --> O[Human decision]
    O -->|optional action| P[Protected action path]
```

The router is deliberately small. A route loads one reference instead of the whole knowledge base, keeps the context budget predictable, and makes the selected playbook visible in the transcript.

## Protected action path

Only the guarded Fail2ban workflow can change a host. Everything else is read-only.

```mermaid
flowchart TD
    A[Assessment identifies a candidate action] --> D[f2b_guard.py --dry-run<br/>show the exact plan and command]
    D --> H{{Human reviews the plan}}
    H -->|approves in their own terminal| N[approve.py mints a<br/>single-use nonce]
    N --> X[f2b_guard.py --execute<br/>allowlist + TTL + audit]
    X --> L[Rollback path recorded]
    H -->|does not approve| Z[No change]
    G[Harness permission policy] -. the real gate .-> H
```

The skill cannot enforce the harness policy by itself. `doctor.py` reports whether a harness appears to ask before the guard runs; `unknown` never counts as approval. A name typed into a flag authorizes nothing.

## Security model at a glance

| Control | What happens | Limit / exception |
|---|---|---|
| Read-only default | Analysis scripts read logs, configuration, dependencies and code without changing the host | The single write path is `f2b_guard.py` with `--execute` |
| Network | `deps_audit.py`, `runtime_check.py` and CVE lookups use the network only with explicit `--online`; `advisory_check.py` is offline | Offline runs declare what was not evaluated |
| Redaction | Passwords, tokens, cookies, JWTs, keys and e-mail addresses are redacted before output | Redaction is protection, not an absolute guarantee; review output |
| Evidence and sources | Findings carry origin, locator, quoted evidence, primary-source URL and retrieval date | An identifier alone is marked unverified |
| Gaps | `unknown` and `not assessed` are first-class results | A gap is never presented as clean |
| Protected change | Dry-run, allowlist, TTL, anti-lockout checks, audit and rollback; a single-use nonce is required | The harness prompt is the real approval gate |
| Scope refusal | Pentesting, exploitation, third-party scanning, bypasses, malware reverse engineering and Windows/AD IR are refused | A defensive alternative is offered |

## What the diagram does not claim

- It does not claim that every agent harness enforces the approval prompt. That depends on the harness configuration in `adapters/` and on the operator.
- It does not claim complete coverage. The README, the technical guide and each report declare what was not assessed.
- It does not turn a recommendation into an action. The `ban` recommendation in the demo still needs the protected path.
