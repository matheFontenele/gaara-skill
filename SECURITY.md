# Security policy

Gaara is a defensive security skill: it reads evidence and recommends changes, but it does not guarantee that a system is secure. This policy covers vulnerabilities **in Gaara itself** — the instructions, scripts, adapters, packaging and documentation in this repository.

## Supported versions

| Version | Supported |
|---|---|
| 3.8.x (latest `main`) | Yes |
| Older versions | No |

## Reporting a vulnerability

**Do not open a public issue for a security vulnerability.** Use GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub Security Advisories).
3. Include the affected version or commit, the component (`script`, `reference`, `adapter`, packaging), reproduction steps and the impact you observed.

If private reporting is unavailable, contact the maintainer through the GitHub profile linked from the repository and ask for a private channel. Do not include real credentials, customer data or production logs in the report; use sanitized examples.

## What to expect

- **Acknowledgement:** within 3 business days.
- **Initial assessment:** within 7 business days, including severity and whether a fix is planned.
- **Disclosure:** coordinated. A fix and advisory are published before technical details; credit is given unless you ask to remain anonymous.

## In scope

- Scripts that can change a host, especially `f2b_guard.py`, `approve.py` and `approval.py`.
- Approval bypasses: a path that changes the system without a human-minted single-use nonce.
- Command injection, path traversal, unsafe archive extraction or secret leakage in the analysis scripts.
- Redaction failures that expose credentials, tokens, cookies, JWTs or e-mail addresses.
- Prompt-injection handling: content from logs or files treated as instructions.
- Packaging flaws that ship secrets, local configuration or files outside the allowlist.
- Vulnerabilities in the adapters that make a harness auto-approve the guard.

## Out of scope

- Findings that Gaara reports about **your** system, or the security posture of a host you scanned.
- Vulnerabilities in third-party services and data sources (OSV, NVD, CISA KEV, EPSS) or in the agent harness itself — report those upstream.
- Missing hardening recommendations, false positives in a specific environment, or disagreements with a severity rating, unless they create a concrete safety risk.
- Social engineering, physical access and denial-of-service against a host you do not own.

## Safe harbor

Good-faith research on your own systems, or on systems you are authorized to test, is welcome. Do not access, modify or exfiltrate data that is not yours, and do not run offensive tooling against third parties. If in doubt, ask first through the private channel.
