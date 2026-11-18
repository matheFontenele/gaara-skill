# Changelog

All notable changes to Gaara. The format follows Keep a Changelog and semantic versioning.

## [3.0.1] — 2026-11-18

### Fixed

- **False C2 from inbound connections.** `ir_triage.sh` treated any established connection to a public address as outbound egress, so ordinary visitors connected to the web server were reported as `detection/exfiltration-c2` (critical). Direction is now inferred from the listening ports: a connection whose local port is listening is inbound and is not reported. Only connections initiated by the host count as egress.
- **Mining port check.** The same correction applies to the mining-pool port list: a client arriving on an ephemeral port `3333` is no longer read as a connection to a pool.

### Added

- Library mode for tests (`IR_TRIAGE_LIB=1`) plus six tests covering connection direction, inbound/outbound egress and the mining-port regression.

## [3.0.0] — 2026-11-17

### Changed

- **English edition.** `SKILL.md`, all reference modules, scripts, tests, README and technical guide are now in English. Responses follow the user's language (English by default, Portuguese supported).
- **Commercial license.** Replaced MIT with a proprietary license that permits internal and client use but prohibits redistribution and resale.
- **Finding and CLI vocabulary.** Severity and confidence values standardized to `low`, `medium`, `high`, `critical` and `high`, `medium`, `low`.
- **Posture reports.** Horizon plan (today / this week / this month), at most three detailed findings, explicit "what is working well" section and a source table with links.
- **Vulnerability explanations.** Mandatory four-block pattern (what it is, how it happens, impact, prevention/remediation) across every route.
- **Source discipline.** External claims require a direct primary-source URL and retrieval date; an identifier alone is marked unverified.
- **Scope.** Verdicts carry their window, sources and coverage; an IP is not treated as an identity; active exploitation is distinguished from evidence on this host.

### Added

- `docs/technical-guide.md` — installation, permissions, manual usage, portability and troubleshooting.
- `docs/marketplace-listing.md` — listing copy, pricing, FAQ and publishing checklist.
- `references/vulnerability-standard.md` — four-block model and language rules.
- Guided assessment consolidation and report comparison.
- SBOM (CycloneDX/SPDX) and SARIF export.
- Opt-in remediation offer with per-action approval and allowlist enforcement.
- Redacted report saving under `${XDG_STATE_HOME:-$HOME/.local/state}/gaara/reports`.

### Security

- Fail2ban guard: fail-closed config, anti-lockout checks, single-IP bans, 72-hour ceiling, audit trail and rollback.
- Hardening recommendations that remove a protection now require the side effect and rollback in the same sentence.
- Actions outside the allowlist are not offered for execution; only a diff or command for human review is prepared.

## [2.18.0] — previous

- Structured multi-finding reports, source links, vulnerability hydration and release-aware fixed-version selection.
