# Changelog

All notable changes to Gaara. The format follows Keep a Changelog and semantic versioning.

## [3.1.0] — 2026-11-19

### Added

- **Finding provenance.** Schema `1.2` adds a mandatory `origin` to every finding: `script` when a scanner produced it, `inferred` when the agent reasoned about it. Only `script` findings enter `summary.counts`; an `inferred` finding never carries an action that changes the system. Before this, a hand-written finding and a scanner result were indistinguishable in the report.
- **`scripts/validate_report.py`.** Mechanical validation of a report before delivery: origin, evidence `locator`, closed taxonomy, advisory `url` + `retrieved_at`, every CVE/GHSA cited in the prose must appear in the evidence, counts per severity, correlations. Exit `0` valid, `1` invalid, `2` usage.
- **Save gate.** `save_log_report.py --report FILE.json` runs the validator and refuses to write the Markdown summary when the report is not backed by evidence.
- **R8 in `SKILL.md`.** Zero findings is a valid result and is reported as such; never create a finding to satisfy a request, and never present reasoning as observation.

### Changed

- All scanners emit `schema_version 1.2` and `origin: script`: `log_triage.py`, `harden_check.py`, `php_audit.py`, `deps_audit.py`, `ir_triage.sh`.
- `assessment_report.py` lists agent-written findings in a separate section, outside the severity counts, refuses a `1.2` report whose findings do not declare `origin`, and states per report whether provenance was declared.
- `deps_audit.py` reports the product version (`GAARA_VERSION`) instead of the stale `2.6.0` in SARIF and the User-Agent.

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
