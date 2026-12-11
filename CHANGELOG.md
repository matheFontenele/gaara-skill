# Changelog

All notable changes to Gaara. The format follows Keep a Changelog and semantic versioning.

## [3.18.0] — 2026-12-11

### Fixed

- **A compact table can no longer replace the finding contract.** `SKILL.md` §8 now says to detail at most 3 findings **each with the three answers**, and that the summary table is an index which never replaces "what it can harm" and "how to fix and prevent". The previous wording ("detail at most 3 findings and summarize the rest in a table") could be read as permission to table every finding, producing a scan summary that dropped the plain layer and both of the three answers.
- **Every report template leads with the plain-language layer.** `references/report-templates.md` General rules gain rule 9 (module 2.1.0): every report opens with one to three plain sentences (no CVE, CVSS, path, tool name or severity code), any table is an index, and no finding ships as a lone row. The Posture template (§3), which opened with a score and a table, now carries the plain layer first.

### Verification

- Documentation and routing only: scanners and the 569-test suite are unchanged.

### Known limit

- The invariant covers the report path; it does not force the plain layer into a raw scanner JSON. The chat answer (`§8`) and the templates are the contract surface. A run that never loads the skill is outside this control — activation is harness-dependent, as declared.

## [3.17.0] — 2026-12-11

### Changed

- **One finding format: three answers.** Every finding now answers **What it is** (including how it happens), **What it can harm**, and **How to fix and prevent** — the pattern that produced the clearest review output. In Portuguese: **O que é a falha**, **O que pode prejudicar**, **Como corrigir e prevenir**. The evidence (`file:line`, CVE/GHSA, CVSS, source and date) follows the explanation, not the other way around.
- `SKILL.md` §6 carries the three answers in the generic finding block and in the vulnerability pattern; the severity/confidence metadata stays, and the plain layer still leads (`§8.2`, R12).
- `references/vulnerability-standard.md` is restructured to the three answers (module 2.1.0) and gains a worked example; `references/security-communication.md` §2.1 is aligned (module 2.3.0); `references/appsec-assessment.md` §7.2, `references/report-templates.md` §6, `README.md` and `docs/technical-guide.md` follow.
- The patch-first, prevention and containment rules are unchanged: they now live under **How to fix and prevent**, still separating the fix from prevention and stating effort, risk and rollback.

### Verification

- Documentation and routing only: scanners and the 569-test suite are unchanged.

### Known limit

- Three answers are a contract, not a word limit. "What it is" still explains the mechanism and carries the evidence; "How to fix and prevent" still separates the fix from prevention, names the version that closes the advisory, and gives effort, risk and rollback. Simpler labels do not drop a finding, count or limit.

## [3.16.0] — 2026-12-11

### Changed

- **Plain language is the default output, not a mode.** `SKILL.md` §8.2 and the new **R12** require every answer to lead with a plain-language layer for a reader who does not work with security: one to three sentences on what was checked, what it means and the one action for today, with no CVE, CVSS, GHSA, file path, tool name or severity code. The technical layer — the four blocks for a vulnerability, evidence, identifiers, sources, dates and commands — follows under its own heading. Severity becomes an action level (solve today / this week / this month / later), and every finding carries one "so what?" sentence in ordinary words with the concrete consequence and who could cause it. Simplifying the wording drops no finding, count, limit or number.
- **`references/security-communication.md`** makes the non-technical reader the default (§1, §2.2 two-layer rule), keeps the glossary (§3) and adds a whole-answer "too technical vs plain first" example (§8) and two checklist items (§9). The module is now 2.2.0.
- **`references/plain-language.md`** states the audience ladder: the developer contract still applies when the reader can audit the output, but the plain layer always leads the answer.
- A route for "explain in simple terms", "linguagem simples", "explica como leigo"; README "Why Gaara" and "How a response looks" updated.

### Verification

- Documentation and routing only: scanners and the 569-test suite are unchanged.

### Known limit

- Simpler wording is not less content. The technical layer still carries every finding, count, limit and source, and the limits are restated in plain words. If a "so what?" sentence cannot be written, the finding is unproven or noise and is not shipped.

## [3.15.0] — 2026-12-10

### Added

- **Offline stack inventory (`deps_audit.py --stack`).** Lists the technologies the manifests name — backend framework and major, frontend framework, package managers, container tags — and reports the frontend **rendering mode**: `rsc` when a `react-server-dom-*` package is in the graph, `next` when Next.js is present, `client` when React is in a client bundle with no RSC runtime. Markdown and JSON, read-only, no network. It reuses the existing parsers and declares unparsed manifests and unresolved ranges in `not_assessed`.
- **R11 — Stack inventory and live sweep.** Before a dependency or security conclusion, name the detected technologies and the source queried in this session with its date; use `--stack` to map them and `--online --refresh` to query them. A framework feature can carry an advisory without a separate package (React Server Components, an auth guard, a queue worker): say whether the feature is used and record the advisory as **not applicable** with the evidence, not as absent. A 24 h cache or an offline run does not support "no known vulnerabilities".
- **Framework and feature advisories** (`references/vuln-sources.md` §3.9). The package-vs-feature distinction, the vendor/advisory source per ecosystem, and the `rsc`/`next`/`client` rules: `react` is the same library in both modes, so the runtime package is the signal, and a client bundle is explicitly not applicable to an RSC advisory. `references/appsec-assessment.md` §4.2 starts with the stack map, §4.3 adds the live sweep, and §7.3 names the technologies in coverage.
- Routes: "what technologies do I run?", "did I miss a recent CVE?", "is there something new for React/Next.js/Laravel?", "keep me current"; mandatory combinations for a recent/framework advisory beside a "no vulnerabilities" claim, and for React/Next.js with an RSC advisory.

### Changed

- The standard flow now inventories the stack before the packages and queries live for a "new/current" question. README gains a "what do I run, and is it current?" row and a matching quick-start prompt.

### Fixed

- A React frontend could be present as packages and still never be named as a technology, so an RSC advisory was either missed or dismissed without evidence. `--stack` now names it and states the mode; the answer distinguishes "RSC runtime in the graph" from "client bundle, RSC not applicable", and the advisory is recorded with that reason.

### Verification

- 5 new tests in `tests/test_deps_audit.py` for the stack view: RSC runtime, plain React as client, Next.js without RSC, an unparsed manifest in `not_assessed`, and the Markdown footer. Suite: **569 passed, 37 subtests passed**.
- Live check on 2026-12-10: `deps_audit.py --online` on a lockfile with `react-server-dom-webpack` 19.0.0 returned the RSC advisories from OSV (RCE and DoS) with fixed versions; the same query for `react` 19.0.0 returned none. The miss was applicability, not the source.

### Known limit

- `--stack` is a map, not a scan: a framework outside the map is still queried by the package inventory, but a feature enabled by configuration without a package is only visible if the agent reads the config and the code. The view does not query advisories, and it cannot prove the deployed artifact matches the lockfile.

## [3.14.0] — 2026-12-07

### Added

- **Priority of fixes in the initial answer (`SKILL.md` §8.1).** After a log triage, an audit or a `both` run, the answer ends with a P0–P3 plan ordered by **real reachability + blast radius + fix effort**, not by CVSS. P0/P1 rows carry the action, the finding and reachability behind it, and the risk/rollback; P2/P3 rows carry the deadline or observation. A mandatory **What I would not prioritize** table records every deferred high-severity item — unreachable path, build-time toolchain, path disabled, already fixed, folded into a migration — with the reason, so a CVSS 9.2 does not read as "do this first". The plan closes with one authorization request for the first P0 item and states that nothing has been executed.
- **Route and reference for prioritization.** The route table gains "what should I fix first?", "priority of fixes", "what do I do today?" and "prioritize these findings", and the mandatory combinations gain "several findings of different ages **and** a request for priority". `references/security-communication.md` §7.1 documents the bands, column schemas, the deferral table and a sanitized example; the module is now 2.1.0.

### Changed

- §8's "horizon plan (today / this week / this month)" is replaced by the §8.1 priority plan; the §7 posture report points to it and collapses empty bands. The pre-send checklist now requires the plan and the closing authorization.

### Documentation

- `docs/technical-guide.md` corrects the adapters note: `adapters/always-on.md` documents per-harness activation instructions (an instruction, not a hook) alongside the permission adapters.
- Version 3.14.0. Documentation and routing only: scanners and the 564-test suite are unchanged.

### Known limit

- The plan orders findings that passed validation; it cannot invent an action the skill or its allowlist does not support. An item that needs root, a maintenance window or a vendor is listed as **manual**/**needs window**, not executed. A priority is not a new finding and never invents urgency.

## [3.13.0] — 2026-12-01

### Changed

- **Broader activation.** The `SKILL.md` description now front-loads broad, plain-language phrasings in English and Portuguese — "is my project/server safe, vulnerable, exposed or hacked?", "meu projeto e servidor estão vulneráveis, expostos?", "fui invadido?", "check my repo for secrets" — before the CVE, log, legacy-stack and hardening detail, so a vague defensive request about the user's own environment is a plausible skill match. It stays scoped to the user's own project/server and still refuses offensive work, pentesting and third-party scanning. Activation remains the harness's decision; the description only raises the odds.

### Added

- **`both` profile and broad-request intake.** The profiles table gains a `both` row for "my project and its server" and an intake paragraph: identify the artifact and the host, ask at most three questions, run `app` then `host`, declare every side not accessed in `not_evaluated`, and never answer a safe/vulnerable verdict.
- **`adapters/always-on.md`.** Copy-paste always-on instruction for Claude Code (`CLAUDE.md`), Codex (`AGENTS.md`), Cursor (`.cursor/rules/*.mdc`), OpenCode (`instructions`) and Gemini CLI (`GEMINI.md`), with honest limits: it is an instruction the model follows, not a hook that intercepts the prompt. Linked from `README.md` and `adapters/README.md`.

### Documentation

- `README.md` gains "Making activation reliable" under Install. `docs/verification.md`, `docs/architecture.md` and `docs/demo.md` record 3.13.0.
- Docs and routing only: scanners and the 564-test suite are unchanged.

### Known limit

- No text inside `SKILL.md` can force its own activation. A harness that does not read the rules file, or a model that overrides the instruction, still requires naming the skill or a harness-side hook/plugin, which is code per client and outside this repository.

## [3.12.0] — 2026-11-30

### Added

- **Result classification (schema 1.4).** Every finding now carries `finding_type`, `validation_status` and `environment_scope`, plus an optional `exploitability`, as dimensions independent of severity and confidence. `scripts/finding_classify.py` derives them from the finding already built, and the producers apply it through `mark_origin`; `deps_audit.py` applies the same function in its own assembly. A taint flow is `potential_vulnerability` (`evidence_backed`, `not_assessed`) — the path is a fact, the exploit is not; a weak password hash is `potential_vulnerability` and the HIBP lookup is `informational`; a documented lab default is `default_credential`; an unresolved inventory entry is `coverage_gap`; a dependency advisory is a `vulnerability_finding` in `repository` scope; an advisory whose reachability was not decided is `potential_vulnerability`. `intentional_vulnerability` is never inferred from a path or a repository name: it requires `scan.context: "intentional-lab"`.
- **Runtime provenance in `runtime_check.py`.** `summary.runtime` now separates `declared_runtime` (manifest constraint), `composer_platform_runtime` (`config.platform.php`), `image_runtime` (Dockerfile/compose reference, tag, digest and pinning) and `observed_runtime`, with `runtime_verification_status` `verified`/`unverified`/`not_running`. The new read-only `--observed-php VERSION` accepts an operator-supplied version and never runs a command. A floating tag such as `php:8-apache` records the series and the lack of pinning; a digest proves identity, not a PHP version; `verified` means consistent with the declaration, not host-confirmed.
- **Schema 1.4 validation.** `validate_report.py` requires the new fields for 1.4 and rejects inconsistent combinations: `potential_vulnerability` with `confirmed`, `coverage_gap` with a mutating action, `intentional_vulnerability` without the lab context, `demonstrated` without `confirmed`, an inferred `vulnerability_finding`, and a `verified` runtime without an observed version or with a digest-only image claiming a version.

### Changed

- Producers emit `schema_version` `1.4`; `validate_report.py`, `assessment_report.py`, `deps_audit.py` and `ir_triage.sh` accept it. Reports `1.0`–`1.3` remain valid and do not need to be migrated, and their findings are not required to carry the 1.4 fields.
- `php_audit.py`'s HIBP `sha1` finding is `informational`; its md5/SHA-1 password findings are `potential_vulnerability`, not credentials. The DVWA 31 findings are all `potential_vulnerability`; the 5 critical and 12 high flows and the 14 md5 findings are unchanged in severity.
- `informational` findings may carry `investigate` (a read-only log check) and `migrate` (a migration blocker); `not_applicable` is restricted to `none`. `coverage_gap` never carries `patch`.

### Documentation

- `references/finding-schema.md` §3.2.3–3.2.4 and §6 document the fields, the runtime block and the validation rules; it is now version 3.2.0.
- `docs/triage-notes.md` adds "flow confirmed is not exploitation confirmed" and "declared PHP, image tag and observed runtime are different facts".
- `docs/verification.md` records the 564-test suite, the classification measurements and the runtime fixtures.

### Known limit

- A `potential_vulnerability` is still a real path; the new type says the exploit was not demonstrated, not that the code is safe. `summary.runtime` cannot prove the deployed runtime: only an operator-supplied observation plus the declaration can show consistency. `finding_type` is derived from the finding's category and observations, so a producer that mislabels the category still mislabels the type; the validator checks consistency, not ground truth.

## [3.11.0] — 2026-11-30

### Added

- **`scripts/report_compare.py`.** Compares two Gaara JSON reports by a stable finding identity — category, whitespace-normalized title, evidence file basename, locator and a digest of the normalized excerpt — and reports `added`, `removed`, `reclassified` and `persistent` findings, with severity/category counts and both scan IDs and target commits. Markdown and JSON output. The identity ignores `F-xxx` IDs and absolute paths, so the same finding in two clone directories stays the same finding, and the output does not treat a lower count as an improvement: it states that a removed finding is not thereby a false positive.
  - The 3.9.0 → 3.10.0 DVWA reports now diff as **0 added, 3 removed, 0 reclassified, 31 persistent**. The three removed are `dvwaPage.inc.php:685` and the `userid:2` token in `token_library_high.php:37` and `token_library_impossible.php:40`; that is the exact explanation of 34 → 31, instead of an inference from the totals.
- **Compose default-credential detection in `secrets_scan.py`.** The scanner reads the `environment:` block of `compose.yml`, `compose.yaml`, `docker-compose.yml` and `docker-compose.yaml` (list and map form) and classifies credential-named entries: known lab/demo defaults (`dvwa`, `p@ssw0rd`, `root`, `admin`, `changeme`, …) are `default_credential` (`low`, `high` confidence); other literal values are `generic_credential` (`medium`, `medium` confidence). User names, database names, hosts, ports, `${...}`/`$(...)` interpolation, booleans, `null`/`none` and placeholder values are not reported. On DVWA the scan now reports two `low` `default_credential` findings (`MYSQL_ROOT_PASSWORD` and `MYSQL_PASSWORD` in `compose.yml`) instead of zero.

### Changed

- **Credential findings carry `observations.credential_type`.** `secrets_scan.py` sets `provider_secret` on provider-format matches, `generic_credential` on the generic assignment rule, and `default_credential`/`generic_credential` on Compose entries. Severity and confidence are unchanged; the classification is a separate dimension, documented in `references/finding-schema.md` §3.2.2, so a report can say *what kind* of credential it is without inflating the severity of a lab default.
- A Compose environment entry is reported once: the generic assignment rule no longer reports the same line a second time when the value is quoted.

### Documentation

- `docs/triage-notes.md` adds the Compose default-credential case and the reproducible 34 → 31 diff.
- `docs/verification.md` records the 527-test suite, the comparator evidence and the DVWA credential measurement.
- `references/finding-schema.md` documents `observations.credential_type`; README and the technical guide record the new tool and the test count.

### Known limit

- `secrets_scan.py` still does not read git history and does not test whether a credential is active. A `default_credential` is low severity because of the context, not because the value is safe; in a shared or reachable environment it must be rotated. `report_compare.py` identifies what changed between two reports; it does not prove which side is correct.

## [3.10.0] — 2026-11-30

### Added

- **Optional Docker layer scan in `deps_audit.py` (`--trivy [PATH]`).** When the flag is present, every image in a Dockerfile is scanned with the external Trivy binary and HIGH/CRITICAL package findings become `supply-chain/image-vulnerability`, with the image, package, installed and fixed versions. Images that were scanned stop producing the generic "without a layer scan" finding. The binary is not bundled and is never invoked unless the flag is passed; a missing binary, a timeout or a malformed result is declared in `coverage.not_evaluated` and never aborts the audit. The flag may pull the image into the local Docker cache, which is why it is opt-in.
- **`runtime_version_unverified`.** `runtime_check.py` now classifies an unpinned PHP series as an observability gap instead of a possible vulnerable install: severity `low`, confidence `medium`, action `investigate`, with `php -v && php-fpm -i` as the read-only next step. The finding says explicitly that it does not assert an affected version is installed, and `config.platform.php` is documented as a Composer resolution hint rather than proof of the executed runtime.
- **`scripts/precision_gate.py`.** A public-repo gate that runs `php_audit.py` against DVWA (sensitivity) and Firefly III (precision) and fails on drift. It is not part of the automated suite because it needs the two clones; the README and `docs/verification.md` give the command and the pinned expectations.
- Regression tests for the credential false positives (display labels, test tokens, `.env` placeholders), the HIBP `sha1` context, the numeric guards, `SCRIPT_NAME` as a non-source, and the conditional RCE wording.

### Changed

- **The RCE impact is conditional.** `php_audit.py` no longer says "an attacker can run code or a command on the server" as a fact. It says that, *if the flow is reachable by an attacker and not otherwise constrained*, it can lead to code or command execution, and records that reachability and authentication were not verified. A sink is not an execution.
- **`sha1` in an HIBP range lookup is `low` and explained.** When the file queries `pwnedpasswords`/`haveibeenpwned`, the fast hash is correct for k-anonymity; the finding now says so, points at debug logging of the digest as the residual risk, and stops being a medium "storage" finding.

### Fixed

- **Credential false positives from display labels and test tokens.** `php_audit.py` rejects values that contain whitespace and requires 12 characters for a non-password credential; it also recognizes the upstream placeholders `SomeRandomStringOf32CharsExactly`, `TestTest…` and `secret_firefly_password`. The `.env` and Dockerfile paths now apply the same value-shape check as the PHP path, so a boolean such as `ADLDAP_PASSWORD_SYNC=false` is no longer a credential either.
  - DVWA `502ac150`: **31** findings (5 critical / 12 high / 14 medium), down from 34. The three removed are `dvwaPage.inc.php:685` (a display label) and `token_library_high.php:37` + `token_library_impossible.php:40` (the same `userid:2` test token). No real flow was lost; the precision gate pins 31.
  - Firefly III `cb8f968`: **1** finding (low), down from 6. The five `.env`/`.env.testing`/`.ci` placeholders are gone; the remaining low is the HIBP `sha1` lookup.

### Documentation

- `docs/triage-notes.md` gains the runtime case and records the two false-positive fixes as fixed in code, with the before/after counts.
- `docs/verification.md` records the 518-test suite, the precision gate and the post-fix measurements.
- README and the technical guide state that JavaScript/Vue analysis and port/proxy reachability are not covered, and that Docker layers are scanned only through the optional Trivy call.

### Known limit

- JavaScript/Vue, port/proxy reachability and Docker layers without an external Trivy binary are still not assessed. The precision gate pins the two public targets; it does not prove the absence of findings elsewhere.

## [3.9.0] — 2026-11-30

### Added

- **Intra-file taint analysis in `php_audit.py`.** Request data assigned to a variable is now followed to a SQL, command/code or file-include sink, instead of requiring the superglobal to sit inside the call. On DVWA (`502ac150`) this surfaced 15 findings that the released 3.8.0 could not see — SQL injection in the MySQL and SQLite branches of the SQLi modules, command injection in the `exec` levels and in the API health check, and the `eval` in `view_help.php` (potential: the flow is confirmed, exploitability is not). On Firefly III (`cb8f968`, 1,749 PHP files) the pass added zero findings. Findings carry two evidence lines (sink and source) and report at `confidence: medium`, because the flow is only followed inside one file.
- Recognized sanitizers (`intval`, `(int)`, `basename`, `escapeshellarg`, `htmlspecialchars`, `mysqli_real_escape_string` and similar) and numeric guards (`is_numeric`, `ctype_digit`, `FILTER_VALIDATE_INT/FLOAT`, `preg_match('/^\d+$/')`) stop the flow.
- `dependencies_unique` and `dependencies_unique_by_ecosystem` in the coverage block, so entries and unique dependencies can be reconciled: a package present in both the application lockfile and a committed CI lockfile is one unique dependency and two entries.
- The scanned commit is recorded in `scan.target_commit` (best effort, read-only) when the target is a git work tree, and shown in the Markdown header.
- `docs/taint-analysis.md` — what the pass covers, what it does not, the vulnerable and fixed pairs, and the measurement on DVWA and Firefly III.
- `docs/baseline/3.8.0/` — DVWA reports produced by the released 3.8.0, as the "before" side of that comparison.
- `docs/triage-notes.md` — four worked cases (npm workspace ranges, `.env` placeholders, HIBP `sha1` with debug logging, DVWA `eval`) and the counting rules that keep a summary traceable.

### Fixed

- **npm workspace ranges are resolved by the ancestor `package-lock.json`.** `deps_audit.py` understood pnpm importers but not npm workspaces, so every range declared in a workspace member was reported as an unpinned dependency even when the root lockfile had installed it. On `firefly-iii` (commit `cb8f968`) that was 33 false positives and a `medium` finding that made the verdict `attention`; the run is now `stable` with `dependencies_resolved_by_workspace_lock: 33`. Covered by three tests in `tests/test_deps_audit_npm.py`.
- **Fast-hash false-positive note names the legitimate contexts.** `php_audit.py` no longer asks only "is this a password and not a checksum": it names lookup hashing (HIBP k-anonymity, cache key, ETag, checksum) and points at debug-level logging of the digest, which is the real risk when a fast hash is correct.
- `INCLUDE_RE` matched `require` inside `require_once`, so the reported sink name was wrong and a tainted `require_once` could be reported twice.

### Documentation

- `references/vuln-sources.md` states the query model: OSV decides affectedness per inventory entry, KEV is a catalog read, and EPSS/NVD only enrich CVEs that OSV returned — a zero-advisory run must not be described as "checked against four sources".
- `references/appsec-assessment.md`, `references/report-templates.md` and `docs/technical-guide.md` describe npm workspace resolution and the entries-versus-unique distinction.

### Known limit

- Cross-file flow, function returns and custom validators are not modeled. A hand-written allowlist still produces a finding with `confidence: medium`.

## [3.8.0] — 2026-11-30

### Changed

- **Relicensed under MIT.** Commercial licensing, sales packaging and legal documents removed. The copyright holder is Matheus Fontenele.
- **Offline license verification removed.** `license_check.py`, `license_sign.py`, `ed25519.py`, the public key and their tests are gone; `doctor.py` no longer checks a licence or accepts `--license`.
- **`package_build.py` is a release builder.** It still produces a reproducible archive and `MANIFEST.sha256`, but no longer verifies a key or a license. `--skip-key-check` is gone.
- **Installation is `git clone`.** No marketplace, purchased archive, `.sha256` download or licence file is required.
- **README rewritten for open source.** MIT, Python and CI badges, a Portuguese summary, per-agent clone instructions, and sections for tests and contributions.
- **Test count: 525 → 479.** The 46 removed tests covered offline licensing, the legal pages and license-specific packaging cases. The 525 figure in 3.7.2 remains the historical count for that release.

### Added

- `SECURITY.md`, `CONTRIBUTING.md`, issue templates and a pull request template.
- GitHub Actions workflow running the suite on Python 3.10 and 3.12.
- `docs/demo.md` — reproducible log-triage walkthrough using the sanitized corpus and fixed `--host`/`--now` values.
- `docs/architecture.md` — request flow, protected-action flow and security-model summary.
- `docs/verification.md` — local suite and CI evidence for the current release.

### Removed

- `docs/legal/`, `docs/licensing.md`, `docs/marketplace-listing.md` and the legal-page tests.

## [3.7.2] — 2026-11-23

### Changed

- **A closed fix line is not a patch line.** `R9` gains its missing precondition and `references/vulnerability-standard.md` §4 gains the rule: "patch before migration" holds only while the installed major still receives security fixes. A real assessment found `laravel/framework` 11.46.1 with five advisories, saw that one of them closes in 11.56.1, and recommended `composer update laravel/framework:^11.56` — three paragraphs after writing that the other four only close in 12.x. Laravel 11's security support ended 2026-03-12, so the recommendation closed one advisory and created the appearance of remediation for four. The rule now requires the vendor support table and its date, names the advisories that will never be fixed in the installed line, and sends the reader to the supported major.
- **The fixed version is per advisory, not per package.** Same section: a package with several advisories has several `fixed` events across branches, and the upgrade target is the highest of them. The same assessment printed `7.3.7 / 7.4.19` in one cell for `symfony/http-foundation`, which has three advisories — 7.3.7 closes one, the ReDoS and the `IpUtils` SSRF bypass only close in 7.4. The cell read as "either one fixes it".
- **Counts and patch state come from a validated report.** New `R10`: a severity count, a package's patch state or any sentence read as closure is derived from findings that passed `validate_report.py`, not from a CVSS list. The assessment's headline said "3 critical" while its own body downgraded two of the 9.2 findings to low applicability — which `validate_report.py` already rejects when the counts are in a report file, because the answer was prose. `R10` also requires reconciling scripts that disagree on the same class of finding: the same session reported a high literal credential from `php_audit.py` and zero secrets from `secrets_scan.py`, with no file and no explanation.
- **`references/severity-matrix.md` §1.3** states the cap explicitly: worst case means the worst case consistent with what was observed, so a verified disabled path makes a 9.2 a `high` finding, not a critical one.

No code change: the validator already enforced the count rule; the prose never reached it.

Tests: 525, green.

## [3.7.1] — 2026-11-20

### Changed

- **Closing a CVE is not declaring a package patched.** A real assessment closed the three nginx HTTP/2 CVEs correctly — installed package at the Ubuntu fixed version, worker restarted after the upgrade — and then said "no pending update" and "the batch is complete". Both were false within hours: `USN-9182-1`, published the same day, shipped a newer package fixing `CVE-2026-125283` (`try_files` with `alias` and a `map` variable, worker crash) and `CVE-2026-123640`. The per-CVE verdict was right; the per-package sentence was not. `references/advisory-playbooks.md` gains §6.1 and a review-checklist item: the authority for a distribution package is that package's advisory list, `apt-cache policy` says nothing without a preceding `apt update`, a USN can publish the same day, and "nothing to do" requires enumerating that list in the same session — otherwise the gap is named in `not_observed`. `SKILL.md` carries the same rule next to the script's limits. No code change: the script never claimed a package was patched, the prose did.

## [3.7.0] — 2026-11-20

### Added

- **`scripts/doctor.py`: what this workstation can actually do, before an audit runs.** Two surprises cost a buyer a session: a tool they assumed was installed, discovered halfway through an assessment as `not_evaluated`, and a harness that auto-approves everything, which makes every approval rule in this skill decorative. The doctor reports the Python version, state-directory writability, the licence signature when given, the version of each tool it finds, which log paths are readable, and — per detected harness — whether that harness forces a human decision before `scripts/f2b_guard.py` runs. The harness answer is three-valued and conservative: `configured` only when a visible rule or a documented default makes the guard ask; `not_configured` when a rule, or OpenCode's documented base policy, lets it run unasked; `unknown` when the file is missing, unparsable, a hook was not inspected, or the mechanism is undocumented (Hermes). `unknown` never counts as approval. The verdict is `ready` (exit 0) or `attention` (exit 1, with the failing check named), and no configuration value is ever printed.
- **`adapters/`: the smallest configuration that makes the prompt real, per harness.** `opencode-v2.jsonc` and `opencode-v1.jsonc` (the two schemas are not the same file), `claude-code-settings.json` with a `PreToolUse` hook that returns `permissionDecision: "ask"` for this guard, and `codex-config.toml`. `adapters/README.md` states what each one does not buy you: "allow always" converts an `ask` rule into a durable `allow`, Codex approves globally rather than per command, a hook is a decision rule and not authentication, and the skill cannot prove that a human approved — only the harness can.
- **An approval is now a single-use nonce, not a name.** `--approved-by` was a string the caller typed, so an agent could satisfy the approval requirement by writing a plausible name into its own command line. `scripts/approval.py` mints a nonce only when stdin is a TTY: a human runs `python3 scripts/approve.py /tmp/action.json` in their own terminal, sees the action and digest, types `yes`, and receives a nonce valid for ten minutes and for one execution. The dry-run accepts `--request-out` and writes the request with mode `0600`; the digest covers every parameter that changes the action (for `sweep`, the exact due list), so a changed IP, TTL or due list is refused rather than silently reused. The nonce is burned by an exclusive `.used` marker; the request file is re-hashed at approval time, so editing it after the dry-run is detected. `--approved-by` still exists, but only to confirm the approver already recorded in the nonce, so the audit log cannot claim a person who did not approve.

### Changed

- `f2b_guard.py --execute` refuses to run without `--approval`, and says how to obtain one. The refusal names both paths, so a scheduled sweep is not left guessing.
- A scheduled sweep can still run unattended, but only when the operator sets `"allow_unattended_sweep": true` in the config. It then records `approved_by: "unattended-sweep"` and `approval_mode: "unattended"`, refuses `--approved-by` (a human name there would be a fiction), and still removes nothing but bans this tool created whose TTL has already expired. The flag authorizes nothing else; a supplied nonce always takes precedence and is recorded as `approval_mode: "nonce"`.
- `SKILL.md` states the three-step execution path and the split of responsibility: approval is enforced **by the harness, not by this skill**.
- The paid archive now ships `adapters/`; `docs/technical-guide.md` documents the doctor and the approval flow, and the Fail2ban examples use the request → approve → execute sequence.

### Behaviour worth knowing

- **The nonce does not authenticate the approver.** It proves that somebody at a terminal read a digest and typed `yes`. If the harness auto-approves commands, an agent can drive `approve.py` under a pseudo-terminal and the nonce becomes a formality — which is why `doctor.py` reports that state instead of assuming it away.
- **`--approved-by` alone authorizes nothing**, and a test now pins that.
- **A sweep approved against a due list of three bans cannot remove a fourth.** The digest binds the list, so a ban that expires between approval and execution forces a new approval.
- **`unknown` is a result.** A harness the doctor cannot inspect is reported as `unknown`, which is counted as attention, never as approval.

## [3.6.1] — 2026-11-20

### Added

- **`php_audit.py` tells a committed credential from a local one.** Every `.env` value used to arrive as the same `high` "Literal credential in the environment file", so a token in a tracked `.env.example` — one that left the machine with the first clone — looked identical to a local file that never entered git. The auditor now asks git one read-only question (`git ls-files` on the file) and labels the finding accordingly: tracked means `high` with an impact about the repository and its history; untracked means `medium` with an impact limited to that host; and when git is absent or the path is outside a repository, the severity stays `high` and `observations.tracked` is `"unknown"` with the gap in `not_observed`, because a wrong guess about blast radius is worse than a declared one. No network, no write, no new dependency.

### Fixed

- **One dangling symlink cancelled the PHP runtime check.** `public/storage` is a symlink in every Laravel checkout and dangles until `storage:link` runs; `runtime_check.py` called `stat()` on it inside the directory walk, raised, and returned exit 2 with no report — so the scan produced nothing on a layout it will meet constantly. The walk now skips an entry it cannot stat and continues: a broken link cannot declare a version, and it must not hide the declarations that do exist. Found by running the skill through a second agent on a real repository, which worked around it by copying the manifests into a scratch directory.

## [3.6.0] — 2026-11-20

### Added

- **`advisory_check.py`: a CVE answer that can be re-read tomorrow.** "Am I affected by this nginx CVE?" was answered from memory and from whatever the agent had open, which is exactly the failure the skill exists to prevent: a range quoted without a source has no date and cannot be checked. The scanner evaluates reviewed playbooks that ship in `references/advisories/` against facts collected read-only from the host (`nginx -v/-V/-T`, the distribution package version, `/proc/<pid>/exe` against the installed binary, `/etc/os-release`, `lsmod`), and emits findings in the same report schema every other scanner emits — `origin: script`, a `cve/cve-2026-…` category, `requires_approval`, a rollback, and the advisory source with its `retrieved_at`. `--facts` replays a recorded host, so a support case reproduces a verdict without touching the machine.
- **Three published nginx playbooks** (`CVE-2026-123007`, `CVE-2026-123633`, `CVE-2026-123634`), each with the vendor range read in the session, NVD's score next to the vendor's label, the KEV date, the configuration conditions, the mitigations with their side effects and the verification commands. `references/advisory-playbooks.md` documents the field reference, the verdict set, the freshness rule, the backport rule and the review checklist for adding another one.
- `--only CVE-…`, `--behind-cdn` / `--no-cdn`, `--format md` and `--output`.

### Behaviour worth knowing

- **There are seven verdicts, and three of them mean "vulnerable code present".** `affected, attack path disabled` (a condition evaluated false) and `affected, reachability unknown` (a fact was not collected) are findings that need the patch; folding them into `not affected` would hide a vulnerable host behind a clean-looking row. The severity drops to `high` for the disabled path and the confidence to `medium` for the undecided one, and the title says which case it is.
- **`not affected` needs a positive fact** — a version below the introduction, or a module that is not compiled into the binary. No condition matching is `unknown`, and `summary.verdict` is `attention` when any row is `unknown`, because an undecided host is not a stable one.
- **A distribution package reports `unknown`.** The same `nginx -v` is patched on Ubuntu and unpatched on a build from source, so the upstream range cannot decide it. The script looks for a recorded `distro_backports.<family>` state; `not_backported` lets the range decide, `unknown` stays `unknown`, and `fixed` is rejected at load time — deciding that a distribution backported the fix needs that distribution's advisory, and a wrong `fixed` is the one error that conceals a vulnerable host.
- **An expired playbook answers `unknown`.** `verified_at` plus `max_age_days` (90) is checked before anything else; stale advisory data degrades to "I cannot say", never to "you are clear".
- **A published playbook is validated before use.** Every source needs `retrieved_at`, at least one must be the vendor, ranges must be non-empty and ordered, and every mitigation must declare `requires_approval` as a boolean. A malformed published playbook stops the run instead of degrading to `unknown`, because a packaging defect should not hide behind a verdict that looks considered.
- Nothing from a playbook is executed and nothing is fetched at run time: the only commands are the fixed collector list, and the exploitation indicators are listed for the reader rather than concluded by the script.

## [3.5.0] — 2026-11-19

### Fixed

- **The most reliable finding the agent could produce had no origin of its own.** When the agent opens `config/database.php` and reads a committed password on line 42, that is an observation: anyone can re-open the file and see it. The schema only accepted `script` (a scanner matched a pattern) or `inferred` (the agent reasoned). Filed as `inferred`, the finding left the severity counts and could not carry `rotate-credential` — the one action a committed credential needs; filed as `script`, it would have been a lie about who produced it. Schema `1.3` adds `origin: agent-confirmed`: the finding must carry a `code` or `command` evidence item with a line locator and the excerpt taken from that line, it enters the counts, and `validate_report.py --root <project>` re-opens the file and matches the quote. Redaction survives verification: masked runs are ignored and the surrounding statement is matched, while an excerpt that is entirely masked is rejected because it proves nothing.
- **A quote nobody could check could pass as evidence.** With `--root`, a quote that is not on the cited line, a path outside the project, an absolute path, or a line past the end of the file are validation errors. Without `--root` the report still validates — the validator opens no file it was not given — but the warnings declare how many agent-confirmed quotes were not re-read, so the gap is stated instead of assumed.
- **Two runs over the same lockfile produced different counts and neither report said why.** `--include-dev`, `--include-examples`, `--include-tests` and `--since` change how many packages and advisories are evaluated, and none of them was recorded in the output: the default and the `--include-dev` run of the same `composer.lock` gave `dependencies: 108` and `149` with byte-for-byte identical `scan.limits`. A reader comparing a production report with a local one could not tell a scope difference from a scanner defect — and the honest answer to "why do these disagree?" was "the file does not say". `scan.limits` now declares `include_dev`, `include_examples`, `include_tests`, `since` and `online`; the dev filter also reports `coverage.dependencies_dev_excluded` and a `not_evaluated` note carrying the number, because a filter that removes 41 packages has to leave a trace in the file that counted them. `--since` with no source queried is declared as not applied instead of filtering nothing in silence.
- **Measured on a public `composer.lock`** (`firefly-iii/firefly-iii@5.7.0`, 108 runtime + 41 dev): default `dependencies: 108`, `--include-dev` `149`; online default `82 findings {3,33,34,12}`, `--include-dev` `85 {3,34,36,12}` — same file, same tree, two different counts, and before this fix no field to explain either.

### Added

- `validate_report.py --root <directory>`: re-reads every `agent-confirmed` code excerpt against `source:locator`.
- `origin: agent-confirmed` in `references/finding-schema.md` §3.2.1, with the rule that separates the fact (the quoted line) from the conclusion drawn from it (still `inferred`), and a worked example.
- `assessment_report.py` counts `agent-confirmed` separately in `summary.provenance` and `summary.unique_agent_confirmed`, names it in the headline, and states in the developer report that those items were read at the cited line, not produced by a scanner.
- `deps_audit.py`: `scan.limits.include_dev`, `include_examples`, `include_tests`, `since` and `online`, plus `coverage.dependencies_dev_excluded`, and a row in the Markdown coverage table, so two reports of the same tree can be compared by the fields that decide what was counted.

### Behaviour worth knowing

- A `1.2` report is unchanged: two origin values, counts over `script` only. `agent-confirmed` requires `1.3`, and the validator says so instead of silently accepting the value.
- `summary.counts` now covers the observed findings — `script` plus `agent-confirmed` — and still excludes `inferred`. The rule is "observation counts, reasoning does not", not "only a tool can be right".
- A conclusion read into the code stays `inferred`: "this route is unauthenticated because the middleware is disabled" is not `agent-confirmed` until the disabled line is quoted next to it.
- **Compare reports by their `limits`, not by their totals.** Two dependency reports of the same project are comparable only when `include_dev`, `include_examples`, `include_tests`, `since` and `online` agree. The default drops dev scope and applies no advisory window; a run that changes either says so in `scan.limits`, and the number it removed is in `coverage` and `not_evaluated`.

## [3.4.0] — 2026-11-19

Measured on `supabase/supabase` at `81d5e23` (18,322 tracked files), a repository with no application of its own: every finding below was a false positive that a buyer would have had to debunk by hand. OWASP crAPI was re-run to prove the suppression did not hide real findings.

### Fixed

- **Documentation, examples and tests were scanned as deployed code.** The four code scanners read `apps/docs/**/*.mdx`, `apps/www/_blog/**`, `examples/**` and `e2e/**`, then declared in `not_evaluated` that they had skipped test and example files. `secrets_scan.py` reported 39 findings and 32 of them were under documentation, example or test paths (the two `critical` private keys were a JSX `placeholder="-----BEGIN PRIVATE KEY-----"` and a `.d.ts` doc comment); `data_exposure.py` reported 32 findings and 23 were `packages/pg-meta/test/db/*.sql` and `examples/**`; `deps_audit.py` inventoried 47 example manifests. Documentation, example and test scope is now skipped by default in all four scanners, each one declares how many files or manifests it left out, and `--include-examples` / `--include-tests` restore it. `secrets_scan.py` and the two Supabase scanners report a file read through those flags at `low`; `deps_audit.py` keeps the advisory severity, because that number is the vendor's, and names the scope in the finding. On this corpus: secrets 39 → 1, surface 85 → 82, data 32 → 9, deps 78 → 31 manifests.
- **1,346 dependencies "without a resolved version" in a pnpm workspace that had a lockfile.** `apps/`, `packages/`, `blocks/` and `e2e/` declare 832 ranges that the single root `pnpm-lock.yaml` resolves in its `importers:` section, which `parse_pnpm_lock` ignored. The importer block is now parsed, and a `package.json` range is resolved by the nearest ancestor lockfile before it can be called unpinned: 1,346 → 0, with 812 recorded in `dependencies_resolved_by_workspace_lock`. The 513 ranges that really have no lockfile are the `examples/` tree, and they are reported in one line instead of one per directory. With `--online`, the same corpus went from 233 findings (`16 critical, 114 high, 93 medium, 10 low`) to 44 (`0, 11, 26, 7`); every one of the 16 criticals was `pillow` or `torch` in `examples/ai/*/poetry.lock`.
- **A quoted SQL identifier was parsed as the clause keyword.** `CREATE TABLE IF NOT EXISTS "public"."profiles"` was tracked as a table named `if`, and `CREATE TABLE IF NOT EXISTS app."chats_%1$s"` as a table named `app`, because the identifier group rejected the quote and the optional `IF NOT EXISTS` backtracked. Every SQL regex in `data_exposure.py` now shares one grammar that accepts quoted and qualified names; `normalize_table` strips the quotes per part. On this corpus `tables_created` 85 → 28, `tables_without_rls` 26 → 0. A name built at migration time (`%1$s`, `${…}`) is not counted and is declared in `dynamic_table_names`.
- **A table in a Supabase-managed schema was reported as missing row level security.** `supabase_functions.hooks` and `supabase_functions.migrations` were `high` findings with a SQL recommendation that would have broken the stack. PostgREST does not expose `auth`, `storage`, `supabase_functions`, `vault`, `realtime` and their neighbours, so those tables are counted and named in `internal_schema_tables` but never reported.
- **A PEM header with no body was a critical private key.** A private-key finding now requires a plausible base64 body: 64 characters on the marker line or a body line of at least 16 base64 characters. `-----BEGIN PRIVATE KEY-----` in a form placeholder and `...` in a doc comment are no longer keys, at any severity.
- **Supabase public keys were leaks and its demo key was severe.** `sb_publishable_…` is public by design and is counted with the `anon` keys (12 on this corpus); `sb_secret_…` was not recognized at all and is now one `high` rule; a masked sample (`sb_secret_8I4Se••••`) does not match. A JWT whose payload carries `iss: supabase-demo` is the key published in the Supabase documentation — it only works against a local stack with the default demo secret — and is reported `low` instead of `critical`.
- **Placeholders and identifiers matched the generic secret rule.** `env(SECRET_VALUE)`, `[password]` and `{placeholder}` are placeholders; `password: 'password_invalid'` is an error code, not a password. Both classes are rejected before the entropy test, and a value starting with `sb_publishable_` or `sb_secret_` is left to its own rule so one credential is never reported twice.
- **Sixty-seven identical lines for one gap.** A `package.json` without a covering lockfile produced one `not_evaluated` line per directory. It is now one line naming the number of ranges, the number of directories and the closest ones to the root — and it says "no lockfile covers", because a workspace lockfile in an ancestor directory does cover it.

### Added

- `--include-examples` and `--include-tests` in `secrets_scan.py`, `deps_audit.py`, `app_surface.py` and `data_exposure.py`; the flags are off by default and the run declares what it skipped.
- Coverage counters for the buyer summary: `files_skipped_examples`, `files_skipped_tests`, `manifests_skipped_examples`, `manifests_skipped_tests`, `dependencies_resolved_by_workspace_lock`, `dynamic_table_names`, `internal_schema_tables`. `assessment_report.py` prints the excluded scope next to the coverage it did perform.

### Behaviour worth knowing

- **A skipped scope is declared, not hidden.** Every suppressed finding becomes a count in `not_evaluated`, so the report still says that the repository contains example and test code that was not read, and how to read it.
- **What was deliberately not changed.** `app_surface.py` still reports one raw-HTML finding per file (43 here) and one open-CORS finding per file (24); they are real patterns in real files and the volume is a property of a monorepo, not a parsing defect. A Supabase policy granted to `anon` whose condition is `true` stays `high`.
- The `secrets_scan.py` exclusion of ignored files is unchanged: an ignored `.env` is still reported by mode and tracking status, never opened. The pilot key in `apps/studio/.env` is committed, so it is still reported — at `low`, because it is the documented demo key.

## [3.3.0] — 2026-11-19

### Fixed

- **One advisory was reported twice.** OSV publishes the same vulnerability as a GitHub advisory and as a PYSEC record. `deps_audit.py` deduplicated by OSV id, so one CVE became two findings with the same title and, worse, two different recommendations: `CVE-2026-28277 in langgraph 1.0.2` appeared once as `high` with no fixed version and once as `medium` fixed in `1.0.10`. Records are now merged by CVE (by OSV id when the record carries no CVE): the highest CVSS wins, the highest **stable** fixed version wins (`1.0.10` over `1.0.10rc1`, never string order), KEV and EPSS survive the merge, and every advisory id stays auditable in `observations.advisory_ids`. The cited advisory is the first of those ids, so a merged finding never points at a record it dropped while quoting the other one. On OWASP crAPI this removed 333 duplicate rows: 1022 findings became 324, with 322 distinct advisories and zero repeated titles.
- **The list was capped, the counts were not — and nothing said so.** With the default limit of 200, crAPI produced 202 findings and counts `18/59/124/1`, and the report presented those as the totals for 450 vulnerable entries. Every finding is now built before the list is shortened: `summary.counts` covers everything the scan found, `summary.listing` declares `total`, `shown` and `truncated`, and the Markdown report, the developer summary and `not_observed` all repeat the two numbers. The same run now reports 324 findings with counts `22/137/135/30` whether the list shows 200 rows or 324.
- **A placeholder reached a copy-paste command.** When the advisory named no fixed version, the recommendation still emitted `python3 -m pip install "langchain-core>=<fixed version>"` and the target `pkg@fixed` — 642 of the 1022 findings in the crAPI run. A finding without a fixed version is now `investigate`, with no `command` key and a target that carries no version; a `patch` finding always names a concrete version. The Docker finding stopped emitting `trivy image … IMAGE_NAME` and names the first image it actually observed.
- **`go.sum` was treated as the build list.** It records every version ever downloaded, so crAPI's Go services produced 655 findings from 9 modules and versions no longer compiled. `go.mod` is now the source of truth (both `require` forms, `// indirect` kept, `go` directive ignored); `go.sum` is read only when no `go.mod` sits beside it, and the report then says that superseded versions were inventoried too. A module replaced by a local path is skipped and named in `not_evaluated`. The same run inventories 22 Go modules and reports 36 Go findings across 5 affected modules.
- **Documentation examples in vendored code were reported as leaks.** Four high-confidence `database-uri-with-password` findings on crAPI came from comments in `lib/pq` and `mongo-driver`: `postgres://pqgotest:password@localhost/…`, `mongodb://foo:bar@localhost:27017`. The rule now judges the decoded credential pair instead of the whole URI: a placeholder-ish password together with a demo user (`user`, `foo`, `bob`, `pqgotest`) or a local/documentation host is an example. `postgres://admin:password@db.prod.internal/app` and `postgres://app:S3cureR4nd0m@db.internal:5432/app` are still reported, and `postgres://${DB_USER}:${DB_PASS}@localhost/…` is still suppressed by the original placeholder rule. `vendor/` is not skipped: a real secret in vendored code is still a real secret.

### Added

- `summary.listing` — optional, additive: `{total, shown, truncated}`. `validate_report.py` checks that `shown` equals the number of script findings in the file, that `shown <= total`, and that the counts add up to `total`. Reports without `listing` keep the previous rule.
- `observations.advisory_ids` on dependency findings: every OSV record merged into that finding.
- `tests/test_deps_audit_go_mod.py` and `tests/test_deps_audit_merge_listing.py`.

### Changed

- `assessment_report.py` carries the truncation into the developer summary and into the headline ("the list below shows the 200 most severe of 324 findings"), and keeps the `0 resolved dependencies, N declared without a lockfile` line from being printed next to a non-zero dependency count.
- The Markdown coverage row now reads `Dependency entries with an advisory`: it counts dependency+version entries with at least one advisory, not advisories, and not rows.
- `references/appsec-assessment.md` and `docs/technical-guide.md` document the merge, the listing and the Go build list; `references/finding-schema.md` documents `summary.listing`.

### Behaviour worth knowing

- **Fewer findings is the point.** 1022 → 324 on crAPI is not a quieter scanner: it is the same advisories, counted once each, with the commands that would have broken a build removed.
- A pre-release fix never wins the merge over a stable one when both are published; if only a pre-release exists, it is used and named as published.
- Merging cannot lose KEV or EPSS, because both are per CVE; `kev: true` from either record survives.

## [3.2.5] — 2026-11-19

### Fixed

- **A committed `package.json` was invisible to the inventory.** `deps_audit.py` discovered only the file names it could parse, and it could parse the lockfiles — not the manifest. A Node project that commits `package.json` without a lockfile (the common case in repositories that install at build time) produced `dependencies: 0`, queried nothing, and the report read as *nothing to check*. The manifest is now a source of its own: `dependencies`, `optionalDependencies` and `devDependencies` are inventoried as declared ranges, exactly as `composer.json` already was. Ranges a sibling `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` or `pnpm-lock.yaml` already resolved are not counted twice. `workspace:`, `file:`, `link:` and `portal:` values point at packages inside the repository, not at the registry, and are skipped instead of inflating the count.
- **A committed private key printed its own body.** The rule matched only the `-----BEGIN … PRIVATE KEY-----` header, so the cited excerpt carried everything after it: for a key written on one line with escaped newlines, that was the base64 body and the END marker — the secret, copied into the report. The span now covers the block, and a block cut off before its END marker is redacted to the end of the line.

### Changed

- **A key's identity is its body, not its header.** Every RSA key shares the header, so a fingerprint taken from it merged unrelated keys into one finding. The fingerprint now comes from the base64 body, with escapes and whitespace normalized: the same key committed as `\r\n` in one file and as real newlines in another is one finding with every location, and two different keys are two findings. A PEM file whose body sits on the following lines is read forward (bounded) for that identity; the lookahead is never printed.
- Coverage names the ranges that were never resolved: `no lockfile next to package.json: N declared ranges are not installed versions, so no CVE correlation was performed for them`, one line per directory. The developer summary prints `0 resolved dependencies, N declared without a lockfile` where it previously printed nothing at all.
- **Manifests this version cannot read are named, not ignored.** `pyproject.toml`, `Gemfile`, `build.gradle`, `build.gradle.kts`, `setup.py` and `*.csproj` appear in `not_evaluated` with a count. They are not counted as parsed manifests, and a project holding only one of them no longer receives the "No dependency manifest found" finding: the honest statement is that a manifest was found and not read here.

## [3.2.4] — 2026-11-19

### Added

- **`runtime_check.py` — the interpreter becomes a subject.** A real run exposed that the PHP runtime appears in no inventory: `deps_audit.py` skips `require.php`, `FROM php:8.4-fpm` became a generic "Docker image without a layer scan", and OSV carries no Packagist entry for `php`. No manifest scan can report an interpreter advisory, however fresh it is. The script reads what the repository declares (`Dockerfile`, `config.platform.php`, `composer.lock` overrides, `.php-version`, `.tool-versions`, CI matrix), compares the patch level with `php.net`, and answers one CVE with `affected` / `not affected` / `unknown` from the CNA record — the same hour it is published, before NVD or OSV ingest it. `--cve-file` and `--releases-file` keep it usable air-gapped and keep the tests offline.
- **A negative answer is a delivered answer.** A CVE that does not apply is recorded in `summary.checks` with the URL and the retrieval date instead of being omitted, so "we checked and it does not affect you" is auditable.
- `references/vuln-sources.md` §3.6–3.7: the CVE Program record endpoint and the php.net release index, with what each can and cannot support as a claim.

### Changed

- **`deps_audit.py` declares the interpreter gap** in `not_evaluated` instead of implying the manifest scan covers the runtime.
- `php_audit.py` points at `runtime_check.py` in its "runtime version not confirmed" note.
- `assessment_report.py` carries the new tool's coverage, so its "not assessed" lines survive consolidation.

### Behaviour worth knowing

- **A dead series is not "up to date".** `FROM php:5.6.40` compared equal to the last release of its own abandoned branch and read as current. The release index says otherwise — `supported_versions: []` or `museum: true` — and that now produces `legacy/eol-runtime`, severity `high`, one finding per series with every declaration behind it. `php:5.6.30` gets the end-of-life finding and not also a "behind the latest patch" one: on a branch that receives no fixes, patch-lag is noise on top of the real message.
- **A `not affected` verdict is not a statement about the runtime.** On an end-of-life series the CVE reason carries the second half — the series receives no security fixes at all, so the next record may land differently. Two answers, or the first one becomes reassurance.
- A range such as `^8.1` yields `unknown`; only a pinned version can be compared, and the report says which part decided.
- A series declared without a patch level (`php:8.4`) yields a `low` finding asking for the patch level — never "you are behind".
- No CVSS in the record → `medium`, confidence `low`, with the absence stated; the script never invents a score.
- The fixed version is the first thing in the impact text. An excerpt limit must not be what hides the remediation.

## [3.2.3] — 2026-11-19

### Fixed

- **`--since` no longer hides the advisories it filters.** `deps_audit.py --since 30d` kept only advisories published in the window and said nothing, so a delta query read like a clean assessment and could exit `0` with an unpatched critical advisory still installed. The report now declares the window in `not_evaluated` and counts the older advisories it left out; the Markdown shows the same line under *Not assessed*. The filter keeps its purpose — "what is new" — but the output no longer claims more than it checked.

### Added

- **`references/vuln-sources.md` §4.3 — pull, not push.** An agent without memory or a scheduler does not "stay updated": it queries at the moment of the question. The section states that and gives the two-command recipe for "what is new since the last audit" (`--refresh --since 7d`, or `--compare baseline.json today.json`), with the baseline as the source of truth.

### Changed

- **R5 now says memory is not a source.** A CVE or fixed version quoted without a query in the same session has no date and no range, which makes it unverified by construction — the same standard already applied to a stale cache.

## [3.2.2] — 2026-11-19

### Fixed

- **A 200 on a sensitive path is no longer an exposure by itself.** `log_triage.py` declared "Exposed configuration file" as critical with high confidence from the status code alone. On a live scan of a single-page front end that produced nine such findings, all false: `/.env`, `/.git/config` and `phpinfo` each returned the same 644-byte HTML. The access log already carries the response size, so the detector now separates a served file from a catch-all page — several distinct paths returning one body size, or a body the same size as this log's not-found page, is reported as "Sensitive path answered by a catch-all page" (`low`). A path whose body differs from both is still reported, with `medium` confidence and the body declared not inspected, because a status and a size are not a leak. An `Exposed configuration file` finding now also carries `confidence: low` when its body is the size of an ordinary page.
- **A credential-shaped name is no longer a credential.** `php_audit.py` reported any literal assigned to a name containing `token`, `secret` or `pass`. A live legacy tree produced 24 "literal credentials", 22 of them `const TOKEN_SUBTYPE_X = 1;` from PHPExcel. A keyword with two or more segments after it now names a category, not a value, and a value floor applies: at least 8 characters for a token, key or secret, at least 4 for a password, and never a bare number outside a password name. A hard-coded default such as `DEFAULT_PASSWORD = '1234'` is still reported, at `high`.
- **Migration blockers are no longer high-severity findings.** In that same tree, 2,892 of 2,919 "high" findings were `legacy/migration-blocker` — calls to functions removed from PHP. They are migration work, not vulnerabilities: now `low`, listed in a Markdown table of their own instead of one block per occurrence.

### Changed

- **`summary` separates risk from migration.** `php_audit.py` adds `security_counts` (everything except migration blockers) and `migration_work` (occurrences, files and per-construct totals), so the headline quotes security findings without the reader subtracting 2,892 from a total.
- **R9 — Patch before migration** in `SKILL.md`, mirrored in `references/vulnerability-standard.md`: the remediation target for a dependency finding is the `fixed_versions` the scanner reported. A live report told a client to plan a Laravel 11 → 12 migration for an advisory fixed in 11.56.1, while the project ran 11.46.1 — one `composer update` presented as a multi-week project.
- `references/detection-playbook.md` requires a body of its own before a 200 counts as exposure, and lists soft 404 as a false positive with a finding of its own. `references/behavioral-detection.md` follows.

## [3.2.1] — 2026-11-19

### Added

- **Legal pages under `docs/legal/`.** Terms of service, privacy policy and refund policy written to match what the software actually does: no telemetry, no license server, `--online` names OSV.dev as the only egress, zero findings is not a clean bill of health, and the licence file governs licence questions. Every unknown value is a `[[FIELD: ...]]` token recorded in one table, and a page that still holds a token must carry a `-draft` marker.
- **`tests/test_legal_pages.py`.** 11 mechanical checks: every open field is tracked and every tracked field is used, prices and windows match `docs/licensing.md`, Paddle is named merchant of record, the `art. 49` statutory right survives the 14-day policy, no page promises a secure system, and no real email address or tax id is baked in.

### Changed

- `docs/licensing.md` points at `legal/` for the publishable policies and its pre-sale checklist requires the pages published before the first sale.

## [3.2.0] — 2026-11-19

### Added

- **Application-layer scanners.** `scripts/app_surface.py` reads a Next.js App Router project and reports a mutating route with no visible auth check, open CORS, missing security headers, `dangerouslySetInnerHTML` with no sanitizer in the path, and `NEXT_PUBLIC_*` names that should not reach the browser. `scripts/data_exposure.py` reads a Supabase project and reports a table created without row level security, an explicit `disable`, a policy granted to `anon`/`public` whose condition is literally true, and a `service_role` reference inside a `use client` file.
- **Refusal to guess.** Neither script runs when its stack is not recognized. Without Next.js or Supabase, it performs no check, returns verdict `stable` and puts "no check was performed" as the first declared gap, instead of reporting missing configuration that would be normal elsewhere.
- **Developer audience.** `assessment_report.py --audience developer` and `references/plain-language.md` define a report for someone who cannot audit the scanner: the gaps come before the findings, vocabulary is defined on first use, and a zero-finding run never reads as "your app is secure".
- **Closed category taxonomy.** Every finding category comes from a fixed list, enforced by `validate_report.py`, so a scanner or an agent cannot invent a new category to describe something it did not observe.
- **Reproducible package.** `scripts/package_build.py` builds `dist/gaara-<version>.tar.gz` plus its `.sha256`. Entries are sorted and the timestamp and owner are fixed, so two builds of one commit are byte-identical — the property that makes the digest recorded by `license_sign.py issue --package` worth anything. A `MANIFEST.sha256` inside the archive lists every shipped file. The builder refuses a dirty checkout, a missing or malformed public key, and any file that looks like a secret; `tests/`, `docs/` and `assets/config.json` never ship.
- **Offline license verification.** `scripts/license_check.py` and `scripts/ed25519.py` verify a signed license with the standard library only: no network, no license server, no third-party package. A changed field breaks the signature, an expired update window is a warning (the license still covers the delivered version), and a failed signature labels every field as a claim instead of printing it as fact. `scripts/license_sign.py` issues licenses; `keygen` refuses to write the private key inside the repository. `assets/license-public-key.txt` ships in the package, so a buyer can verify a license without a network or a key of their own.
- **Twin corpus.** `tests/corpus/next-app-vulnerable` and `next-app-clean` are the same Next.js + Supabase app in two states, scanned by all four application-layer tools, with an aggregated developer report. `tests/corpus/README.md` explains the pair.

### Changed

- `secrets_scan.py` matches credentials in tracked files and skips what git would not publish; public-by-design values (Supabase `anon`, Firebase web keys, `NEXT_PUBLIC_*`) are ignored and the count of ignored keys is declared.
- The developer report prints a fix command as a fenced block instead of an escaped one-liner: a command the reader cannot copy is not a fix.
- `SKILL.md` gains a profile table (`app`, `host`, `php`) stating which scripts run and which are declared `not_evaluated` for each.

### Fixed

- `secrets_scan.py` cited a finding by file name alone, so two files with the same name were indistinguishable. `source` and `locations` now carry the full relative path.
- The developer report counted the same line once per scanner that described it, so a `service_role` key reached from a browser component was "8 things to look at" and appeared twice with the same severity — once expanded as urgent, once in the table. Claims are now grouped by `file:line`: the place is counted once, both claims are named under "The same line was also reported as", and the headline reads "7 places, 5 urgent (8 findings, 7 places)".
- The developer headline counted urgent findings without relation to what the report rendered: it said "6 urgent" while expanding three and listing the other two in a table with no urgency marker. The count now comes from the rendered places, and the table states how many urgent rows it holds.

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
