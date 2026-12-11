# Verification

Evidence for the current release. Documentation-only changes do not alter the test count; rerun the commands below on the commit you are reviewing.

This page describes **3.18.0**. The 3.17.0, 3.16.0, 3.15.0, 3.14.0, 3.13.0, 3.12.0 and 3.11.0 release evidence is in their tags and changelog; the 3.10.0 and 3.9.0 evidence is preserved in `docs/baseline/3.10.0/` and `docs/baseline/3.9.0/` and is not rewritten.

## Current suite

- **Date:** 2026-12-11
- **Gaara:** 3.18.0
- **Code commit:** `c55ae2b`, merged as `7b0b78e` (`Merge pull request #11`); CI ran on the PR head
- **Local Python:** 3.12.3
- **Command:** `python -m pytest -q`
- **Result:** `569 passed, 37 subtests passed`, exit code `0`
- **Collection:** `python -m pytest --collect-only -q` → `569 tests collected`

Reproduce:

```bash
git clone https://github.com/matheFontenele/gaara-skill.git
cd gaara-skill
python3 -m venv .venv
. .venv/bin/activate
python -m pip install pytest
python -m pytest -q
```

On Python 3.10, also install the TOML backport before running the suite:

```bash
python -m pip install tomli
```

## GitHub Actions

- **3.18.0 run:** [48803679547](https://github.com/matheFontenele/gaara-skill/actions/runs/48803679547) (PR #11, head `c55ae2b`); [48803638577](https://github.com/matheFontenele/gaara-skill/actions/runs/48803638577) is the same tree on the branch push
- **3.18.0 commit:** `c55ae2b`, merged as `7b0b78e`
- **Result:** green
- **Jobs:** `test (3.10)` and `test (3.12)`
- **3.17.0 run:** [48800118822](https://github.com/matheFontenele/gaara-skill/actions/runs/48800118822) (PR #10, head `fc1a4e0`); [48800051677](https://github.com/matheFontenele/gaara-skill/actions/runs/48800051677) is the same tree on the branch push
- **3.17.0 commit:** `fc1a4e0`, merged as `ef35bec`
- **Result:** green
- **Jobs:** `test (3.10)` and `test (3.12)`
- **3.16.0 run:** [48793935151](https://github.com/matheFontenele/gaara-skill/actions/runs/48793935151) (PR #9, head `9499695`); [48793832293](https://github.com/matheFontenele/gaara-skill/actions/runs/48793832293) is the same tree on the branch push
- **3.16.0 commit:** `9499695`, merged as `8f6d544`
- **Result:** green
- **Jobs:** `test (3.10)` and `test (3.12)`
- **3.15.0 run:** [48564322730](https://github.com/matheFontenele/gaara-skill/actions/runs/48564322730) (PR #8), commit `e48e938`, also green on both
- **3.14.0 run:** [47896296742](https://github.com/matheFontenele/gaara-skill/actions/runs/47896296742) (PR #7), commit `adc3f06`, also green on both
- **3.13.0 run:** [46642790775](https://github.com/matheFontenele/gaara-skill/actions/runs/46642790775) (PR #6), commit `f5bc04a`, also green on both
- **3.12.0 run:** [46505001931](https://github.com/matheFontenele/gaara-skill/actions/runs/46505001931) (PR #5), commit `3441c70`, also green on both
- **3.11.0 run:** [46500447082](https://github.com/matheFontenele/gaara-skill/actions/runs/46500447082) (PR #4), commit `5433094`, also green on both
- **3.10.0 run:** [46494473514](https://github.com/matheFontenele/gaara-skill/actions/runs/46494473514) (PR #3), commit `4477339`, also green on both

The released 3.9.0 run is [46487948766](https://github.com/matheFontenele/gaara-skill/actions/runs/46487948766) on `d52d2ff`, also green on 3.10 and 3.12. The workflow installs `tomli` only on Python 3.10 and does not start Docker. The `tests/sandbox/Dockerfile` is an optional manual harness, not part of the automated suite.

## Precision gate

`scripts/precision_gate.py` runs `php_audit.py` against two pinned public trees and fails on drift. DVWA is the sensitivity side (the deliberately vulnerable lab must keep producing its real flows); Firefly III is the precision side (a large application must not gain injection/RCE findings or new high/medium noise).

```bash
python3 scripts/precision_gate.py \
  --dvwa /tmp/gaara-baseline/DVWA \
  --firefly /tmp/firefly-public-check
```

Result on 2026-11-30:

```
DVWA (sensitivity): total 31 (5 critical, 12 high, 14 medium, 0 low); expected 31 (5/12/14)
Firefly III (precision): total 1 (0 critical, 0 high, 0 medium, 1 low); expected 1 (0/0/0)

PASS: sensitivity and precision match the pinned expectations.
```

The gate needs the two clones, so it is not part of `pytest`. Its comparison logic and CLI are covered by `tests/test_precision_gate.py` (9 tests) with a stub auditor, so the gate itself cannot silently rot.

## Reproducible comparison (3.11.0)

`scripts/report_compare.py` compares two saved JSON reports by stable identity — category, normalized title, evidence source basename, locator and a digest of the normalized excerpt — so `F-xxx` IDs and absolute clone paths do not split the same finding. It prints `added`, `removed`, `reclassified`, `persistent`, the severity/category counts and both scan IDs and target commits, and it states that a reduced count is not thereby an improvement.

```bash
python3 scripts/report_compare.py \
  docs/baseline/3.9.0/dvwa-full.json \
  docs/baseline/3.10.0/dvwa-full.json --format md
```

The stored reports explain the 34 → 31 change directly: **0 added, 3 removed, 0 reclassified, 31 persistent**. The three removed are `dvwaPage.inc.php:line 685` (`MYSQL_PASS`) and the `userid:2` token in `token_library_high.php:line 37` and `token_library_impossible.php:line 40`. That is the exact identity of the three highs, not an inference from the totals. `tests/test_report_compare.py` pins the real baselines in addition to synthetic added/removed/reclassified/persistent cases.

## Compose credentials (3.11.0)

`secrets_scan.py` reads the `environment:` block of Compose files and classifies credential-named entries without printing the value. Known lab defaults are `low` `default_credential`; other literals are `medium` `generic_credential`; user names, database names, hosts, interpolation and placeholders are ignored. On DVWA (`502ac150`):

| Severity | Title | Locator | `credential_type` |
|---|---|---|---|
| `low` | Default credential in a Compose file: `MYSQL_ROOT_PASSWORD` | `compose.yml:line 31` | `default_credential` |
| `low` | Default credential in a Compose file: `MYSQL_PASSWORD` | `compose.yml:line 34` | `default_credential` |

The report validates (`valid: true`, no errors or warnings). Before 3.11.0 the same tree returned zero from `secrets_scan.py`; both results remain compatible because the tool never claimed to find every literal password, but the zero is no longer reported without that context. A default credential is `low` because of the isolated-lab context, not because the value is safe.

## Result classification (3.12.0)

Schema `1.4` adds `finding_type`, `validation_status`, `exploitability` and `environment_scope`. `scripts/finding_classify.py` derives them from the finding already built, and every producer applies it through `mark_origin`; `deps_audit.py` applies the same function in its own assembly. Severity, category and counts are unchanged.

Measured on the pinned targets:

- **DVWA `502ac150`:** all **31** PHP findings are `potential_vulnerability` / `evidence_backed` / `repository`. The five RCE flows and twelve injection/upload flows are taint paths whose exploitability was not demonstrated; the fourteen md5 weak-hash findings are potential, not credentials. No finding is described as a demonstrated exploit.
- **Firefly III `cb8f968`:** the single HIBP `sha1` finding is `informational`; there is no `vulnerability_finding`.
- **Dependencies:** an unresolved inventory entry is `coverage_gap`/`unvalidated`; a matched advisory is `vulnerability_finding` in `repository` scope.
- **Compose credentials:** the two DVWA lab defaults are `default_credential`; a literal non-default value would be `credential_finding`.

The validator now rejects inconsistent combinations: `potential_vulnerability` with `confirmed`, `coverage_gap` with `patch`, `intentional_vulnerability` without `scan.context: "intentional-lab"`, `demonstrated` without `confirmed`, an inferred `vulnerability_finding`, and a `verified` runtime without an observed version. Older `1.0`–`1.3` reports remain valid and are not required to carry the new fields.

Evidence: `tests/test_finding_classify.py` (14 tests) and `tests/test_validate_report.py::ClassificationTests` (14 tests).

## Runtime provenance (3.12.0)

`runtime_check.py` now emits `summary.runtime` with `declared_runtime`, `composer_platform_runtime`, `image_runtime`, `observed_runtime` and `runtime_verification_status`, and accepts `--observed-php VERSION`. The flag is operator-supplied text; the tool does not run `php -v` and does not resolve an image tag.

| Input | Status | What is recorded |
|---|---|---|
| `composer.json` `require.php` only | `unverified` | constraint in `declared_runtime` |
| `config.platform.php` | `unverified` | separate `composer_platform_runtime` entry |
| `FROM php:8-apache` | `unverified` | image version `8`, `pinned_by: tag` |
| `FROM php:8.3.14@sha256:…` | `unverified` | `digest`, `pinned_by: digest` |
| `--observed-php 8.3.14` + `php:8.3` | `verified` | observed version, provenance `operator-supplied` |
| `--observed-php 7.4.33` + `php:8.2` | `unverified` | note naming the mismatch |
| no declaration, image or observation | `not_running` | the absence is explicit |

`verified` means *consistent with the declaration*, not *host-confirmed by the tool*. A digest proves identity, not a PHP version. Evidence: `tests/test_runtime_check.py` tests 30–38.

## PHP precision and impact wording

The reviewer's two false-positive classes are now fixed in code, not only triaged:

| Target | 3.9.0 | 3.10.0 | Removed |
|---|---|---|---|
| DVWA `502ac150` | 34 = 5/15/14 | 31 = 5/12/14 | `dvwaPage.inc.php:685` (display label), `token_library_high.php:37` and `token_library_impossible.php:40` (`userid:2` test token) |
| Firefly III `cb8f968` | 6 = 5 high + 1 medium | 1 low | the five `.env`/`.env.testing`/`.ci` placeholders; the `sha1` HIBP lookup is kept as `low` |

The three DVWA removals are all `posture/secrets`; the 5 critical and 12 high real flows are unchanged. The Firefly `sha1` is not suppressed: `PwndVerifierV2.php:45` is correct for the HIBP k-anonymity protocol, and the remaining risk is the two `Log::debug` lines. The finding now says that, at `low`, instead of calling the hash a storage weakness.

The RCE impact is conditional. A direct or taint finding now says that *if the flow is reachable by an attacker and not otherwise constrained* it can lead to code or command execution, and records that reachability and authentication were not verified. A sink is not an execution.

Regression tests: `tests/test_php_audit.py` covers display labels, `.env` placeholders, the HIBP context and the conditional impact; `tests/test_php_audit_taint.py` covers `ctype_digit`, `filter_var(... FILTER_VALIDATE_INT)`, `SCRIPT_NAME` as a non-source and the taint impact wording.

## Runtime classification

`runtime_check.py` no longer presents an unpinned PHP series as a possible vulnerable install. In `runtime_version_unverified`:

- severity `low`, confidence `medium`;
- title `PHP runtime version is unverified: the {series} series is declared without a patch level`;
- impact states that a CVE may or may not apply and that this does **not** assert an affected version is installed;
- action `investigate`, command `php -v && php-fpm -i | grep -i 'PHP Version'`, no approval;
- observations carry `classification: runtime_version_unverified` and `runtime_verified: false`;
- `config.platform.php` is documented as a Composer resolution hint, not proof of the executed runtime.

Evidence: `tests/test_runtime_check.py` tests 28–29, and a runtime report with the new finding validates through `validate_report.py` (`valid: true`, no errors or warnings).

## Optional Docker layer scan

`deps_audit.py --trivy [PATH]` runs the external Trivy binary per image and turns HIGH/CRITICAL package results into `supply-chain/image-vulnerability`. Images that were scanned no longer produce the generic “without a layer scan” finding. The binary is not bundled and is never invoked without the flag; a missing binary, a timeout or malformed JSON is declared in `coverage.not_evaluated` and does not abort the audit.

Tests in `tests/test_deps_audit.py` use a stub executable (no network): one HIGH finding, an empty result, and a missing binary. The flag may pull the image into the local Docker cache, which is why it is opt-in.

## npm workspace regression

`deps_audit.py` reported every range declared in an npm workspace member as unpinned, because only pnpm importers were resolved. The regression is covered by three tests in `tests/test_deps_audit_npm.py` (resolved member, member missing from the lock, workspace directory outside the declared globs).

The same target, before and after (`firefly-iii` at `cb8f968da72ac11d177986ca8d7028b66fcb209e`, offline inventory):

| Coverage | Before | After |
|---|---|---|
| `dependencies` (entries) | 229 | 229 |
| `dependencies_unique` | not reported | 211 |
| `dependencies_unpinned` | 33 | 0 |
| `dependencies_resolved_by_workspace_lock` | 0 | 33 |
| verdict | attention (1 medium) | stable (0 findings) |

## Taint analysis

`php_audit.py` follows request data from an assignment to a sink inside the same file. The 13 original cases plus the new guard/source regressions in `tests/test_php_audit_taint.py` cover the positive flows (SQL through interpolation, command through concatenation, a second hop, include) and the negative ones (`(int)`, `intval`, `escapeshellarg`, `mysqli_real_escape_string`, single quotes, reassignment, numeric guards, a prepared statement, `SCRIPT_NAME`).

Measured on two public repositories, read-only (3.9.0 measurement; the 3.10.0 precision fixes do not change these flows):

| Target | Findings before | Findings after the taint pass | New in `code/injection` or `code/rce` |
|---|---|---|---|
| DVWA `502ac150` (169 files) | 19 | 34 | 15, each read and confirmed |
| Firefly III `cb8f968` (1,749 files) | 6 | 6 | 0 |

`tests/corpus/php-vulnerable` keeps the same counts (`4/11/5/12`), so the pass adds no duplicate for a superglobal already inside the sink. The per-file verdicts and the vulnerable/fixed pairs are in `docs/taint-analysis.md`.

## Test arithmetic

The `525` in the 3.7.2 changelog was the count for that release. Version 3.8.0 removed the commercial-licensing and legal-page surface, and with it:

- `tests/test_license_check.py`;
- `tests/test_legal_pages.py`;
- the license-specific cases in `tests/test_package_build.py`.

That accounts for the 46-test difference (479). The npm workspace fix adds 3 and the taint pass adds 13, for 495 in 3.9.0. The 3.10.0 changes add 23 more:

| Change | Tests |
|---|---:|
| runtime `runtime_version_unverified` | 2 |
| optional Trivy scan | 3 |
| credential false positives + conditional RCE | 5 |
| taint guards, `SCRIPT_NAME` and impact wording | 4 |
| precision gate | 9 |
| **Total** | **518** |

3.11.0 adds 9 more: five in `tests/test_report_compare.py` and four in `tests/test_secrets_scan.py` (three Compose cases and the quoted-value dedup), for **527**. 3.12.0 adds 37: 14 in `tests/test_finding_classify.py`, 9 runtime-provenance tests and 14 schema-1.4 validator tests, for **564**. 3.15.0 adds 5 in `tests/test_deps_audit.py` for the stack view, for **569**. 3.16.0 changes documentation and routing only, for **569**. 3.17.0 changes the finding format only, for **569**. 3.18.0 fixes the report/finding contract only, for **569**.

## Post-integration audit (3.9.0, historical)

The 3.9.0 release was audited from a clean clone of `main` at `d52d2ff`, not from a development tree. The reports, the commands and the caveats are in `docs/baseline/3.9.0/`.

| Target | Run | Result |
|---|---|---|
| DVWA `502ac150` | `php_audit.py` | 34 = 5 / 15 / 14 / 0; 169 PHP + 2 config, 12,965 lines |
| DVWA `502ac150` | `deps_audit.py --online` | 6 dependencies, 0 advisories |
| Firefly III `cb8f968` | `deps_audit.py` offline | 229 entries / 211 unique, unpinned 0, workspace 33 |
| Firefly III `cb8f968` | `deps_audit.py --online --refresh` | 229 queried, 0 advisories, OSV and KEV retrieved 2026-11-30 |
| Firefly III `cb8f968` | `php_audit.py` | 6 = 5 high + 1 medium, 0 in `code/injection` or `code/rce` |

All seven JSON reports validate with no errors or warnings. The six Firefly findings and the limits of the claim are stated in `docs/baseline/3.9.0/README.md`.

## Post-integration audit (3.10.0)

The release was audited from a clean clone of `main` at `7f27362`, not from a development tree. The reports, the commands and the caveats are in `docs/baseline/3.10.0/`.

| Target | Run | Result |
|---|---|---|
| DVWA `502ac150` | `php_audit.py` | **31 = 5 / 12 / 14 / 0**; the three removed are label/test-token false positives |
| DVWA `502ac150` | `deps_audit.py --online` | 6 entries / 6 unique, 0 advisories |
| Firefly III `cb8f968` | `deps_audit.py --online --refresh` | 229 entries / 211 unique, unpinned 0, workspace 33, **0 advisories**; OSV and KEV retrieved 2026-11-30 |
| Firefly III `cb8f968` | `php_audit.py` | **1 low**, 0 high/medium, **0** in `code/injection` or `code/rce` |
| Firefly III `cb8f968` | `runtime_check.py` | **1 low** `cve/patch-state`, `runtime_version_unverified` (8.5) |
| DVWA + Firefly | `precision_gate.py` | **PASS** (sensitivity and precision) |
| All six JSON reports | `validate_report.py` | `valid: true`, no errors or warnings |

The three removed DVWA findings are `dvwaPage.inc.php:685` and the `userid:2` token in `token_library_high.php:37` and `token_library_impossible.php:40`. The 5 critical and 12 high real flows are unchanged. `docs/baseline/3.10.0/` keeps the reports and the gate output.

## Post-integration measurement (3.11.0)

3.11.0 changes `secrets_scan.py` and adds `report_compare.py`; it does not change `php_audit.py`, so the DVWA and Firefly III PHP counts in the 3.10.0 audit stand and the precision gate still passes (31 on DVWA, 1 low on Firefly). The new measurements, read-only on 2026-11-30:

| Target | Run | Result |
|---|---|---|
| DVWA `502ac150` | `secrets_scan.py` | **2 low** `default_credential` (`compose.yml:31`, `compose.yml:34`); 0 provider secrets |
| Firefly III `cb8f968` | `secrets_scan.py` | **0 findings** from the new Compose rule |
| Stored 3.9.0 → 3.10.0 DVWA | `report_compare.py` | **0 added, 3 removed, 0 reclassified, 31 persistent** |
| Both secrets JSON reports | `validate_report.py` | `valid: true`, no errors or warnings |

No network was used. A clean-clone audit of the 3.11.0 tag, if needed, belongs in `docs/baseline/3.11.0/`; these are the deltas this release introduces, measured on the same pinned commits as the 3.10.0 audit.

## Post-integration measurement (3.12.0)

Read-only on the pinned commits, 2026-11-30. `php_audit.py` does not change severity or counts; the new fields describe the same findings.

| Target | Run | Result |
|---|---|---|
| DVWA `502ac150` | `php_audit.py` | **31**, all `potential_vulnerability`/`evidence_backed` (5 critical / 12 high / 14 medium) |
| Firefly III `cb8f968` | `php_audit.py` | **1** `informational` (the HIBP `sha1` lookup) |
| DVWA `502ac150` | `deps_audit.py` | **1** `coverage_gap`/`unvalidated`; 0 advisories |
| Firefly III `cb8f968` | `deps_audit.py` | **0** findings |
| DVWA `502ac150` | `secrets_scan.py` | **2** `default_credential` |
| Firefly III `cb8f968` | `secrets_scan.py` | **0** findings |
| Firefly III `cb8f968` | `runtime_check.py --releases-file` | **1** `coverage_gap` (`cve/patch-state`); `summary.runtime`: declared `>=8.5`, platform `8.5`, no image, status `unverified` |
| All seven JSON reports | `validate_report.py` | `valid: true`, no errors or warnings |
| DVWA + Firefly | `precision_gate.py` | **PASS** (31 and 1, unchanged) |

The runtime report also demonstrably keeps the 7.4.33 host out of the project's claim: no host runtime was observed, and the manifest/platform entries remain `declared`/`composer_platform`, not `observed`.

## What this does not prove

The suite proves the behavior covered by the tests and fixtures. It does not prove that every supported harness enforces its approval prompt, that a host is secure, or that a dependency inventory is complete. Those limits are declared in the README and in each report's `not_evaluated`/`unknown` fields.

A pattern finding is not an execution. `docs/triage-notes.md` records the cases where the code or the reports were read to decide between "fixed in the tool", "placeholder", "default credential with context", "latent and configuration-dependent", "flow confirmed, exploit not demonstrated" and "observability gap".

Not covered in this version:

- **JavaScript/Vue.** `php_audit.py` audits PHP. Firefly III's `resources/assets/v3` is not statically analysed.
- **Port and proxy exposure.** A bind address in a compose file is not proof of reachability. Verifying it requires `ss -ltnp`, the container port mapping and the reverse-proxy/tunnel rules on the host.
- **Docker layers without Trivy.** The optional `--trivy` path needs the external binary. Without it, image layers remain declared *not assessed*. Trivy reports what its database knows; a clean scan is not proof that the image is free of vulnerabilities.
- **Production.** The lockfile or image may differ from what runs; no host, log or runtime was accessed.
- **A `potential_vulnerability` is not a safe finding.** It says the exploit was not demonstrated, not that the path is unreachable. `finding_type` is derived from the category and observations the producer supplied; the validator checks consistency, not ground truth.
- **`summary.runtime` is not a host probe.** `verified` means the operator-supplied version is consistent with a declaration; the tool never runs `php -v` and a digest does not reveal a PHP version.
