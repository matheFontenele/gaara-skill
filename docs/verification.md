# Verification

Evidence for the current release. Documentation-only changes do not alter the test count; rerun the commands below on the commit you are reviewing.

This page describes **3.10.0**. The released 3.9.0 evidence is preserved in `docs/baseline/3.9.0/` and is not rewritten.

## Current suite

- **Date:** 2026-11-30
- **Gaara:** 3.10.0
- **Code commit:** `7f27362` (`Merge pull request #3`), which contains `4477339` (runtime, PHP precision, Trivy, precision gate); the release commit adds only the changelog header and this baseline
- **Local Python:** 3.12.3
- **Command:** `python -m pytest -q`
- **Result:** `518 passed, 37 subtests passed`, exit code `0`
- **Collection:** `python -m pytest --collect-only -q` → `518 tests collected`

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

- **3.10.0 run:** [46494473514](https://github.com/matheFontenele/gaara-skill/actions/runs/46494473514) (PR #3)
- **3.10.0 commit:** `4477339`
- **Result:** green
- **Jobs:** `test (3.10)` and `test (3.12)`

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

## Why 518 and not 525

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

## What this does not prove

The suite proves the behavior covered by the tests and fixtures. It does not prove that every supported harness enforces its approval prompt, that a host is secure, or that a dependency inventory is complete. Those limits are declared in the README and in each report's `not_evaluated`/`unknown` fields.

A pattern finding is not an execution. `docs/triage-notes.md` records five cases where the code was read to decide between "fixed in the tool", "placeholder", "latent and configuration-dependent", "flow confirmed, exploit not demonstrated" and "observability gap".

Not covered in this version:

- **JavaScript/Vue.** `php_audit.py` audits PHP. Firefly III's `resources/assets/v3` is not statically analysed.
- **Port and proxy exposure.** A bind address in a compose file is not proof of reachability. Verifying it requires `ss -ltnp`, the container port mapping and the reverse-proxy/tunnel rules on the host.
- **Docker layers without Trivy.** The optional `--trivy` path needs the external binary. Without it, image layers remain declared *not assessed*. Trivy reports what its database knows; a clean scan is not proof that the image is free of vulnerabilities.
- **Production.** The lockfile or image may differ from what runs; no host, log or runtime was accessed.
