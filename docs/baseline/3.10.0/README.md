# Post-integration audit — Gaara 3.10.0

Reports produced by the merged `main` at `7f27362` (`Merge pull request #3`), cloned to `/tmp/gaara-final-310` and run from that clone. This is the evidence for the release, not a re-run in a development tree.

## Targets

| Repository | Commit | Date |
|---|---|---|
| `digininja/DVWA` | `502ac150ce37c20ca6e04cab7c5ca959f315f2d0` | 2026-11-17 |
| `firefly-iii/firefly-iii` | `cb8f968da72ac11d177986ca8d7028b66fcb209e` | 2026-11-28 |

## Commands

```bash
git clone https://github.com/matheFontenele/gaara-skill.git /tmp/gaara-final-310
cd /tmp/gaara-final-310 && git checkout 7f27362
python3 -m venv .venv && . .venv/bin/activate && pip install pytest
python -m pytest -q

D=/tmp/gaara-baseline/DVWA          # DVWA at 502ac150
F=/tmp/firefly-public-check        # Firefly III at cb8f968
O=/tmp/gaara-310-audit

python3 scripts/php_audit.py "$D" --format json --host dvwa-310 \
  --now 2026-11-30T12:00:00Z --scan-id gaara-20261130-3100 --output "$O/dvwa-full.json"
python3 scripts/php_audit.py "$D" --format md --host dvwa-310 \
  --now 2026-11-30T12:00:00Z --scan-id gaara-20261130-3100 --output "$O/dvwa-full.md"
python3 scripts/php_audit.py "$D/vulnerabilities/upload/source/low.php" --format json \
  --host dvwa-310 --now 2026-11-30T12:00:00Z --scan-id gaara-20261130-3101 \
  --output "$O/dvwa-upload.json"
python3 scripts/deps_audit.py "$D/vulnerabilities/api" --online --format json \
  --output "$O/dvwa-deps.json"

python3 scripts/deps_audit.py "$F" --online --refresh --format json \
  --output "$O/firefly-deps-online.json"
python3 scripts/php_audit.py "$F" --format json --host firefly-310 \
  --now 2026-11-30T12:00:00Z --scan-id gaara-20261130-3102 --output "$O/firefly-php.json"
python3 scripts/runtime_check.py "$F" --releases-file tests/fixtures/php-releases.json \
  --format json --output "$O/firefly-runtime.json"

python3 scripts/precision_gate.py --dvwa "$D" --firefly "$F" | tee "$O/precision-gate.txt"
python3 scripts/validate_report.py "$O"/*.json --json > "$O/validation.json"
```

## Results

| Target | Run | Result |
|---|---|---|
| Gaara | `pytest -q` | **518 passed, 37 subtests passed** |
| DVWA | `php_audit.py` | **31 findings = 5 critical · 12 high · 14 medium · 0 low**; 169 PHP + 2 configuration files, 12,965 lines |
| DVWA | `php_audit.py` upload `low.php` | 1 high |
| DVWA | `deps_audit.py --online` (`vulnerabilities/api`) | 6 entries / 6 unique, 6 queried, **0 advisories** |
| Firefly III | `deps_audit.py --online --refresh` | 229 entries / **211 unique** (152 Packagist + 59 npm), `unpinned 0`, `resolved_by_workspace_lock 33`, **0 advisories**; OSV `2026-11-30T19:28:23Z`, KEV `2026-11-30T19:28:25Z`, not cached, not stale |
| Firefly III | `php_audit.py` | **1 low**, 0 high, 0 medium, **0** in `code/injection` or `code/rce`; 1,749 PHP + 6 configuration files |
| Firefly III | `runtime_check.py --releases-file` | **1 low** `cve/patch-state`, `runtime_version_unverified` for the 8.5 series |
| Both | `precision_gate.py` | **PASS**: DVWA 31 (5/12/14), Firefly 1 low (0/0/0) |
| All six JSON reports | `validate_report.py` | **valid: true**, no errors or warnings |

## DVWA 31 and not 34

The three removed findings are `posture/secrets` false positives that were read one by one:

| File:line | What it is |
|---|---|
| `dvwa/includes/dvwaPage.inc.php:685` | `$MYSQL_PASS = 'Database password: <em>' . …` — a display label, not a value |
| `vulnerabilities/cryptography/source/token_library_high.php:37` | `$token = "userid:2"` — test material |
| `vulnerabilities/cryptography/source/token_library_impossible.php:40` | the same `userid:2` token |

The 5 critical and 12 high are the real flows; the taint pass and its DVWA findings are unchanged. The precision gate pins 31 so a future change cannot lose one of them silently.

## Firefly III 1 low and not 6

The five high findings in `.env.example`, `.env.testing` and `.ci/.env.ci` were upstream placeholders (`SomeRandomStringOf32CharsExactly`, `TestTest…`, `ADLDAP_PASSWORD_SYNC=false`, `secret_firefly_password`). The remaining low is the HIBP `sha1` in `app/Services/Password/PwndVerifierV2.php:45`: the hash is correct for the k-anonymity range query, and the residual risk is the two `Log::debug` lines that reconstruct it. Production was not accessed, so the effective log level is unknown.

## Runtime: unverified, not vulnerable

`composer.json` requires `php >=8.5` and sets `config.platform.php = 8.5`; the latest 8.5 release in the fixture is 8.5.13 (19 Nov 2026). `config.platform.php` is a Composer resolution hint, not proof of the runtime executed on the host. The finding is `low`, `runtime_version_unverified`, action `investigate` with `php -v && php-fpm -i`; it does not assert that an affected version is installed.

## What cannot be said from this run

- That Firefly has no vulnerability. OSV and KEV returned nothing for the versions installed on that date; EPSS and NVD were not queried because no CVE was returned to enrich.
- That the `sha1` finding is a false positive, or that it is exploitable. The hash use is correct; the debug logging is configuration-dependent.
- That the DVWA `eval` in `view_help.php` is remote code execution. The flow is confirmed; the include path is constrained by a fixed `help.php` suffix.
- Anything about access control (A01), business logic, JavaScript/Vue, Docker image layers or the running infrastructure.

## Docker layers

No Trivy binary is installed on the machine that produced this baseline, so image layers remain **not assessed**. The optional `--trivy [PATH]` path is tested with a stub in `tests/test_deps_audit.py`; it is not claimed as coverage in this run.

## Screenshots

None are stored. A capture must come from a fresh run of the commands above; a stored image is not evidence that the tool still behaves that way.
