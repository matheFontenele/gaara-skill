# Post-integration audit — Gaara 3.9.0

Reports produced by the merged `main` at `d52d2ff` (`chore: release 3.9.0`), cloned to `/tmp/gaara-final` and run from that clone. This is the evidence for the numbers in the release, not a re-run in a development tree.

## Targets

| Repository | Commit | Date |
|---|---|---|
| `digininja/DVWA` | `502ac150ce37c20ca6e04cab7c5ca959f315f2d0` | 2026-11-17 |
| `firefly-iii/firefly-iii` | `cb8f968da72ac11d177986ca8d7028b66fcb209e` | 2026-11-28 |

## Commands

```bash
git clone https://github.com/matheFontenele/gaara-skill.git /tmp/gaara-final
cd /tmp/gaara-final && git checkout d52d2ff
python3 -m venv .venv && . .venv/bin/activate && pip install pytest
python -m pytest -q

D=/tmp/gaara-baseline/DVWA          # DVWA at 502ac150
python3 scripts/php_audit.py "$D" --format json --host dvwa-final \
  --now 2026-11-30T12:00:00Z --scan-id gaara-20261130-f100 --output dvwa-full.json
python3 scripts/php_audit.py "$D/vulnerabilities/upload/source/low.php" --format json \
  --host dvwa-final --now 2026-11-30T12:00:00Z --scan-id gaara-20261130-f101 --output dvwa-upload.json
python3 scripts/deps_audit.py "$D/vulnerabilities/api" --online --format json --output dvwa-deps.json

F=/tmp/firefly-public-check        # Firefly III at cb8f968
python3 scripts/deps_audit.py "$F" --format json --output firefly-deps-offline.json
python3 scripts/deps_audit.py "$F" --include-dev --format json --output firefly-deps-dev.json
python3 scripts/deps_audit.py "$F" --online --refresh --format json --output firefly-deps-online.json
python3 scripts/php_audit.py "$F" --format json --host firefly-final \
  --now 2026-11-30T12:00:00Z --scan-id gaara-20261130-f200 --output firefly-php.json
```

## Results

| Target | Run | Result |
|---|---|---|
| DVWA | `php_audit.py` | 34 findings = 5 critical · 15 high · 14 medium · 0 low; 169 PHP + 2 configuration files, 12,965 lines |
| DVWA | `php_audit.py` upload `low.php` | 1 high |
| DVWA | `deps_audit.py --online` (`vulnerabilities/api`) | 6 entries / 6 unique, 6 queried, 0 advisories |
| Firefly III | `deps_audit.py` offline | 229 entries / **211 unique** (152 Packagist + 59 npm), `unpinned 0`, `resolved_by_workspace_lock 33`, 292 dev excluded |
| Firefly III | `deps_audit.py --include-dev` | 521 entries / 500 unique (217 Packagist + 283 npm) |
| Firefly III | `deps_audit.py --online --refresh` | 229 queried, **0 advisories**; sources OSV `2026-11-30T18:47:50Z`, KEV `2026-11-30T18:47:51Z`, not cached, not stale |
| Firefly III | `php_audit.py` | 6 findings = 5 high + 1 medium, **0** in `code/injection` or `code/rce`; 1,749 PHP + 6 configuration files, 215,406 lines |

Suite: `495 passed, 37 subtests passed`, exit code `0`.

Validation: all seven JSON reports return `valid: true` with no errors or warnings (`validate_report.py`, exit `0`).

## What the six Firefly findings are

Five are literal values in tracked `.env` files (`APP_KEY` three times, `DB_PASSWORD`, `ADLDAP_PASSWORD_SYNC=false`) — upstream placeholders, not secrets. One is `sha1()` in the HIBP verifier, which is correct for the protocol; the residual risk is the two `Log::debug` lines that reconstruct the hash, and that depends on `APP_LOG_LEVEL` in the deployment. See `docs/triage-notes.md`.

## What cannot be said from this run

- That Firefly has no vulnerability. OSV and KEV returned nothing for the versions installed on that date; EPSS and NVD were not queried because no CVE was returned to enrich.
- That the `sha1` finding is a false positive, or that it is exploitable. The default logging levels drop `debug`; production was not accessed.
- That the DVWA `eval` in `view_help.php` is remote code execution. The flow is confirmed; the include path is constrained by a fixed `help.php` suffix.
- Anything about access control (A01), business logic, JavaScript, Docker image layers or the running infrastructure.

## Screenshots

None are stored. A capture must come from a fresh run of the commands above; a stored image is not evidence that the tool still behaves that way.
