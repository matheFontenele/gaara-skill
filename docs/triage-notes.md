# Triage notes: scanner cases

A scanner output is a claim about code, not a verdict about risk. These are the cases that were checked by reading the code or the reports, with the exact reason each one landed where it did. They are written down so the next run does not have to redo the reasoning, and so a number in a summary can be traced back to a fact.

## 1. npm workspace ranges — scanner limitation, fixed in code

**Scanner:** `deps_audit.py` reported `33 dependency(ies) without a resolved version` in `resources/assets/v3/package.json` (Firefly III).

**Check:** the root `package-lock.json` declares `workspaces: ["resources/assets/v3"]` and resolves every one of the 33 names (`node_modules/@alpinejs/csp` → `3.17.5`, and so on).

**Verdict:** false positive, caused by the tool. Fixed in `deps_audit.py`; see `docs/verification.md` for the before/after. After the fix the same tree reports `dependencies_unpinned: 0` and `dependencies_resolved_by_workspace_lock: 33`.

## 2. Literal credentials in `.env` files — placeholders

**Scanner:** `php_audit.py` reported 5 high `Literal credential in the code` in `.env.example`, `.env.testing` and `.ci/.env.ci`.

**Check:** each value was read. `APP_KEY=SomeRandomStringOf32CharsExactly` is the upstream placeholder, the testing key is `TestTestTestTest…`, `ADLDAP_PASSWORD_SYNC=false` is a boolean, `DB_PASSWORD=secret_firefly_password` is documentation. `secrets_scan.py` returned 0 because it looks for provider formats (AWS, Stripe, PEM) and skips example files by default.

**Verdict:** false positive for "secret exposed", **fixed in code in 3.10.0**. `php_audit.py` now rejects values that contain whitespace, requires 12 characters for a non-password credential, and recognizes the upstream placeholders (`SomeRandomStringOf32CharsExactly`, `TestTest…`, `secret_firefly_password`). The `.env` path also applies the value-shape check, so a boolean such as `ADLDAP_PASSWORD_SYNC=false` is not a credential. The same tree now reports **1** finding, not 6. Both results remain compatible: `secrets_scan.py` is a format check; `php_audit.py` is now a pattern-and-shape check, and a zero from either still does not prove the file is clean.

## 3. `sha1()` in `PwndVerifierV2` — correct use, real log risk

**Scanner:** `php_audit.py` reported `medium` `Fast hash used on a password: sha1` in 3.9.0. In 3.10.0 the same line is `low` and the title names the context.

**Check:** the function implements HIBP k-anonymity. `sha1($password)` is computed locally; only the first 5 characters are sent; the rest is compared against the response. As storage this would be wrong; as a lookup key it is the protocol.

**What the scanner cannot see, and the reason this is not simply "false positive":**

```php
Log::debug(sprintf('hash prefix is %s', $prefix));
Log::debug(sprintf('rest is %s', $rest));
```

Together, the two debug lines reconstruct the full SHA-1 of the password. `#[SensitiveParameter]` covers the plaintext argument, not these derived values.

**Configuration at the analysed commit** (`firefly-iii` `cb8f968`, 2026-11-28):

| Setting | Value |
|---|---|
| `config/logging.php` level fallback | `info` |
| `.env.example` | `APP_LOG_LEVEL=notice` |
| `.ci/.env.ci` | `APP_LOG_LEVEL=info` |
| `.env.testing` | `APP_LOG_LEVEL=debug` |
| `LOG_CHANNEL=stack` | expands to `daily` + `stdout` |
| `daily` retention | `days => 7` |
| `stdout` retention | whatever the container platform keeps |

`debug` is below both `notice` and `info`, so the two lines are dropped unless someone sets `APP_LOG_LEVEL=debug` (or `local`). They are active in the test environment, which does not process real passwords.

**Verdict:** not a storage vulnerability and not an exploitable condition under the analysed defaults. It is a **latent log-exposure risk**: if a deployment sets `APP_LOG_LEVEL=debug`, the logs contain material for an offline dictionary attack on any password that went through the verifier, for as long as the platform retains `stdout` or the 7-day daily file. Production was not accessed, so the effective level is unknown.

**What the tool now says (3.10.0):** `low` `Fast hash used in a password lookup: sha1 (HIBP k-anonymity)`. The impact says the hash is correct for the protocol and the residual risk is debug logging; `not_observed` records that the production log level and persistence were not verified. It is deliberately not suppressed: a zero would hide the log-level condition, which is the part a human still has to check.

**What would settle it, read-only:** `APP_LOG_LEVEL` in the deployed environment and the retention of the log destination. Nothing in the repository can answer it.

## 4. `eval()` in DVWA `view_help.php` — flow confirmed, exploit not demonstrated

**Scanner:** `php_audit.py` reports `critical`, `code/rce`, with the flow `$_GET` → `$id` → `eval(file_get_contents(...))`.

**Check:** the flow is real. The path is not:

```php
eval( '?>' . file_get_contents( DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/{$id}/help/help.php" ) . '<?php ' );
```

Both branches append a fixed suffix, `/help/help.php` or `/help/help.{$locale}.php`.

- `id=../../hackable/uploads/shell` → `../hackable/uploads/shell/help/help.php`: needs a `shell/help/` directory. The upload module writes files, not directories.
- `locale=../../hackable/uploads/shell` → `vulnerabilities/<id>/help/hackable/uploads/shell.php`: still under `help/`.
- Null-byte truncation stopped working in PHP 5.3.4.

**Verdict:** potential, medium confidence. An unsafe construct on an authenticated route, with no demonstrated route from request to executed attacker code. The finding should not be described as "upload → LFI → RCE" without a working path; the tool reports the flow, the analyst supplies the exploitability judgement, and here the judgement is "not shown".

## 5. Declared PHP runtime without a patch level — `runtime_version_unverified`

**Scanner:** `runtime_check.py` reported a `low` `cve/patch-state` finding on Firefly III: `composer.json` requires `php >=8.5` and sets `config.platform.php = 8.5`; the latest 8.5 release was 8.5.13 on 19 Nov 2026.

**Why it is not a vulnerability finding:** `config.platform.php` is a Composer resolution hint. It tells Composer which version to simulate while solving dependencies; it does not prove which PHP the host, image or PHP-FPM master is running. A declared series with no patch level cannot be compared with a CVE range.

**What the tool now says (3.10.0):** category `cve/patch-state`, severity `low`, confidence `medium`, observations `classification: runtime_version_unverified`, action `investigate`, command `php -v && php-fpm -i | grep -i 'PHP Version'`. The title and impact state that no affected version is asserted; this is an observability gap.

**What would settle it, read-only:** the output of `php -v` and `php-fpm -i` on the deployed host, plus the image digest actually running. Nothing in the repository can answer it.

## 6. Default credentials in a Compose file — context, not a leak

**Scanner:** before 3.11.0, `secrets_scan.py` returned zero on DVWA. The tree contains `MYSQL_ROOT_PASSWORD=dvwa` and `MYSQL_PASSWORD=p@ssw0rd` in `compose.yml`.

**Check:** each value is a literal, credential-named entry inside the `environment:` block. The database service does not publish `3306` in the Compose file, and the web service was previously bound to loopback; neither the effective port mapping nor a running container was verified, because no DVWA container was active during the audit.

**What the tool now says (3.11.0):** two `low` `posture/secrets` findings, `observations.credential_type: default_credential`, at `compose.yml:31` and `compose.yml:34`. The impact says the default is acceptable only for an isolated local lab and must not be reused; the action is `rotate-credential` with approval. The report validates. The value is not printed, and the Compose rules do not emit a prefix either.

**Verdict:** a real literal value, classified by context. Both results are compatible: the old zero meant "no provider-format token matched", not "the repository has no password". A `default_credential` is `low` because of the lab context, not because the value is safe in a shared or reachable environment.

## 7. DVWA 34 → 31 — explained by a stable diff, not assumed

**Question:** a 3.9.0 run reported 34 findings (5/15/14) and a 3.10.0 run reported 31 (5/12/14). A lower count is not proof of a fix.

**Check:** `scripts/report_compare.py` matches findings by category, normalized title, evidence file basename, locator and excerpt digest, so two different clone directories do not split the same finding:

```bash
python3 scripts/report_compare.py \
  docs/baseline/3.9.0/dvwa-full.json \
  docs/baseline/3.10.0/dvwa-full.json --format md
```

Result: **0 added, 3 removed, 0 reclassified, 31 persistent**. The three removed are `dvwaPage.inc.php:685` (a display label) and the same `userid:2` test token in `token_library_high.php:37` and `token_library_impossible.php:40`.

**Verdict:** the three highs are the false positives fixed in 3.10.0; no real flow disappeared and nothing new appeared. The diff does not by itself prove that the remaining 31 are correct — it proves what changed, which is the question the totals could not answer.

## 8. Flow confirmed is not exploitation confirmed

**Question:** the DVWA `eval` and `exec` flows are real, but the old report did not say whether they were exploited. Severity alone cannot express that distinction.

**Check:** the 3.12.0 report classifies every DVWA PHP finding as `potential_vulnerability`, `validation_status: evidence_backed`, `exploitability: not_assessed`. The evidence is a source-to-sink path quoted with two lines; no request was sent, no command was run, no shell was opened.

**Verdict:** the path is a fact; the exploit is not. A `critical` potential finding is a serious path whose reachability was not demonstrated, which is a different claim from "the host is compromised". `intentional_vulnerability` is not inferred from the DVWA path: it would require `scan.context: "intentional-lab"`, and the validator rejects it otherwise.

## 9. Declared PHP, image tag and observed runtime are different facts

**Question:** Firefly III declares `php >=8.5` and simulates 8.5 in `config.platform.php`; the host has PHP 7.4.33; no Firefly container was running. Which version is "the runtime"?

**Check:** `runtime_check.py` reports them separately. `declared_runtime` holds the manifest constraint; `composer_platform_runtime` holds the Composer resolution hint; `image_runtime` holds the Dockerfile/compose reference and, when present, the digest; `observed_runtime` is null unless the operator passes `--observed-php`. On Firefly the status is `unverified`, not "7.4" and not "8.5".

**Verdict:** the 7.4 on the host is an environment observation, not a vulnerability of a project that is not deployed there. A floating tag such as `php:8-apache` records the series and the lack of pinning; it does not reveal the patch level. `verified` means the observed version is consistent with the declaration, not that the tool queried the host.

## Counting rules that go with these cases

| Claim | What the number is |
|---|---|
| "521 dependencies" | entries, not unique: 229 runtime + 292 dev. Unique `(ecosystem, name, version)` is 500; runtime unique is 211 (152 Packagist + 59 npm) |
| "consulted in OSV/KEV/EPSS/NVD" | `deps_audit.py` queries OSV per entry and reads KEV. EPSS and NVD only enrich CVEs that OSV returned; with zero advisories they are not queried at all |
| "Packagist advisories API" | not part of `deps_audit.py`. If a manual query was made, record it as a separate source with URL and date; it cannot be attributed to the tool's coverage |
| "DVWA 34 findings" (3.9.0) | 34 = 5/15/14. 3.10.0 reports 31 = 5/12/14 after removing three label/test-token false positives; the taint flows are unchanged. `report_compare.py` confirms 0 added / 3 removed / 31 persistent |
| "Firefly 6 findings" (3.9.0) | 6 = 5 high `.env` placeholders + 1 medium HIBP `sha1`. 3.10.0 reports 1 low (the HIBP lookup) |
| "252 files" (DVWA) | the tree has 281 files; `php_audit.py` read 169 PHP + 2 configuration files (12,965 lines). A different count needs its own command and output |
| "1,749 PHP files" (Firefly) | matches: 1,749 PHP + 6 configuration, 215,406 lines |

A finding is a pattern match; severity says how much it matters if the pattern is reachable; confidence says how well the tool established that. None of the three says "exploitable".
