# Triage notes: four scanner findings

A scanner output is a claim about code, not a verdict about risk. These are four cases that were checked by reading the code, with the exact reason each one landed where it did. They are written down so the next run does not have to redo the reasoning, and so a number in a summary can be traced back to a fact.

## 1. npm workspace ranges — scanner limitation, fixed in code

**Scanner:** `deps_audit.py` reported `33 dependency(ies) without a resolved version` in `resources/assets/v3/package.json` (Firefly III).

**Check:** the root `package-lock.json` declares `workspaces: ["resources/assets/v3"]` and resolves every one of the 33 names (`node_modules/@alpinejs/csp` → `3.17.5`, and so on).

**Verdict:** false positive, caused by the tool. Fixed in `deps_audit.py`; see `docs/verification.md` for the before/after. After the fix the same tree reports `dependencies_unpinned: 0` and `dependencies_resolved_by_workspace_lock: 33`.

## 2. Literal credentials in `.env` files — placeholders

**Scanner:** `php_audit.py` reported 5 high `Literal credential in the code` in `.env.example`, `.env.testing` and `.ci/.env.ci`.

**Check:** each value was read. `APP_KEY=SomeRandomStringOf32CharsExactly` is the upstream placeholder, the testing key is `TestTestTestTest…`, `ADLDAP_PASSWORD_SYNC=false` is a boolean, `DB_PASSWORD=secret_firefly_password` is documentation. `secrets_scan.py` returned 0 because it looks for provider formats (AWS, Stripe, PEM) and skips example files by default.

**Verdict:** false positive for "secret exposed". Both results are compatible: one is a pattern check, the other is a format check. A zero from `secrets_scan.py` means "no recognizable credential format", not "this file is clean".

## 3. `sha1()` in `PwndVerifierV2` — correct use, real log risk

**Scanner:** `php_audit.py` reported `medium` `Fast hash used on a password: sha1`.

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

## Counting rules that go with these cases

| Claim | What the number is |
|---|---|
| "521 dependencies" | entries, not unique: 229 runtime + 292 dev. Unique `(ecosystem, name, version)` is 500; runtime unique is 211 (152 Packagist + 59 npm) |
| "consulted in OSV/KEV/EPSS/NVD" | `deps_audit.py` queries OSV per entry and reads KEV. EPSS and NVD only enrich CVEs that OSV returned; with zero advisories they are not queried at all |
| "Packagist advisories API" | not part of `deps_audit.py`. If a manual query was made, record it as a separate source with URL and date; it cannot be attributed to the tool's coverage |
| "252 files" (DVWA) | the tree has 281 files; `php_audit.py` read 169 PHP + 2 configuration files (12,965 lines). A different count needs its own command and output |
| "1,749 PHP files" (Firefly) | matches: 1,749 PHP + 6 configuration, 215,406 lines |

A finding is a pattern match; severity says how much it matters if the pattern is reachable; confidence says how well the tool established that. None of the three says "exploitable".
