<!-- gaara-module
id: legacy-stacks
version: 2.0.0
requires: [finding-schema, severity-matrix]
scripts: [php_audit]
-->

# Legacy Stack and End of Life (EOL)

> Rule that governs this file (R4): **if there is no patch, there is no "apply the patch".** Say that in the first response. The path is contain, isolate, monitor and migrate.

---

## 1. What "EOL" means in practice

End of life means the project no longer issues security fixes. It is not "an old version"; it is **a version that will remain vulnerable forever**.

| Runtime | End of security support |
|---|---|
| PHP 5.6 (last of the 5 line) | Dec 2018 |
| PHP 7.0 | Jan 2019 |
| PHP 7.1 | Dec 2019 |
| PHP 7.2 | Nov 2020 |
| PHP 7.3 | Dec 2021 |
| PHP 7.4 | Nov 2022 |
| PHP 8.0 | Nov 2023 |
| PHP 8.1 | Dec 2025 |
| PHP 8.2 | Dec 2026 |
| PHP 8.3 | Dec 2027 |
| PHP 8.4 | Dec 2028 |

The same reasoning applies to Python 2, old Node, Java 8 without a vendor LTS, MySQL 5.7, OpenSSL 1.0.

### 1.1 A consequence many people overlook

A flaw **in the interpreter** cannot be fixed by the application. Reviewing the code, using prepared statements or "removing `eval`" does not help. If corruption happens before your code runs — as in PHP2Shell — no programming practice protects you.

### 1.2 EOL is not monolithic

"No support" does not mean the same thing for every branch. Before saying "there is no fix", identify which of the three cases applies:

| Case | Example | What exists |
|---|---|---|
| No backport, no prospect | PHP 5.x | Nothing. Migrate or contain |
| Minimal project backport | PHP 7.4, 8.0 and 8.1 for PHP2Shell | Source code in a specific branch; requires compiling. It is not a release or a package |
| Distribution / LTS backport | RHEL, Ubuntu ESM, Debian LTS | Package updated by the vendor; check the changelog |

Saying "EOL, so there is no patch" for a 7.4 that received a source backport is as wrong as saying "there is a patch" for a 5.6. Confirm **per branch**, in the bulletin.

---

## 2. Decision structure

Ask, in this order:

1. **Is it exposed to the internet?**
2. **What data does it touch?** (personal, financial, credential, none)
3. **Is there a migration path and how long does it take?** (days, weeks, months, never)
4. **Is there any sign of compromise?**

| Exposure | Sensitive data | Viable migration | Strategy |
|---|---|---|---|
| Open internet | Yes | > 30 days | **Contain today**: authentication in front or IP allowlist. Treat as a formally accepted critical risk |
| Open internet | No | > 30 days | Contain + WAF + isolation; migration deadline |
| Open internet | Any | ≤ 30 days | Migrate urgently; contain in the meantime |
| Restricted (VPN/internal) | Any | months | Isolate, monitor, plan the migration |
| Restricted | No | years | Accept documented risk + isolation |

**"Accepting the risk" is only legitimate if it is written down, with an owner and a deadline.** A verbally accepted risk is an ignored risk.

---

## 3. Compensating controls (in order of effectiveness)

### 3.1 Level 1 — Reduce exposure

The most effective control, and the cheapest.

```nginx
# Nginx: restrict by IP in front of the legacy vhost
location / {
    allow 203.0.113.0/24;   # VPN / office
    allow 198.51.100.10;    # administrative IP
    deny all;
    proxy_pass http://127.0.0.1:8080;
}
```

Or authentication at the edge (Basic Auth, mTLS, SSO via proxy). If the system is internal, this resolves most of the risk.

### 3.2 Level 2 — Isolate the process

Assume code execution will happen. The goal becomes **limiting what the attacker can do afterwards**.

| Control | Effect |
|---|---|
| Container with a read-only FS | Prevents file persistence |
| Non-root user, no capabilities | Reduces escalation |
| **No network egress** (egress deny) | Kills reverse shell and exfiltration |
| AppArmor/seccomp denying `execve` | Prevents shell execution — the strongest |
| `open_basedir` | Limits file reads |
| Separate FPM pool per vhost | Isolates applications from each other |
| `/tmp` with `noexec,nosuid,nodev` | Prevents a binary in tmp |

Example of restricted egress (iptables):

```bash
# Allow only DNS and repositories; block the rest of the outbound traffic
iptables -A OUTPUT -m owner --uid-owner www-data -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner www-data -p tcp --dport 443 -d 198.51.100.0/24 -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner www-data -j REJECT
```

### 3.3 Level 3 — Hardened `php.ini`

```ini
expose_php = Off
display_errors = Off
display_startup_errors = Off
log_errors = On
error_log = /var/log/php/error.log
allow_url_include = Off
allow_url_fopen = Off
open_basedir = /var/www/app:/tmp
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork,dl,symlink,link,posix_kill,posix_setuid
session.use_strict_mode = 1
session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = Lax
upload_max_filesize = 4M
post_max_size = 8M
max_execution_time = 30
```

**Honest limitations:**
- `disable_functions` **is not a security boundary** — there are known bypasses via `putenv`/`LD_PRELOAD` and via extensions.
- `allow_url_fopen=Off` breaks integrations; test before.
- `open_basedir` must include the session and upload directories, or the application breaks.

### 3.4 Level 4 — WAF

ModSecurity + OWASP CRS reduces noise and blocks known payloads. **It does not protect against memory corruption in the interpreter.** It helps with what comes after: tool download, webshell, callback.

### 3.5 Level 5 — Monitoring

Without detection, containment is faith. Minimum viable:
- alert on `SIGSEGV`/OOM in a worker;
- alert on a child process of the web server;
- alert on an outbound connection from the service account;
- alert on a new file in the webroot;
- weekly log review (triage routine).

### 3.6 Specific mitigation for an active CVE

Controls 3.1–3.5 reduce the blast radius, but they **do not block a known exploitation path**. When there is an active CVE in the runtime, there is one additional layer:

- See `emergency-cve.md` §10.1, which lists the partial mitigations documented by the vendor, with declared scope.
- Example — PHP2Shell on an EOL runtime:
  - `php_admin_flag[session.upload_progress.enabled] = off` — blocks the confirmed session paths, not variants.
  - `memory_limit = -1` via `php_admin_value`, with a cgroup limit as the availability boundary.
  - Low `post_max_size` and `upload_max_filesize` smaller than it.
- Apply with `php_admin_*`, never `ini_set()`. Restart the workers.
- None of them replaces the fix — and on an EOL runtime there is no fix.

Do not answer "there is nothing to do until we migrate". That is false and leads to inaction.

---

## 4. `mod_php` vs `PHP-FPM`

| | `mod_php` | `PHP-FPM` |
|---|---|---|
| Where it runs | Inside the Apache process | A separate process per pool |
| Crash impact | Takes down the whole Apache | Affects the pool |
| Isolation between vhosts | Weak | Good (separate pools) |
| Exploitation before the app | Yes, in the server process | Yes, in the worker |
| Recommendation | Avoid in exposed legacy | Prefer |

Moving from `mod_php` to FPM already reduces the blast radius, even without changing the PHP version.

---

## 5. Dangerous patterns in old PHP code

Checklist for manual review or for `php_audit.py`:

### Execution and inclusion
- `eval()`, `assert()` with a string, `create_function()`
- `preg_replace()` with the `/e` modifier
- `include`/`require` with `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`
- `include` of a `.inc` file reachable over the web
- `unserialize()` of user data (object injection)
- `$$variable`, `extract()` without a key allowlist

### Database
- `mysql_query()` with concatenation
- `mysqli_query()` / `PDO::query()` with interpolation
- Absence of prepared statements

### File and upload
- `move_uploaded_file()` without validating the extension and the real MIME type
- Upload to a directory inside the webroot with execution allowed
- `file_get_contents()`/`readfile()` with a user-supplied path
- Download via a `file=` parameter

### Session and authentication
- `md5()` / `sha1()` for passwords
- Comparison with `==` on a hash (type juggling)
- Session ID in the URL
- Absence of `session_regenerate_id()` on login
- Cookie without `HttpOnly`/`Secure`

### Configuration
- Credential in the repository (`.env`, versioned `config.php`)
- `display_errors=On` in production
- `register_globals` implicitly relied upon
- `error_reporting` exposing an internal path
- Accessible backup (`/backup.zip`, `/db.sql`, `*.bak`)

### Syntax incompatible with PHP 8 (blocks migration)
- `mysql_*`, `ereg*`, `split()`, `each()`, `create_function()`
- `mcrypt_*`
- PHP 4-style constructor
- Short tags `<?`
- `{}` for string index access

### 5.1 Automated audit

```bash
python3 scripts/php_audit.py /var/www/app --format md
python3 scripts/php_audit.py app/ --include-vendor --output /tmp/php-audit.json
```

The script is **read-only** and covers the high-signal lexical subset:

- request-controlled execution (`eval`, `system`, `unserialize`, `preg_replace /e`), directly or through a variable assigned in the same file;
- file inclusion, `extract()` and SQL concatenated with a superglobal, directly or through a variable;
- upload without visible validation;
- literal secrets in PHP, `.env` and `Dockerfile`, fast password hash and private key;
- PHP 5/7 runtime in `composer.json`, `Dockerfile`, `.php-version` and `.tool-versions`;
- functions removed in PHP 7/8, `$HTTP_RAW_POST_DATA` and `$var{0}` access.

Taint is followed inside one file: an assignment from a superglobal reaches a SQL, command or include sink, with a fixed sanitizer list (`intval`, `(int)`, `basename`, `escapeshellarg`, `htmlspecialchars`, `mysqli_real_escape_string` and similar) and numeric guards (`is_numeric`, `ctype_digit`, `FILTER_VALIDATE_INT/FLOAT`, `preg_match('/^\d+$/')`). Those flows are reported at `confidence: medium` — see `docs/taint-analysis.md`.

It does **not** follow flow across files, execute the code or replace a full parser. Left for manual review: PHP 4-style constructor, short tags, `assert()` with a string, `$$variable`, a custom validator, function returns and business logic. `vendor/` is ignored by default; use `--include-vendor` to audit installed dependencies.

EOL findings use the `migrate` action and secrets use `rotate-credential`: both require explicit approval and rollback. The script performs neither.

---

## 6. Migration path

### 6.1 Measure before promising

```bash
# 1. Inventory of incompatibilities (PHP 7/8)
composer require --dev phpcompatibility/php-compatibility
vendor/bin/phpcs -p . --standard=PHPCompatibility --runtime-set testVersion 8.3

# 2. Automation of part of the conversion (evaluate case by case)
composer require --dev rector/rector
vendor/bin/rector process src --dry-run
```

### 6.2 Strategy

| Situation | Approach |
|---|---|
| Small app (< 20k lines) | Direct migration in a branch, with tests |
| Medium app | Container with PHP 8 + incremental fixes per module |
| Large app / no tests | **Strangler**: proxy in front, migrate route by route, keep the legacy behind authentication |
| App with no source code or with an encoder | Rewrite; there is no possible migration |

### 6.3 Safe order

1. Freeze features (critical fixes only).
2. Create a staging environment with PHP 8.
3. Run the compatibility analysis and estimate effort.
4. Fix blockers (`mysql_*` first).
5. Test the critical flow, not "the whole application".
6. Migrate with a *canary* and rollback ready.
7. Shut down the legacy — **do not leave it running "just in case"**, because it becomes the weakest link.

---

## 7. What not to do

| Practice | Why it is bad |
|---|---|
| Installing a "patch" from an unknown source | Guaranteed backdoor |
| Compiling an unofficial PHP fork | No audit, no support, high risk |
| "Just disable the vulnerable function" | Does not work against corruption in the core |
| Hiding behind a CDN and calling it resolved | An extra layer, not a fix |
| Trusting `disable_functions` as a boundary | Known bypass |
| Keeping the legacy accessible "for the old client" | A permanent vector |
| Accepting risk without recording it | Risk invisible to the organization |

---

## 8. Accepted risk record (mandatory)

```markdown
# Risk Acceptance — {system}

- **Asset:** {host / application}
- **Vulnerability:** {CVE / class of flaw}
- **Why we are not fixing it now:** {technical or business reason}
- **Active compensating controls:** {list + verification date}
- **Residual risk:** {high / medium / low} — {justification}
- **Risk owner:** {name / role}
- **Review deadline:** {date}
- **Exit plan:** {migration / decommission} by {date}
```

Without an owner and a deadline, it is not a risk acceptance — it is documented negligence.
