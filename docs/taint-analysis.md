# Intra-file taint analysis (initial)

`php_audit.py` reads code lexically. Its first version matched a superglobal only when it appeared inside the sink call itself:

```php
mysql_query("SELECT * FROM users WHERE id = " . $_GET['id']);   // detected
```

Real code assigns first:

```php
$id = $_REQUEST['id'];
$query = "SELECT * FROM users WHERE id = '$id'";
$result = mysqli_query($link, $query);                          // not detected before this change
```

On DVWA `vulnerabilities/sqli/source/low.php` and `vulnerabilities/exec/source/low.php`, the released 3.8.0 reported zero findings. The tool had no way to relate the input to the sink through a variable.

## What this pass does

It walks the statements of one file in textual order and keeps a set of variables that carry request data.

| Element | Covered |
|---|---|
| Sources | `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_ENV`, `php://input`, and `$_SERVER` keys that carry client input (`HTTP_*`, `QUERY_STRING`, `REQUEST_URI`) |
| Sinks | SQL (`mysql_query`, `mysqli_query`, `pg_query`, `sqlite_query`, `->query`, `->exec`), command/code (`system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, `pcntl_exec`, `eval`, `assert`), include (`include`, `include_once`, `require`, `require_once`) |
| Propagation | assignment, `.=`, concatenation, interpolation in double-quoted strings and heredoc-free templates, and `sprintf`/`trim`-style wrappers, through a bounded number of hops |
| Sanitizers | `intval`, `floatval`, `(int)`, `(float)`, `(bool)`, `basename`, `escapeshellarg`, `escapeshellcmd`, `htmlspecialchars`, `htmlentities`, `strip_tags`, `mysqli_real_escape_string`, `pg_escape_string`, `real_escape_string`, `rawurlencode`, `urlencode`, `addcslashes` |
| Numeric guards | `is_numeric($x)`, `ctype_digit($x)`, `filter_var($x, FILTER_VALIDATE_INT/FLOAT)`, `preg_match('/^\d+$/', $x)` on the same expression |

A finding carries two evidence lines: the sink and the line where request data entered. `observations.variable` is that source variable, and `observations.via` is the intermediate one when it differs.

## What it does not do

- **No cross-file flow.** A controller that validates and a model that queries are not connected. Function returns, includes and framework helpers are not followed.
- **No branch model.** A value assigned inside an `if` is treated as assigned. This can add a flow, never hide one.
- **No data-structure flow.** `$data['x']` and `$obj->x` are collapsed to the base variable.
- **No prepared-statement awareness beyond the sink list.** `bindParam`/`execute` are not sinks, so the pattern is silent by construction.
- **Custom validators are not recognized.** A hand-written allowlist, a regex that is not numeric, or a validation method lowers the risk but still produces a finding.

The last point is the reason this pass reports at `confidence: medium`, not `high`.

## Vulnerable and fixed pairs

Each pair below is a test case in `tests/test_php_audit_taint.py`.

**SQL injection, interpolation**

```php
// reported: high, code/injection
$id = $_REQUEST['id'];
$query = "SELECT * FROM users WHERE user_id = '$id'";
mysqli_query($link, $query);
```

```php
// not reported
$stmt = $pdo->prepare('SELECT * FROM users WHERE user_id = ?');
$stmt->bindParam(1, $id);
$stmt->execute();
```

**SQL injection, concatenation, with an intermediate variable**

```php
// reported: high, evidence on the assignment and on the sink
$raw = $_GET['q'];
$name = trim($raw);
$query = "SELECT * FROM t WHERE name = '$name'";
pg_query($query);
```

```php
// not reported
$name = mysqli_real_escape_string($link, $_GET['q']);
$query = "SELECT * FROM t WHERE name = '$name'";
mysqli_query($link, $query);
```

**Command injection**

```php
// reported: critical, code/rce
$target = $_POST['ip'];
$cmd = shell_exec('ping -c 4 ' . $target);
```

```php
// not reported
$target = escapeshellarg($_POST['ip']);
system('ping -c 1 ' . $target);
```

**Numeric input**

```php
// not reported: the cast removes the flow
$id = (int) $_GET['id'];
mysql_query("SELECT * FROM users WHERE id = $id");
```

**Single quotes do not interpolate**

```php
// not reported: '$id' is literal text inside single quotes
$query = 'SELECT * FROM users WHERE id = $id';
```

**Reassignment clears the taint**

```php
// not reported
$id = $_GET['id'];
$id = 1;
$query = "SELECT * FROM users WHERE id = '$id'";
mysqli_query($link, $query);
```

## Measurement

Three targets, all public, all read-only. Same machine, same `--now` value.

### DVWA — `digininja/DVWA` at `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`

| Run | critical | high | medium | low | total |
|---|---|---|---|---|---|
| 3.8.0 (baseline) | 0 | 5 | 14 | 0 | 19 |
| this pass | 5 | 15 | 14 | 0 | 34 |
| delta | +5 | +10 | 0 | 0 | +15 |

The 15 new findings were read one by one. "Real" means the request data does reach the sink; it does not mean remote code execution was shown.

| File | Sink | Verdict |
|---|---|---|
| `vulnerabilities/api/src/HealthController.php` | `exec` on `json_decode(file_get_contents('php://input'))` | real |
| `vulnerabilities/exec/source/low.php` | `shell_exec` on `$_REQUEST['ip']` | real |
| `vulnerabilities/exec/source/medium.php` | `shell_exec` after stripping `&&` and `\|\|` | real (bypassable) |
| `vulnerabilities/exec/source/high.php` | `shell_exec` after stripping `&` and `;` | real (bypassable) |
| `vulnerabilities/view_help.php` | `eval` of `file_get_contents` with `$id` from `$_GET` | **potential**: the flow is real, exploitability is not demonstrated (see below) |
| `vulnerabilities/authbypass/change_user_details.php` | `mysqli_query` with `$data->first_name` from JSON | real |
| `vulnerabilities/bac/source/low.php` | insert of `$_SERVER['HTTP_X_FORWARDED_FOR']` | real (header is client-controlled) |
| `vulnerabilities/bac/source/medium.php` | same header in the log insert | real |
| `vulnerabilities/brute/source/low.php` | `$_GET['username']` in the query | real |
| `vulnerabilities/sqli/source/low.php` | MySQL branch | real |
| `vulnerabilities/sqli/source/low.php` | SQLite branch | real |
| `vulnerabilities/sqli_blind/source/low.php` | MySQL + SQLite | real |
| `vulnerabilities/sqli_blind/source/high.php` | MySQL + SQLite | real |

Two cases that the pass correctly leaves alone, and why:

- `vulnerabilities/exec/source/impossible.php` rebuilds the value from four octets checked with `is_numeric`; the guard is recognized.
- `vulnerabilities/bac/source/medium.php` validates `user_id` with `preg_match('/^\d+$/', ...)`; that query is suppressed, the header-derived one is not.
- `dvwa/includes/DBMS/*.php` builds a URL from `$_SERVER['SCRIPT_NAME']`, which is not treated as client input.

**`view_help.php` is potential, not confirmed.** The flow is a fact: `$id` and `$locale` come from `$_GET` and the result of `file_get_contents` goes into `eval`. What is missing is a reachable file. Both branches append a fixed suffix — `"vulnerabilities/{$id}/help/help.php"` or `"vulnerabilities/{$id}/help/help.{$locale}.php"` — so:

- `id=../../hackable/uploads/shell` normalizes to `../hackable/uploads/shell/help/help.php`, which requires a `shell/help/` directory; the upload module writes files, not directories;
- `locale=../../hackable/uploads/shell` normalizes to `vulnerabilities/<id>/help/hackable/uploads/shell.php`, still inside `help/`;
- null-byte truncation ended with PHP 5.3.4.

So the page opens an unsafe construct on an authenticated route, but the upload → include → `eval` chain was not demonstrated. It stays a medium-confidence potential finding, not an exploitation claim. Proving it would require a writable file under a reachable `help/` path, which this repository does not have.

### Firefly III — `firefly-iii/firefly-iii` at `cb8f968da72ac11d177986ca8d7028b66fcb209e`

Control target: a real application, 1,749 PHP files.

| Run | critical | high | medium | low | code/injection or code/rce |
|---|---|---|---|---|---|
| 3.8.0 | 0 | 5 | 1 | 0 | 0 |
| this pass | 0 | 5 | 1 | 0 | 0 |

No new finding. The six existing ones are the credential placeholders and the HIBP `sha1` already documented.

### 3.10.0 precision update

The taint flows above are unchanged. The 3.10.0 credential fixes remove three `posture/secrets` highs that were label/test-token false positives — `dvwaPage.inc.php:685` and the same `userid:2` test token in `token_library_high.php:37` and `token_library_impossible.php:40` — so DVWA is **31 = 5/12/14**. Firefly III's five `.env` placeholder highs are also gone; the remaining finding is the low HIBP `sha1`. `scripts/precision_gate.py` pins both sides: 31 on DVWA and 1 low on Firefly, with no `code/injection` or `code/rce`.

### Regression corpus

`tests/corpus/php-vulnerable` stays at `critical 4 · high 11 · medium 5 · low 12`; the pass adds no duplicate for a superglobal that is already inside the sink.

## Reproduce

```bash
git clone --depth 1 https://github.com/digininja/DVWA.git /tmp/gaara-dvwa
python3 scripts/php_audit.py /tmp/gaara-dvwa \
  --format md --host dvwa --now 2026-11-30T12:00:00Z \
  --output /tmp/dvwa.md
echo "exit=$?"   # 3, because there are high/critical findings
```

The exit code is `3` for any high or critical finding; it is not a failure.

### 3.12.0 classification update

The flows above are unchanged. Every taint finding is now `potential_vulnerability` with `validation_status: evidence_backed`: the source-to-sink path is a quoted fact, the exploit is not demonstrated. The fourteen md5 weak-hash findings are `potential_vulnerability` (not credentials), and the HIBP `sha1` lookup is `informational`. `intentional_vulnerability` remains opt-in through `scan.context: "intentional-lab"`; the DVWA path alone does not set it.

## Baseline

The pre-change reports for DVWA are stored in `docs/baseline/3.8.0/`. They are the "before" side of the table above, generated by the released 3.8.0 code. The post-integration reports for 3.9.0 are in `docs/baseline/3.9.0/`; the 3.10.0 precision measurements are in `docs/verification.md`.
