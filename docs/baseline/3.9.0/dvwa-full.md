# PHP code audit — dvwa-final

**Verdict:** incident
**When:** 2026-11-30T12:00:00Z
**Sources:** /tmp/gaara-baseline/DVWA
**Files:** 169 PHP, 2 configuration; 12965 lines read
**Security findings:** critical 5 · high 15 · medium 14 · low 0

**In one sentence:** 34 security finding(s); the most severe is “Request data reaches an execution sink through a variable: exec”.

## Findings

### [CRITICAL] Request data reaches an execution sink through a variable: exec (F-001)

- **Category:** `code/rce`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/api/src/HealthController.php` line 84: `  $input = (array) json_decode(file_get_contents('php://input'), TRUE);`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/api/src/HealthController.php` line 88: `   exec ("ping -c 4 " . $target, $output, $ret_var);`
- **Impact:** A variable that receives request data reaches a command or code sink; an attacker can run code or a command on the server.
- **Recommendation:** escalate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [CRITICAL] Request data reaches an execution sink through a variable: shell_exec (F-002)

- **Category:** `code/rce`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/high.php` line 5: ` $target = trim($_REQUEST[ 'ip' ]);`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/high.php` line 26: `  $cmd = shell_exec( 'ping  ' . $target );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/high.php` line 30: `  $cmd = shell_exec( 'ping  -c 4 ' . $target );`
- **Impact:** A variable that receives request data reaches a command or code sink; an attacker can run code or a command on the server.
- **Recommendation:** escalate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [CRITICAL] Request data reaches an execution sink through a variable: shell_exec (F-003)

- **Category:** `code/rce`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/low.php` line 5: ` $target = $_REQUEST[ 'ip' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/low.php` line 10: `  $cmd = shell_exec( 'ping  ' . $target );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/low.php` line 14: `  $cmd = shell_exec( 'ping  -c 4 ' . $target );`
- **Impact:** A variable that receives request data reaches a command or code sink; an attacker can run code or a command on the server.
- **Recommendation:** escalate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [CRITICAL] Request data reaches an execution sink through a variable: shell_exec (F-004)

- **Category:** `code/rce`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/medium.php` line 5: ` $target = $_REQUEST[ 'ip' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/medium.php` line 19: `  $cmd = shell_exec( 'ping  ' . $target );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/exec/source/medium.php` line 23: `  $cmd = shell_exec( 'ping  -c 4 ' . $target );`
- **Impact:** A variable that receives request data reaches a command or code sink; an attacker can run code or a command on the server.
- **Recommendation:** escalate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [CRITICAL] Request data reaches an execution sink through a variable: eval (F-005)

- **Category:** `code/rce`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/view_help.php` line 14: ` $id       = $_GET[ 'id' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/view_help.php` line 20: `  eval( '?>' . file_get_contents( DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/{$id}/help/help.php" ) . '<?php ' );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/view_help.php` line 22: `  eval( '?>' . file_get_contents( DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/{$id}/help/help.{$locale}.php" ) . '<?php ' );`
- **Impact:** A variable that receives request data reaches a command or code sink; an attacker can run code or a command on the server.
- **Recommendation:** escalate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] Literal credential in the code: MYSQL_PASS (F-006)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/dvwa/includes/dvwaPage.inc.php` line 685: `$MYSQL_PASS       = '[REDACTED]' . ( ($_DVWA[ 'db_password' ] != "" ) ? '******' : '*blank*' ) . '</em>';`
- **Impact:** Credential readable in the code/repository; anyone with access to the code can use it to authenticate to the service.
- **Recommendation:** rotate-credential (requires your approval; nothing was changed)
- **False positive:** The value may be an unrecognized placeholder or an already revoked credential.
- **Not observed:** the value was not tested against the service

### [HIGH] Literal credential in the code: token (F-007)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/cryptography/source/token_library_high.php` line 37: ` $token=[REDACTED];`
- **Impact:** Credential readable in the code/repository; anyone with access to the code can use it to authenticate to the service.
- **Recommendation:** rotate-credential (requires your approval; nothing was changed)
- **False positive:** The value may be an unrecognized placeholder or an already revoked credential.
- **Not observed:** the value was not tested against the service

### [HIGH] Literal credential in the code: token (F-008)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/cryptography/source/token_library_impossible.php` line 40: ` $token=[REDACTED];`
- **Impact:** Credential readable in the code/repository; anyone with access to the code can use it to authenticate to the service.
- **Recommendation:** rotate-credential (requires your approval; nothing was changed)
- **False positive:** The value may be an unrecognized placeholder or an already revoked credential.
- **Not observed:** the value was not tested against the service

### [HIGH] SQL query built from request data through a variable: mysqli_query (F-009)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/authbypass/change_user_details.php` line 26: ` $json = file_get_contents('php://input');`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/authbypass/change_user_details.php` line 48: `$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: mysqli_query (F-010)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/bac/source/low.php` line 77: `            $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR'];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/bac/source/low.php` line 81: `            mysqli_query($GLOBALS["___mysqli_ston"], $log_query);`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: mysqli_query (F-011)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/bac/source/medium.php` line 69: `            $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR'];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/bac/source/medium.php` line 73: `            mysqli_query($GLOBALS["___mysqli_ston"], $log_query);`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: mysqli_query (F-012)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/low.php` line 8: ` $pass = $_GET[ 'password' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/low.php` line 13: ` $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: ->query (F-013)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli/source/low.php` line 5: ` $id = $_REQUEST[ 'id' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli/source/low.php` line 34: `    $results = $sqlite_db_connection->query($query);`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: mysqli_query (F-014)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli/source/low.php` line 5: ` $id = $_REQUEST[ 'id' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli/source/low.php` line 11: `   $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: ->query (F-015)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/high.php` line 5: ` $id = $_COOKIE[ 'id' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/high.php` line 35: `    $results = $sqlite_db_connection->query($query);`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: mysqli_query (F-016)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/high.php` line 5: ` $id = $_COOKIE[ 'id' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/high.php` line 13: `    $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ); // Removed 'or die' to suppress mysql errors`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: ->query (F-017)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/low.php` line 5: ` $id = $_GET[ 'id' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/low.php` line 34: `    $results = $sqlite_db_connection->query($query);`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] SQL query built from request data through a variable: mysqli_query (F-018)

- **Category:** `code/injection`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/low.php` line 5: ` $id = $_GET[ 'id' ];`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/low.php` line 13: `    $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ); // Removed 'or die' to suppress mysql errors`
- **Impact:** A variable that receives request data is concatenated into a SQL query; it may allow reading or changing the database.
- **Recommendation:** investigate
- **False positive:** The flow is followed only inside this file, with a fixed list of sanitizers (intval, (int), basename, escapeshellarg, htmlspecialchars, mysqli_real_escape_string and similar). A custom validator, a prepared statement or a framework helper is not recognized and lowers the risk.
- **Not observed:** function returns, includes and framework helpers were not followed

### [HIGH] File upload without visible validation (F-019)

- **Category:** `code/upload`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/upload/source/low.php` line 9: ` if( !move_uploaded_file( $_FILES[ 'uploaded' ][ 'tmp_name' ], $target_path ) ) {`
- **Impact:** The upload name/content reaches the destination; if the directory allows execution, it can become a webshell.
- **Recommendation:** investigate
- **False positive:** The extension/MIME may be validated in another file or on the server; confirm before treating it as exploitable.
- **Not observed:** the extension/MIME validation and the directory permissions were not assessed

### [HIGH] File upload without visible validation (F-020)

- **Category:** `code/upload`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/upload/source/medium.php` line 18: `  if( !move_uploaded_file( $_FILES[ 'uploaded' ][ 'tmp_name' ], $target_path ) ) {`
- **Impact:** The upload name/content reaches the destination; if the directory allows execution, it can become a webshell.
- **Recommendation:** investigate
- **False positive:** The extension/MIME may be validated in another file or on the server; confirm before treating it as exploitable.
- **Not observed:** the extension/MIME validation and the directory permissions were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-021)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/login.php` line 27: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-022)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/high.php` line 16: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-023)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/impossible.php` line 16: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-024)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/low.php` line 9: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-025)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/medium.php` line 11: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-026)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/high.php` line 27: `   $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-027)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/impossible.php` line 14: ` $pass_new  = md5( $pass_new );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/impossible.php` line 19: ` $pass_conf = md5( $pass_conf );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/impossible.php` line 24: ` $pass_curr = md5( $pass_curr );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-028)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/low.php` line 57: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-029)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/medium.php` line 65: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-030)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/high.php` line 39: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-031)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/impossible.php` line 15: ` $pass_curr = md5( $pass_curr );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/impossible.php` line 29: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-032)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/low.php` line 12: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-033)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/medium.php` line 14: `   $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-034)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/test_credentials.php` line 19: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm the context: a fast hash is correct when it is a lookup, not storage (HIBP k-anonymity, a cache key, an ETag, a checksum). Also check whether the digested value is written to a log at debug level.
- **Not observed:** the storage and the password policy were not assessed

## Correlation

- `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/low.php`: F-012, F-024 — 2 findings in the same file
- `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli/source/low.php`: F-013, F-014 — 2 findings in the same file
- `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/high.php`: F-015, F-016 — 2 findings in the same file
- `/tmp/gaara-baseline/DVWA/vulnerabilities/sqli_blind/source/low.php`: F-017, F-018 — 2 findings in the same file

## Not observed

- lexical and pattern analysis: it does not run the code or follow flow between files
- it does not assess business logic, access control, server configuration or transitive dependencies
- effective runtime version not confirmed; run php -i / php-fpm -i on the server, and runtime_check.py for the declared version and its CVEs

> Read-only audit. No file was changed.

