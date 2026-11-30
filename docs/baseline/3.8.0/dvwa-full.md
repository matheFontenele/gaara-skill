# PHP code audit — dvwa-baseline

**Verdict:** attention
**When:** 2026-11-30T12:00:00Z
**Sources:** /tmp/gaara-baseline/DVWA
**Files:** 169 PHP, 2 configuration; 12965 lines read
**Security findings:** critical 0 · high 5 · medium 14 · low 0

**In one sentence:** 19 security finding(s); the most severe is “Literal credential in the code: MYSQL_PASS”.

## Findings

### [HIGH] Literal credential in the code: MYSQL_PASS (F-001)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/dvwa/includes/dvwaPage.inc.php` line 685: `$MYSQL_PASS       = '[REDACTED]' . ( ($_DVWA[ 'db_password' ] != "" ) ? '******' : '*blank*' ) . '</em>';`
- **Impact:** Credential readable in the code/repository; anyone with access to the code can use it to authenticate to the service.
- **Recommendation:** rotate-credential (requires your approval; nothing was changed)
- **False positive:** The value may be an unrecognized placeholder or an already revoked credential.
- **Not observed:** the value was not tested against the service

### [HIGH] Literal credential in the code: token (F-002)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/cryptography/source/token_library_high.php` line 37: ` $token=[REDACTED];`
- **Impact:** Credential readable in the code/repository; anyone with access to the code can use it to authenticate to the service.
- **Recommendation:** rotate-credential (requires your approval; nothing was changed)
- **False positive:** The value may be an unrecognized placeholder or an already revoked credential.
- **Not observed:** the value was not tested against the service

### [HIGH] Literal credential in the code: token (F-003)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/cryptography/source/token_library_impossible.php` line 40: ` $token=[REDACTED];`
- **Impact:** Credential readable in the code/repository; anyone with access to the code can use it to authenticate to the service.
- **Recommendation:** rotate-credential (requires your approval; nothing was changed)
- **False positive:** The value may be an unrecognized placeholder or an already revoked credential.
- **Not observed:** the value was not tested against the service

### [HIGH] File upload without visible validation (F-004)

- **Category:** `code/upload`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/upload/source/low.php` line 9: ` if( !move_uploaded_file( $_FILES[ 'uploaded' ][ 'tmp_name' ], $target_path ) ) {`
- **Impact:** The upload name/content reaches the destination; if the directory allows execution, it can become a webshell.
- **Recommendation:** investigate
- **False positive:** The extension/MIME may be validated in another file or on the server; confirm before treating it as exploitable.
- **Not observed:** the extension/MIME validation and the directory permissions were not assessed

### [HIGH] File upload without visible validation (F-005)

- **Category:** `code/upload`
- **Confidence:** medium
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/upload/source/medium.php` line 18: `  if( !move_uploaded_file( $_FILES[ 'uploaded' ][ 'tmp_name' ], $target_path ) ) {`
- **Impact:** The upload name/content reaches the destination; if the directory allows execution, it can become a webshell.
- **Recommendation:** investigate
- **False positive:** The extension/MIME may be validated in another file or on the server; confirm before treating it as exploitable.
- **Not observed:** the extension/MIME validation and the directory permissions were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-006)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/login.php` line 27: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-007)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/high.php` line 16: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-008)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/impossible.php` line 16: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-009)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/low.php` line 9: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-010)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/brute/source/medium.php` line 11: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-011)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/high.php` line 27: `   $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-012)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/impossible.php` line 14: ` $pass_new  = md5( $pass_new );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/impossible.php` line 19: ` $pass_conf = md5( $pass_conf );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/impossible.php` line 24: ` $pass_curr = md5( $pass_curr );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-013)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/low.php` line 57: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-014)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/captcha/source/medium.php` line 65: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-015)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/high.php` line 39: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-016)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/impossible.php` line 15: ` $pass_curr = md5( $pass_curr );`
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/impossible.php` line 29: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-017)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/low.php` line 12: `  $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-018)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/source/medium.php` line 14: `   $pass_new = md5( $pass_new );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

### [MEDIUM] Fast hash used on a password: md5 (F-019)

- **Category:** `posture/secrets`
- **Confidence:** high
- **Evidence:**
  - `/tmp/gaara-baseline/DVWA/vulnerabilities/csrf/test_credentials.php` line 19: ` $pass = md5( $pass );`
- **Impact:** Fast hash without an adequate salt; leaked passwords can be cracked quickly. Prefer password_hash/password_verify.
- **Recommendation:** investigate
- **False positive:** Confirm whether the variable is really a password and not a checksum.
- **Not observed:** the storage and the password policy were not assessed

## Not observed

- lexical and pattern analysis: it does not run the code or follow flow between files
- it does not assess business logic, access control, server configuration or transitive dependencies
- effective runtime version not confirmed; run php -i / php-fpm -i on the server, and runtime_check.py for the declared version and its CVEs

> Read-only audit. No file was changed.

