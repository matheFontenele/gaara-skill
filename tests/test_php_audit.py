"""Tests for the static PHP auditor (php_audit.py).

Cover the Batch 4 acceptance criterion:
- the vulnerable sample has every known pattern detected;
- the clean sample produces zero findings, including in comments/strings;
- secrets do not leak into the default report;
- the finding-schema.md contract is respected.

Run:
    python3 -m unittest discover -s tests -p "test_*.py" -v
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "php_audit.py"
VULNERABLE = ROOT / "tests" / "corpus" / "php-vulnerable"
CLEAN = ROOT / "tests" / "corpus" / "php-clean"
NOW = "2026-10-24T23:00:00Z"
SCAN_ID = "gaara-20261024-0004"

spec = importlib.util.spec_from_file_location("php_audit", SCRIPT)
php_audit = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules["php_audit"] = php_audit
spec.loader.exec_module(php_audit)


def write(path: Path, content: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mode is not None:
        path.chmod(mode)


def run(*args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def run_json(path: Path, *args: str) -> tuple[dict, subprocess.CompletedProcess[str]]:
    proc = run(str(path), "--now", NOW, "--scan-id", SCAN_ID, *args)
    if proc.returncode not in (0, 3):
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout), proc


class PhpAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # .env is a test fixture kept out of version control: it is
        # recreated so that a clean clone can run the suite without depending
        # on a local file. The mode is part of the permission test.
        env_path = VULNERABLE / ".env"
        if not env_path.exists():
            env_path.write_text(
                "APP_ENV=production\n"
                "DB_PASSWORD=EnvSecret123\n"
                "API_TOKEN=abcdef1234567890\n",
                encoding="utf-8",
            )
        env_path.chmod(0o644)

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gaara-php-audit-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.tmp)], check=False))

    # -------------------------------------------------------------- acceptance

    def test_vulnerable_tree_is_detected(self) -> None:
        result, proc = run_json(VULNERABLE)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertEqual(result["summary"]["verdict"], "incident")
        # The corpus `.env` is a local fixture that git ignores, so its two
        # credentials are scored as medium ("local environment file"); the
        # remaining high secrets live in files that are part of the tree.
        self.assertEqual(result["summary"]["counts"],
                         {"critical": 4, "high": 11, "medium": 5, "low": 12})
        # Migration blockers are findings under the contract, but not security
        # findings: the summary separates them so the headline is about risk.
        self.assertEqual(result["summary"]["security_counts"],
                         {"critical": 4, "high": 11, "medium": 5, "low": 0})
        self.assertEqual(result["summary"]["migration_work"]["occurrences"], 12)
        categories = {item["category"] for item in result["findings"]}
        for expected in ("code/rce", "code/injection", "code/upload", "posture/secrets",
                         "posture/permissions", "legacy/eol-runtime", "legacy/migration-blocker"):
            self.assertIn(expected, categories)

    def test_clean_tree_has_zero_findings(self) -> None:
        result, proc = run_json(CLEAN)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(result["summary"]["verdict"], "stable")
        self.assertEqual(result["findings"], [])
        self.assertEqual(sum(result["summary"]["counts"].values()), 0)

    def test_all_migration_symbols_are_detected(self) -> None:
        result, _ = run_json(VULNERABLE)
        symbols = {
            item["observations"].get("symbol")
            for item in result["findings"]
            if item["category"] == "legacy/migration-blocker"
        }
        expected = {
            "$HTTP_RAW_POST_DATA", "curly-offset", "ereg", "mysql_connect",
            "mysql_query", "split", "mcrypt_encrypt", "__autoload",
            "create_function", "each", "get_magic_quotes_gpc", "money_format",
        }
        self.assertTrue(expected.issubset(symbols), expected - symbols)

    def test_dangerous_patterns_are_detected(self) -> None:
        result, _ = run_json(VULNERABLE)
        titles = " | ".join(item["title"] for item in result["findings"])
        for expected in (
            "eval", "system", "Deserialization", "preg_replace",
            "file inclusion", "extracted", "SQL query", "File upload",
        ):
            self.assertIn(expected, titles)

    def test_sql_sink_is_not_duplicated_as_migration(self) -> None:
        result, _ = run_json(VULNERABLE)
        migration_sources = {
            Path(item["evidence"][0]["source"]).name
            for item in result["findings"]
            if item["category"] == "legacy/migration-blocker"
            and item["observations"].get("symbol") == "mysql_query"
        }
        self.assertNotIn("index.php", migration_sources)

    def test_multiple_include_lines_are_aggregated(self) -> None:
        result, _ = run_json(VULNERABLE)
        finding = next(
            item for item in result["findings"]
            if item["category"] == "code/injection" and "file inclusion" in item["title"]
        )
        self.assertEqual([ev["locator"] for ev in finding["evidence"]], ["line 4", "line 5"])
        self.assertEqual(finding["observations"]["occurrences"], 2)

    # ------------------------------------------------------------- segredos

    def test_secrets_are_redacted_by_default(self) -> None:
        _, proc = run_json(VULNERABLE)
        for secret in (
            "ConfigSecret123", "LegacyDbPass", "EnvSecret123",
            "SuperSecretDocker", "KeySecret456", "TokenSecret789",
        ):
            self.assertNotIn(secret, proc.stdout)

    def test_secret_excerpts_mark_redaction(self) -> None:
        result, _ = run_json(VULNERABLE)
        secrets = [item for item in result["findings"]
                   if item["category"] == "posture/secrets"
                   and ("Literal credential" in item["title"] or "Private key" in item["title"])]
        self.assertTrue(secrets)
        for item in secrets:
            self.assertTrue(item["evidence"][0]["redacted"])
            self.assertIn("[REDACTED]", item["evidence"][0]["excerpt"])

    def test_redact_off_requires_reason_and_shows_raw(self) -> None:
        missing = run(str(VULNERABLE), "--redact", "off")
        self.assertEqual(missing.returncode, 2)
        proc = run(str(VULNERABLE), "--redact", "off",
                   "--redact-off-reason", "authorized forensics",
                   "--now", NOW, "--scan-id", SCAN_ID)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertIn("ConfigSecret123", proc.stdout)
        result = json.loads(proc.stdout)
        secret = next(item for item in result["findings"]
                      if "db_pass" in item["title"])
        self.assertFalse(secret["evidence"][0]["redacted"])

    def test_private_key_is_detected_without_leaking_material(self) -> None:
        root = self.tmp / "keys"
        write(root / "deploy.pem",
              "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsegredo\n-----END RSA PRIVATE KEY-----\n")
        result, proc = run_json(root)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        finding = next(item for item in result["findings"]
                       if "Private key" in item["title"])
        self.assertEqual(finding["severity"], "critical")
        self.assertTrue(finding["evidence"][0]["redacted"])
        self.assertNotIn("MIIEowIBAAKCAQEAsegredo", proc.stdout)

        off = run(str(root), "--redact", "off",
                  "--redact-off-reason", "authorized forensics",
                  "--now", NOW, "--scan-id", SCAN_ID)
        self.assertEqual(off.returncode, 3, off.stderr)
        self.assertNotIn("MIIEowIBAAKCAQEAsegredo", off.stdout)
        off_finding = next(item for item in json.loads(off.stdout)["findings"]
                           if "Private key" in item["title"])
        self.assertTrue(off_finding["evidence"][0]["redacted"])

    def test_env_permissions(self) -> None:
        root = self.tmp / "env"
        write(root / ".env", "DB_PASSWORD=Secret123\n", mode=0o644)
        result, _ = run_json(root)
        self.assertTrue(any(item["category"] == "posture/permissions"
                            for item in result["findings"]))
        (root / ".env").chmod(0o600)
        result, _ = run_json(root)
        self.assertFalse(any(item["category"] == "posture/permissions"
                             for item in result["findings"]))

    # ------------------------------------------------ onde o segredo circula

    def _git_repo(self, name: str, *added: str) -> Path:
        root = self.tmp / name
        root.mkdir()
        subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
        for relative in added:
            subprocess.run(["git", "-C", str(root), "add", relative],
                           check=True, capture_output=True)
        return root

    @unittest.skipUnless(shutil.which("git"), "git is required to classify tracked files")
    def test_tracked_env_file_is_a_committed_credential(self) -> None:
        # The leak that matters is the one that travels with the repository.
        # PHASE 1: a real token in a tracked example file must stay high and say
        # why: every clone already has it.
        root = self.tmp / "tracked"
        root.mkdir()
        write(root / ".env.example", "BROWSERLESS_TOKEN=realvalue0123456789\n")
        subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(root), "add", ".env.example"],
                       check=True, capture_output=True)
        result, proc = run_json(root)
        finding = next(item for item in result["findings"]
                       if item["category"] == "posture/secrets")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["observations"]["tracked"], True)
        self.assertIn("tracked environment file", finding["title"])
        self.assertIn("committed to the repository", finding["impact"])
        self.assertEqual(proc.returncode, 3)

    @unittest.skipUnless(shutil.which("git"), "git is required to classify tracked files")
    def test_untracked_env_file_is_local_exposure(self) -> None:
        # A local .env is a real exposure of this host, not a repository leak:
        # the same severity as a committed one would inflate the headline.
        root = self._git_repo("untracked")
        write(root / ".env", "DB_PASSWORD=Secret123\n")
        result, _ = run_json(root)
        finding = next(item for item in result["findings"]
                       if item["category"] == "posture/secrets")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["observations"]["tracked"], False)
        self.assertIn("local environment file", finding["title"])
        self.assertTrue(any("git history was not checked" in note
                            for note in finding["not_observed"]))

    def test_unknown_git_state_is_declared_not_guessed(self) -> None:
        # Outside a repository the tool cannot know, so it must not pick a side.
        root = self.tmp / "nogit"
        write(root / ".env", "DB_PASSWORD=Secret123\n")
        result, _ = run_json(root)
        finding = next(item for item in result["findings"]
                       if item["category"] == "posture/secrets")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["observations"]["tracked"], "unknown")
        self.assertIn("Literal credential in the environment file", finding["title"])
        self.assertTrue(any("git is unavailable" in note
                            for note in finding["not_observed"]))

    # --------------------------------------------------------------- configuration

    def test_eol_signals_from_composer_and_dockerfile(self) -> None:
        result, _ = run_json(VULNERABLE)
        eol = [item for item in result["findings"] if item["category"] == "legacy/eol-runtime"]
        self.assertEqual(len(eol), 2)
        versions = {version for item in eol for version in item["observations"]["versions"]}
        self.assertIn("5.6", versions)
        sources = {Path(item["evidence"][0]["source"]).name for item in eol}
        self.assertEqual(sources, {"Dockerfile", "composer.json"})

    def test_php_version_file(self) -> None:
        root = self.tmp / "version"
        write(root / ".php-version", "7.4\n")
        result, _ = run_json(root)
        finding = next(item for item in result["findings"]
                       if item["category"] == "legacy/eol-runtime")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("7.4", finding["observations"]["versions"])

    def test_tool_versions_file(self) -> None:
        root = self.tmp / "tools"
        write(root / ".tool-versions", "php 5.6.40\nnodejs 20.0.0\n")
        result, _ = run_json(root)
        finding = next(item for item in result["findings"]
                       if item["category"] == "legacy/eol-runtime")
        self.assertEqual(finding["severity"], "critical")

    def test_classify_constraint(self) -> None:
        self.assertEqual(php_audit.classify_constraint(">=5.6 <7.0"), ("critical", "5.6"))
        self.assertEqual(php_audit.classify_constraint("^7.4"), ("high", "7.4"))
        self.assertEqual(php_audit.classify_constraint("7.4.*"), ("high", "7.4"))
        self.assertEqual(php_audit.classify_constraint("5.6.40"), ("critical", "5.6.40"))
        self.assertIsNone(php_audit.classify_constraint(">=8.2"))
        self.assertIsNone(php_audit.classify_constraint(">=7.4"))
        self.assertIsNone(php_audit.classify_constraint(">=5.6"))
        self.assertIsNone(php_audit.classify_constraint("^8.1"))
        self.assertIsNone(php_audit.classify_constraint("^7.4 || ^8.0"))

    # ------------------------------------------------------------- FP / vendor

    def test_vendor_is_ignored_by_default_and_included_on_request(self) -> None:
        clean, _ = run_json(CLEAN)
        self.assertEqual(clean["findings"], [])
        with_vendor, proc2 = run_json(CLEAN, "--include-vendor")
        self.assertEqual(proc2.returncode, 3, proc2.stderr)
        categories = {item["category"] for item in with_vendor["findings"]}
        self.assertEqual(categories, {"code/rce", "code/injection"})
        self.assertTrue(any("vendor" in item["evidence"][0]["source"]
                            for item in with_vendor["findings"]))

    def test_comments_and_strings_do_not_trigger(self) -> None:
        result, _ = run_json(CLEAN)
        self.assertEqual(result["findings"], [])
        masked, strings = php_audit.lex_php(
            "<?php\n// eval($_POST['x']);\n$doc = 'mysql_query(';\n$ok = 1;\n"
        )
        self.assertNotIn("eval", masked)
        self.assertNotIn("mysql_query", masked)
        self.assertIn("mysql_query", " ".join(value for value, _ in strings))

    # ------------------------------------------- migration is not a vulnerability

    def test_migration_work_is_counted_apart_from_security(self) -> None:
        result, _ = run_json(VULNERABLE)
        migration = [item for item in result["findings"]
                     if item["category"] == "legacy/migration-blocker"]
        self.assertTrue(migration)
        self.assertTrue(all(item["severity"] == "low" for item in migration))
        work = result["summary"]["migration_work"]
        self.assertEqual(work["occurrences"], len(migration))
        self.assertIn("mysql_query", work["symbols"])
        # The verdict is decided by risk, not by the size of the migration.
        self.assertNotIn("legacy/migration-blocker", result["summary"]["security_counts"])

    def test_markdown_separates_migration_from_findings(self) -> None:
        proc = run(str(VULNERABLE), "--format", "md",
                   "--now", NOW, "--scan-id", SCAN_ID)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertIn("**Security findings:**", proc.stdout)
        self.assertIn("**Migration work:**", proc.stdout)
        self.assertIn("## Migration work (not a vulnerability)", proc.stdout)
        # No migration blocker is presented as a finding of its own.
        self.assertNotIn("### [LOW] Function removed in PHP", proc.stdout)

    # ------------------------------------------------------ credential false positives

    def test_constant_families_are_not_credentials(self) -> None:
        """PHPExcel's `TOKEN_SUBTYPE_*` constants are integers, not tokens.

        A name that merely starts with a credential word names a category. In
        one legacy tree, 22 of 24 "literal credentials" were these constants.
        """
        body = "<?php\n" + "".join(
            f"const TOKEN_SUBTYPE_{name} = {index};\n"
            for index, name in enumerate(
                ("NONE", "RANGE", "LIST", "BASE", "RANGE_LIST", "VALUE", "FORMULA")
            )
        )
        write(self.tmp / "phpexcel.php", body)
        result, _ = run_json(self.tmp)
        self.assertEqual([item for item in result["findings"]
                          if item["category"] == "posture/secrets"], [])

    def test_short_or_numeric_values_are_not_credentials(self) -> None:
        write(self.tmp / "weak.php",
              "<?php\n"
              "$api_token = '1';\n"
              "$secret = 'true';\n"
              "$app_key = '12345678';\n")
        result, _ = run_json(self.tmp)
        self.assertEqual([item for item in result["findings"]
                          if item["category"] == "posture/secrets"], [])

    def test_a_hard_coded_default_password_is_still_a_finding(self) -> None:
        """The length floor must not silence a weak default password."""
        write(self.tmp / "rotate.php",
              "<?php\n"
              "const DEFAULT_PASSWORD = '1234';\n")
        result, _ = run_json(self.tmp)
        secrets = [item for item in result["findings"]
                   if item["category"] == "posture/secrets"]
        self.assertEqual(len(secrets), 1)
        self.assertIn("DEFAULT_PASSWORD", secrets[0]["title"])

    def test_a_real_value_is_still_a_finding(self) -> None:
        write(self.tmp / "conn.php",
              "<?php\n"
              "$db_pass = 'Sup3rS3cretValue';\n")
        result, _ = run_json(self.tmp)
        secrets = [item for item in result["findings"]
                   if item["category"] == "posture/secrets"]
        self.assertEqual(len(secrets), 1)
        self.assertEqual(secrets[0]["severity"], "high")

    def test_display_labels_and_test_tokens_are_not_credentials(self) -> None:
        """DVWA's setup page and its cryptography tokens are not secrets.

        `$MYSQL_PASS = 'Database password: <em>' . ...` is a display label, and
        `$token = "userid:2"` is test material in a deliberately vulnerable lab.
        Both were reported as literal credentials in the 3.9.0 run.
        """
        write(self.tmp / "labels.php",
              "<?php\n"
              "$MYSQL_PASS = 'Database password: <em>' . '******' . '</em>';\n"
              "$token = \"userid:2\";\n")
        result, _ = run_json(self.tmp)
        self.assertEqual([item for item in result["findings"]
                          if item["category"] == "posture/secrets"], [])

    def test_env_placeholders_are_not_credentials(self) -> None:
        """The five high `.env` findings in Firefly III were upstream placeholders."""
        write(self.tmp / ".env",
              "APP_KEY=SomeRandomStringOf32CharsExactly\n"
              "DB_PASSWORD=secret_firefly_password\n"
              "ADLDAP_PASSWORD_SYNC=false\n"
              "APP_KEY=TestTestTestTestTestTestTestTest\n")
        result, _ = run_json(self.tmp)
        self.assertEqual([item for item in result["findings"]
                          if item["category"] == "posture/secrets"], [])

    def test_sha1_in_a_hibp_lookup_is_low_and_explains_the_context(self) -> None:
        write(self.tmp / "Pwnd.php",
              "<?php\n"
              "function check($password) {\n"
              "    $hash = sha1($password);\n"
              "    $prefix = substr($hash, 0, 5);\n"
              "    $url = sprintf('https://api.pwnedpasswords.com/range/%s', $prefix);\n"
              "}\n")
        result, _ = run_json(self.tmp)
        secrets = [item for item in result["findings"]
                   if item["category"] == "posture/secrets"]
        self.assertEqual(len(secrets), 1, secrets)
        finding = secrets[0]
        self.assertEqual(finding["severity"], "low")
        self.assertIn("lookup", finding["title"])
        self.assertIn("k-anonymity", finding["impact"])
        self.assertIn("log", finding["false_positive_notes"])

    def test_sha1_without_lookup_context_stays_medium(self) -> None:
        write(self.tmp / "storage.php",
              "<?php\n"
              "$password = $_POST['password'];\n"
              "$hash = sha1($password);\n")
        result, _ = run_json(self.tmp)
        secrets = [item for item in result["findings"]
                   if item["category"] == "posture/secrets"]
        self.assertEqual(len(secrets), 1, secrets)
        self.assertEqual(secrets[0]["severity"], "medium")
        self.assertIn("Fast hash used on a password", secrets[0]["title"])

    def test_rce_impact_is_conditional(self) -> None:
        """Reaching a sink is not the same as executing a command."""
        write(self.tmp / "rce.php", "<?php\nsystem($_GET['cmd']);\n")
        result, _ = run_json(self.tmp)
        finding = next(item for item in result["findings"]
                       if item["category"] == "code/rce")
        self.assertIn("can lead to code or command execution", finding["impact"])
        self.assertNotIn("an attacker can run", finding["impact"])
        self.assertIn("reachability and authentication were not verified",
                      finding["not_observed"])

    # ------------------------------------------------------------- contrato

    def test_schema_validates(self) -> None:
        result, _ = run_json(VULNERABLE)
        self.assertEqual(php_audit.triage.validate(result), [])
        for item in result["findings"]:
            for evidence in item["evidence"]:
                self.assertEqual(evidence["source_type"], "code")
                self.assertTrue(evidence["locator"])

    def test_artifacts_match_file_hashes(self) -> None:
        import hashlib
        result, _ = run_json(VULNERABLE)
        artifacts = {item["path"]: item["sha256"] for item in result["scan"]["artifacts"]}
        self.assertTrue(artifacts)
        for path, digest in artifacts.items():
            self.assertEqual(hashlib.sha256(Path(path).read_bytes()).hexdigest(), digest)

    def test_deterministic_findings(self) -> None:
        first, _ = run_json(VULNERABLE)
        second, _ = run_json(VULNERABLE)
        self.assertEqual(first["findings"], second["findings"])

    def test_markdown_output(self) -> None:
        proc = run(str(VULNERABLE), "--format", "md",
                   "--now", NOW, "--scan-id", SCAN_ID)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertIn("# PHP code audit", proc.stdout)
        self.assertIn("**Verdict:** incident", proc.stdout)
        self.assertIn("Not observed", proc.stdout)
        self.assertNotIn("ConfigSecret123", proc.stdout)

    def test_output_file(self) -> None:
        output = self.tmp / "audit.json"
        proc = run(str(VULNERABLE), "--output", str(output),
                   "--now", NOW, "--scan-id", SCAN_ID)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertTrue(output.is_file())
        self.assertIsInstance(json.loads(output.read_text(encoding="utf-8")), dict)

    def test_missing_path_and_invalid_limits(self) -> None:
        missing = run(str(self.tmp / "nao-existe"))
        self.assertEqual(missing.returncode, 1)
        invalid = run(str(CLEAN), "--max-files", "0")
        self.assertEqual(invalid.returncode, 2)


if __name__ == "__main__":
    unittest.main()
