#!/usr/bin/env python3
"""Tests for secrets_scan: find the credential, never print it, do not cry wolf."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "secrets_scan.py"
sys.path.insert(0, str(ROOT / "scripts"))

import secrets_scan as ss  # noqa: E402
import validate_report as vr  # noqa: E402

AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
STRIPE_KEY = "sk_live_51H8xYzAbCdEfGhIjKlMnOpQr"


def jwt(payload: dict) -> str:
    def enc(value: dict) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(payload)}.{'a' * 43}"


ANON_KEY = jwt({"iss": "supabase", "role": "anon", "exp": 2000000000})
SERVICE_KEY = jwt({"iss": "supabase", "role": "service_role", "exp": 2000000000})
DEMO_KEY = jwt({"iss": "supabase-demo", "role": "service_role", "exp": 2000000000})


class RepoCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, content: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def run_scan(self, *args: str) -> tuple[subprocess.CompletedProcess, dict | None]:
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root), *args],
            capture_output=True, text=True, timeout=120, check=False,
        )
        payload = None
        if "--format" not in args:
            try:
                payload = json.loads(completed.stdout)
            except json.JSONDecodeError:
                payload = None
        return completed, payload


class DetectionTests(RepoCase):
    def test_compose_default_credentials(self) -> None:
        self.write("compose.yml", "services:\n  db:\n    environment:\n      - MYSQL_ROOT_PASSWORD=dvwa\n      - MYSQL_PASSWORD=p@ssw0rd\n      - MYSQL_USER=dvwa\n      - MYSQL_DATABASE=dvwa\n")
        _, payload = self.run_scan()
        findings = payload["findings"]
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["observations"]["credential_type"] == "default_credential" for f in findings))
        self.assertTrue(all(f["severity"] == "low" for f in findings))

    def test_compose_map_literal_credential(self) -> None:
        self.write("compose.yaml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: Sup3rS3cretValue\n")
        _, payload = self.run_scan()
        self.assertEqual(len(payload["findings"]), 1)
        finding = payload["findings"][0]
        self.assertEqual(finding["observations"]["credential_type"], "generic_credential")
        self.assertEqual(finding["severity"], "medium")

    def test_compose_quoted_map_value_is_reported_once(self) -> None:
        self.write("compose.yaml", 'services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: "Sup3rS3cretValue"\n')
        _, payload = self.run_scan()
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["observations"]["credential_type"], "generic_credential")

    def test_compose_non_credentials_and_interpolation_are_ignored(self) -> None:
        self.write("compose.yml", "services:\n  db:\n    environment:\n      MYSQL_USER=dvwa\n      MYSQL_DATABASE=dvwa\n      DB_SERVER=db\n      MYSQL_PASSWORD=${DB_PASSWORD}\n")
        _, payload = self.run_scan()
        self.assertEqual(payload["findings"], [])

    def test_aws_key_is_reported_and_the_value_never_appears(self) -> None:
        self.write("config.js", f"const k = '{AWS_KEY}';\n")
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 3, completed.stderr)
        self.assertEqual(payload["summary"]["counts"]["high"], 1)
        finding = payload["findings"][0]
        self.assertEqual(finding["category"], "code/secret-committed")
        self.assertEqual(finding["origin"], "script")
        self.assertNotIn(AWS_KEY, completed.stdout)
        self.assertNotIn(AWS_KEY, completed.stderr)
        self.assertEqual(finding["evidence"][0]["locator"], "line 1")

    def test_output_passes_the_report_validator(self) -> None:
        self.write("config.js", f"const k = '{AWS_KEY}';\n")
        _, payload = self.run_scan()
        errors, _ = vr.validate_report(payload)
        self.assertEqual(errors, [])

    def test_private_key_block_is_critical(self) -> None:
        self.write("deploy/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "A" * 200 + "\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 3)
        self.assertEqual(payload["summary"]["counts"]["critical"], 1)

    def test_private_key_body_is_never_printed(self) -> None:
        """A PEM header alone is not the secret, and printing the body is a leak.

        Keys written inside source are one line with escaped newlines, so a
        header-only match left the base64 body — and the END marker — in the
        cited excerpt. The span has to cover the block.
        """
        body = ("MIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8"
                "iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx")
        tail = "Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8="
        key = (f"-----BEGIN RSA PRIVATE KEY-----\\r\\n{body}\\r\\n"
               f"-----END RSA PRIVATE KEY-----")
        self.write("lib/insecurity.ts", f"const privateKey = '{key}'\n")
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 3)
        excerpt = payload["findings"][0]["evidence"][0]["excerpt"]
        self.assertIn("[REDACTED:private key block]", excerpt)
        self.assertNotIn("PRIVATE KEY", excerpt)
        self.assertNotIn(body[:32], excerpt)
        self.assertNotIn(tail, completed.stdout)

    def test_two_different_keys_are_two_findings(self) -> None:
        """The header is shared by every RSA key; the fingerprint must not be."""
        first = "-----BEGIN RSA PRIVATE KEY-----\\nAAAABBBBCCCCDDDD" + "A" * 40 + "\\n-----END RSA PRIVATE KEY-----"
        second = "-----BEGIN RSA PRIVATE KEY-----\\nEEEEFFFFGGGGHHHH" + "B" * 40 + "\\n-----END RSA PRIVATE KEY-----"
        self.write("a.ts", f"const k = '{first}'\n")
        self.write("b.ts", f"const k = '{second}'\n")
        _, payload = self.run_scan()
        keys = [f for f in payload["findings"] if f["title"] == "Committed private key block"]
        self.assertEqual(len(keys), 2)

    def test_truncated_key_does_not_print_what_follows(self) -> None:
        """A key cut off before its END marker is still a key, still redacted."""
        self.write("lib/truncated.ts",
                   "const k = '-----BEGIN RSA PRIVATE KEY-----\\r\\n" + "SECRETBODY0123456789" + "A" * 20 + "'\n")
        self.write("lib/other.ts",
                   "const k = '-----BEGIN RSA PRIVATE KEY-----\\r\\n" + "DIFFERENTBODY9876" + "B" * 20 + "'\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 3, completed.stderr)
        keys = [f for f in payload["findings"] if f["title"] == "Committed private key block"]
        self.assertEqual(len(keys), 2)
        for finding in keys:
            excerpt = finding["evidence"][0]["excerpt"]
            self.assertIn("[REDACTED:private key block]", excerpt)
            self.assertNotIn("BODY", excerpt)
        self.assertNotIn("SECRETBODY", completed.stdout)
        self.assertNotIn("DIFFERENTBODY", completed.stdout)

    def test_multiline_keys_are_told_apart_by_their_body(self) -> None:
        """A PEM body lives on the next lines; the header is not the identity."""
        self.write("keys/first.pem",
                   "-----BEGIN RSA PRIVATE KEY-----\nAAAABBBBCCCCDDDD\nEEEEFFFFGGGGHHHH\n")
        self.write("keys/second.pem",
                   "-----BEGIN RSA PRIVATE KEY-----\nIIIIJJJJKKKKLLLL\nMMMMNNNNOOOOPPPP\n")
        _, payload = self.run_scan()
        keys = [f for f in payload["findings"] if f["title"] == "Committed private key block"]
        self.assertEqual(len(keys), 2)

    def test_the_same_multiline_key_twice_is_one_finding(self) -> None:
        block = "-----BEGIN RSA PRIVATE KEY-----\n" + "A" * 80 + "\n"
        self.write("keys/one.pem", block)
        self.write("backup/two.pem", block)
        _, payload = self.run_scan()
        keys = [f for f in payload["findings"] if f["title"] == "Committed private key block"]
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]["observations"]["occurrences"], 2)

    def test_same_secret_twice_is_one_finding_with_two_locations(self) -> None:
        self.write("a.js", f"'{AWS_KEY}'\n")
        self.write("b.js", f"'{AWS_KEY}'\n")
        _, payload = self.run_scan()
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["observations"]["occurrences"], 2)


class NoFalsePositiveTests(RepoCase):
    def test_interpolated_database_uris_are_placeholders(self) -> None:
        self.write("app.go", 'a := "postgres://${DB_USER}:${DB_PASS}@localhost:5432/app"\n'
                   'b := "postgres://user:${DB_PASSWORD}@db.internal/app"\n')
        _, payload = self.run_scan()
        self.assertEqual(payload["findings"], [])

    def test_database_uri_examples_are_skipped_only_in_example_context(self) -> None:
        examples = (
            "postgres://pqgotest:password@localhost/pqgotest?sslmode=verify-full",
            "mongodb://foo:bar@localhost:27017",
            "mongodb://user:pwd@localhost:27017",
            "postgres://bob:secret@1.2.3.4:5432/mydb?sslmode=verify-full",
        )
        for index, uri in enumerate(examples):
            self.write(f"vendor/example{index}.go", f'uri := "{uri}"\n')
        _, payload = self.run_scan()
        self.assertEqual(payload["findings"], [])

    def test_real_database_credentials_remain_reported_and_redacted(self) -> None:
        uri = "postgres://app:S3cureR4nd0m@db.internal:5432/app"
        self.write("app.go", f'uri := "{uri}"\n')
        _, payload = self.run_scan()
        finding = next(item for item in payload["findings"]
                       if item["title"] == "Committed connection string with an inline password")
        excerpt = finding["evidence"][0]["excerpt"]
        self.assertIn("[REDACTED:connection string with an inline password]", excerpt)
        self.assertNotIn("S3cureR4nd0m", excerpt)

    def test_weak_real_and_percent_encoded_database_credentials(self) -> None:
        # The .example host is already covered by the older whole-URI placeholder rule; this case uses a real-looking host.
        self.write("weak.go", 'uri := "postgres://admin:password@db.prod.internal/app"\n')
        self.write("encoded.go", 'uri := "postgres://foo:p%40ssword@localhost/db"\n')
        _, payload = self.run_scan()
        connection_findings = [item for item in payload["findings"]
                               if item["title"] == "Committed connection string with an inline password"]
        self.assertEqual(len(connection_findings), 1)

    def test_non_placeholder_database_password_is_reported(self) -> None:
        self.write("mongo.go", 'uri := "mongodb://reader:hunter2Xyz@10.0.0.5:27017/prod"\n')
        _, payload = self.run_scan()
        self.assertTrue(any(item["title"] == "Committed connection string with an inline password"
                            for item in payload["findings"]))

    def test_env_example_placeholder_is_not_a_finding(self) -> None:
        self.write(".env.example", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(payload["findings"], [])

    def test_placeholder_assignment_is_not_a_finding(self) -> None:
        self.write("app.py", 'password = "changeme123456"\napi_key = "your-key-here"\n')
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])

    def test_comment_mentioning_password_is_not_a_finding(self) -> None:
        self.write("app.py", "# the password is stored in the vault, never here\n")
        _, payload = self.run_scan()
        self.assertEqual(payload["findings"], [])

    def test_supabase_anon_key_is_public_by_design(self) -> None:
        self.write("lib/supabase.ts",
                   f'export const url = "https://x.supabase.co"\n'
                   f'export const anonKey = "{ANON_KEY}"\n')
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])
        self.assertEqual(payload["findings"], [])
        self.assertTrue(any("public by design" in item
                            for item in payload["summary"]["coverage"]["not_evaluated"]))

    def test_next_public_variable_is_not_a_leak(self) -> None:
        self.write("next.config.js",
                   'const k = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY\n')
        _, payload = self.run_scan()
        self.assertEqual(payload["findings"], [])

    def test_test_fixtures_are_skipped_by_default(self) -> None:
        self.write("tests/test_auth.js", f"const k = '{AWS_KEY}';\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(payload["findings"], [])
        self.assertGreaterEqual(payload["summary"]["coverage"]["files_skipped"], 1)
        self.assertEqual(payload["summary"]["coverage"]["files_skipped_tests"], 1)

        completed, payload = self.run_scan("--include-tests")
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["severity"], "low")


class DeclaredCoverageTests(RepoCase):
    def test_clean_repository_does_not_claim_safety(self) -> None:
        self.write("app.js", "export const hello = () => 'hi';\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(payload["summary"]["verdict"], "stable")
        self.assertEqual(payload["findings"], [])
        self.assertGreaterEqual(len(payload["summary"]["coverage"]["not_evaluated"]), 4)
        text = json.dumps(payload).lower()
        for claim in ("is secure", "is clean", "no secrets", "no risk"):
            self.assertNotIn(claim, text)

    def test_git_history_is_declared_as_not_scanned(self) -> None:
        _, payload = self.run_scan()
        self.assertFalse(payload["summary"]["coverage"]["git_history_scanned"])
        self.assertTrue(any("git history" in item
                            for item in payload["summary"]["coverage"]["not_evaluated"]))

    def test_service_role_key_is_reported_as_medium_confidence(self) -> None:
        self.write("src/admin.ts", f'export const key = "{SERVICE_KEY}"\n')
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 3)
        finding = payload["findings"][0]
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["confidence"], "medium")
        self.assertIn("false_positive_notes", finding)


class EnvFileTests(RepoCase):
    def test_env_not_ignored_is_a_config_finding_and_content_is_not_read(self) -> None:
        self.write(".env", f"STRIPE_SECRET={STRIPE_KEY}\n")
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 0, completed.stdout)
        self.assertEqual(len(payload["findings"]), 1)
        finding = payload["findings"][0]
        self.assertEqual(finding["category"], "code/insecure-config")
        self.assertEqual(finding["severity"], "medium")
        self.assertNotIn(STRIPE_KEY, completed.stdout)

    def test_env_covered_by_gitignore_is_not_reported(self) -> None:
        self.write(".gitignore", ".env\n")
        self.write(".env", f"STRIPE_SECRET={STRIPE_KEY}\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(payload["findings"], [])

    def test_tracked_env_is_a_high_finding_and_its_values_are_scanned(self) -> None:
        self.write(".env", f"STRIPE_SECRET={STRIPE_KEY}\n")
        subprocess.run(["git", "add", "-f", ".env"], cwd=self.root, check=True)
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 3)
        titles = {item["title"] for item in payload["findings"]}
        self.assertIn("A .env file is tracked by the repository", titles)
        self.assertTrue(any("Stripe" in title for title in titles), titles)
        self.assertNotIn(STRIPE_KEY, completed.stdout)


class UnitTests(unittest.TestCase):
    def test_placeholder_variants(self) -> None:
        for value in ("env(SECRET_VALUE)", "[username]", "{placeholder}"):
            self.assertTrue(ss.is_placeholder(value), value)

    def test_snake_case_generic_values_are_ignored(self) -> None:
        hits = {}
        ss.scan_text(Path("x.py"), "password = 'password_invalid'\naccess_token = 'access_token_expired'\npassword = 'Xk9#mQ2!vB7@nL4$'", hits, example=False)
        self.assertEqual(len(hits), 1)

    def test_pem_body_plausibility(self) -> None:
        body = "A" * 220
        self.assertTrue(ss.plausible_key_body("-----BEGIN PRIVATE KEY-----\\n" + body))
        self.assertFalse(ss.plausible_key_body("-----BEGIN PRIVATE KEY-----"))
        self.assertFalse(ss.plausible_key_body("-----BEGIN PRIVATE KEY-----\\n..."))

    def test_supabase_key_rules_and_demo_claims(self) -> None:
        hits = {}
        ss.scan_text(Path("x.ts"), "sb_publishable_" + "A1b2" * 5 + "\n" +
                     "sb_secret_" + "Z9x8" * 5 + "\n" + DEMO_KEY, hits, example=False)
        self.assertEqual([hit.rule for hit in hits.values()], ["supabase-secret-key", "supabase-service-role"])
        demo = next(hit for hit in hits.values() if hit.rule == "supabase-service-role")
        self.assertEqual(demo.severity, "low")
        self.assertIn("default demo secret", demo.note)

    def test_supabase_keys_are_not_duplicate_generic_findings(self) -> None:
        hits = {}
        ss.scan_text(Path("x.ts"),
                     "api_key: 'sb_publishable_ltaNA7nnVozoSCOcZIjg'\n"
                     "api_key: 'sb_secret_8I4SeAbCdEfGhIjKlMn'\n",
                     hits, example=False)
        self.assertEqual([hit.rule for hit in hits.values()], ["supabase-secret-key"])

    def test_placeholder_detection(self) -> None:
        for value in ("changeme", "your-key", "xxxxxxxxxxxx", "${API_KEY}",
                      "AKIAIOSFODNN7EXAMPLE", "<insert>", "process.env.TOKEN"):
            self.assertTrue(ss.is_placeholder(value), value)
        for value in (AWS_KEY, STRIPE_KEY, "a8f5f167f44f4964e6c998dee827110c"):
            self.assertFalse(ss.is_placeholder(value), value)

    def test_markdown_never_contains_the_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "a.js").write_text(f"const k = '{STRIPE_KEY}'\n", encoding="utf-8")
            completed = subprocess.run(
                [sys.executable, str(SCRIPT), str(root), "--format", "md"],
                capture_output=True, text=True, timeout=120, check=False)
            self.assertNotIn(STRIPE_KEY, completed.stdout)
            self.assertNotIn("51H8xYz", completed.stdout)
            self.assertIn("REDACTED", completed.stdout)


if __name__ == "__main__":
    unittest.main()
