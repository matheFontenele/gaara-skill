#!/usr/bin/env python3
"""Tests for app_surface: a signal to confirm, never a proven exploit."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "app_surface.py"
sys.path.insert(0, str(ROOT / "scripts"))

import app_surface as surface  # noqa: E402
import validate_report as vr  # noqa: E402

SERVICE_KEY = "eyJhbGciOiJIUzI1NiJ9.c2VydmljZV9yb2xl.sig"
ANON_KEY = "eyJhbGciOiJIUzI1NiJ9.YW5vbg.sig"

NEXT_PACKAGE = '{"name": "shop", "dependencies": {"next": "14.2.3", "react": "18.2.0"}}\n'


class AppCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, content: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def next_app(self) -> None:
        self.write("package.json", NEXT_PACKAGE)

    def run_scan(self, *args: str) -> tuple[subprocess.CompletedProcess, dict | None]:
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root), *args],
            capture_output=True, text=True, timeout=120, check=False,
        )
        payload = None
        if "--format" not in args and "--output" not in args:
            try:
                payload = json.loads(completed.stdout)
            except json.JSONDecodeError:
                payload = None
        return completed, payload


class RouteAuthTests(AppCase):
    def test_mutating_route_without_auth_is_high(self) -> None:
        self.next_app()
        self.write("app/api/users/route.ts",
                   "export async function POST(request) {\n"
                   "  const body = await request.json()\n"
                   "  return Response.json({ ok: true })\n"
                   "}\n")
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 3, completed.stderr)
        finding = payload["findings"][0]
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["category"], "code/missing-auth")
        self.assertEqual(finding["origin"], "script")
        self.assertEqual(finding["confidence"], "medium")
        self.assertEqual(finding["evidence"][0]["locator"], "line 1")
        self.assertEqual(payload["summary"]["coverage"]["without_auth_reference"], 1)

    def test_route_that_checks_the_session_is_not_flagged(self) -> None:
        self.next_app()
        self.write("app/api/orders/route.ts",
                   "import { getServerSession } from 'next-auth'\n\n"
                   "export async function POST(request) {\n"
                   "  const session = await getServerSession()\n"
                   "  return Response.json({ ok: Boolean(session) })\n"
                   "}\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["summary"]["coverage"]["mutating_routes"], 1)
        self.assertEqual(payload["summary"]["coverage"]["without_auth_reference"], 0)

    def test_read_only_route_is_not_flagged(self) -> None:
        self.next_app()
        self.write("app/api/health/route.ts",
                   "export async function GET() {\n  return Response.json({ ok: true })\n}\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])
        self.assertEqual(payload["findings"], [])

    def test_webhook_signature_check_is_not_treated_as_a_missing_login(self) -> None:
        self.next_app()
        self.write("app/api/stripe/webhook/route.ts",
                   "import Stripe from 'stripe'\n\n"
                   "export async function POST(request: Request) {\n"
                   "  const event = stripe.webhooks.constructEvent(body, sig, secret)\n"
                   "  return Response.json({ received: true })\n"
                   "}\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])
        finding = payload["findings"][0]
        self.assertEqual(finding["severity"], "medium")
        self.assertIn("signature", finding["false_positive_notes"])

    def test_cron_route_with_secret_header_is_medium(self) -> None:
        self.next_app()
        self.write("app/api/cron/cleanup/route.ts",
                   "export async function POST(request: Request) {\n"
                   "  if (request.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) {\n"
                   "    return new Response('no', { status: 401 })\n"
                   "  }\n"
                   "  return new Response('ok')\n"
                   "}\n")
        _, payload = self.run_scan()
        self.assertEqual(payload["findings"][0]["severity"], "medium")

    def test_middleware_lowers_confidence_and_says_why(self) -> None:
        self.next_app()
        self.write("app/api/health/route.ts",
                   "export async function DELETE() {\n  return new Response('gone')\n}\n")
        self.write("middleware.ts", "export function middleware() {}\n")
        _, payload = self.run_scan()

        finding = payload["findings"][0]
        self.assertEqual(finding["confidence"], "low")
        self.assertTrue(payload["summary"]["coverage"]["middleware_present"])
        self.assertIn("middleware", finding["false_positive_notes"].lower())


class ConfigTests(AppCase):
    def test_open_cors_with_credentials_is_high(self) -> None:
        self.next_app()
        self.write("lib/cors.ts",
                   "export const corsHeaders = {\n"
                   "  'Access-Control-Allow-Origin': '*',\n"
                   "  'Access-Control-Allow-Credentials': 'true',\n"
                   "}\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 3)
        finding = payload["findings"][0]
        self.assertEqual(finding["category"], "code/insecure-config")
        self.assertEqual(finding["severity"], "high")

    def test_open_cors_without_credentials_is_medium(self) -> None:
        self.next_app()
        self.write("lib/cors.ts", "export const headers = { origin: '*' }\n")
        _, payload = self.run_scan()
        self.assertEqual(payload["findings"][0]["severity"], "medium")

    def test_raw_html_rendering_is_medium_and_names_the_sanitizer(self) -> None:
        self.next_app()
        self.write("components/Rich.tsx",
                   "export function Rich({ html }: { html: string }) {\n"
                   "  return <div dangerouslySetInnerHTML={{ __html: html }} />\n"
                   "}\n")
        _, payload = self.run_scan()
        finding = payload["findings"][0]
        self.assertEqual(finding["category"], "code/injection")
        self.assertEqual(finding["severity"], "medium")
        self.assertIn("No sanitizer", finding["false_positive_notes"])

    def test_missing_security_headers_is_low_confidence(self) -> None:
        self.next_app()
        self.write("next.config.js", "module.exports = { reactStrictMode: true }\n")
        _, payload = self.run_scan()
        finding = payload["findings"][0]
        self.assertEqual(finding["severity"], "low")
        self.assertEqual(finding["confidence"], "low")

    def test_configured_headers_are_not_reported(self) -> None:
        self.next_app()
        self.write("next.config.js",
                   "module.exports = { async headers() {\n"
                   "  return [{ source: '/(.*)', headers: "
                   "[{ key: 'X-Frame-Options', value: 'DENY' }] }]\n} }\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(payload["findings"], [])


class ClientVariableTests(AppCase):
    def test_service_role_key_with_public_prefix_is_high_and_value_is_not_read(self) -> None:
        self.next_app()
        self.write(".env.local",
                   "NEXT_PUBLIC_SUPABASE_URL=https://xyz.supabase.co\n"
                   f"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY={SERVICE_KEY}\n")
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 3)
        finding = payload["findings"][0]
        self.assertEqual(finding["category"], "code/data-exposure")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", finding["title"])
        self.assertEqual(finding["evidence"][0]["excerpt"],
                         "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=[value not read]")
        self.assertNotIn(SERVICE_KEY, completed.stdout)
        self.assertNotIn("c2VydmljZV9yb2xl", completed.stdout)

    def test_public_by_design_variables_are_not_flagged(self) -> None:
        self.next_app()
        self.write(".env.local",
                   f"NEXT_PUBLIC_SUPABASE_ANON_KEY={ANON_KEY}\n"
                   "NEXT_PUBLIC_FIREBASE_API_KEY=AIzaSyD-1234567890abcdefghijklmnopqrstu\n"
                   "NEXT_PUBLIC_SUPABASE_URL=https://xyz.supabase.co\n"
                   "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_abc\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])
        self.assertEqual(payload["findings"], [])

    def test_name_in_source_code_is_enough_without_the_value(self) -> None:
        self.next_app()
        self.write("lib/admin.ts",
                   "const key = process.env.NEXT_PUBLIC_ADMIN_SECRET\n")
        _, payload = self.run_scan()
        self.assertEqual(len(payload["findings"]), 1)
        self.assertIn("NEXT_PUBLIC_ADMIN_SECRET", payload["findings"][0]["title"])


class HonestCoverageTests(AppCase):
    def test_test_directory_findings_are_downgraded_only_when_included(self) -> None:
        self.next_app()
        self.write("test/app/api/users/route.ts",
                   "export async function POST() { return new Response() }\n")
        _, excluded = self.run_scan()
        self.assertEqual(excluded["findings"], [])
        _, included = self.run_scan("--include-tests")
        finding = included["findings"][0]
        self.assertEqual(finding["severity"], "low")
        self.assertIn("outside the application scope", finding["false_positive_notes"])

    def test_clean_project_does_not_claim_safety(self) -> None:
        self.next_app()
        self.write("app/api/health/route.ts", "export async function GET() { return new Response() }\n")
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 0)
        self.assertEqual(payload["summary"]["verdict"], "stable")
        self.assertEqual(payload["findings"], [])
        gaps = payload["summary"]["coverage"]["not_evaluated"]
        self.assertGreaterEqual(len(gaps), 5)
        text = json.dumps(payload).lower()
        for claim in ("is secure", "is safe", "no risk", "all clear"):
            self.assertNotIn(claim, text)

    def test_unknown_framework_runs_nothing_and_says_so_first(self) -> None:
        self.write("package.json", '{"name": "x", "dependencies": {"express": "4.19.2"}}\n')
        self.write("server.js", "app.post('/users', (req, res) => res.json({}))\n")
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 0, payload["findings"])
        self.assertEqual(payload["findings"], [])
        self.assertFalse(payload["summary"]["coverage"]["application_checked"])
        self.assertIn("no application check was performed",
                      payload["summary"]["coverage"]["not_evaluated"][0])
        self.assertEqual(payload["summary"]["coverage"]["files_scanned"], 0)

    def test_output_passes_the_report_validator(self) -> None:
        self.next_app()
        self.write("app/api/users/route.ts", "export async function POST() { return new Response() }\n")
        self.write("next.config.js", "module.exports = {}\n")
        _, payload = self.run_scan()
        errors, _ = vr.validate_report(payload)
        self.assertEqual(errors, [])

    def test_every_finding_uses_a_registered_category(self) -> None:
        self.assertTrue(surface.ALLOWED_CATEGORIES <= vr.CLOSED_CATEGORIES)


if __name__ == "__main__":
    unittest.main()
