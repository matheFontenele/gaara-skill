#!/usr/bin/env python3
"""Tests for data_exposure: the public key is fine, the table without RLS is not."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "data_exposure.py"
sys.path.insert(0, str(ROOT / "scripts"))

import data_exposure as dx  # noqa: E402
import validate_report as vr  # noqa: E402

NEXT_PACKAGE = '{"name": "app", "dependencies": {"next": "14.2.3", "@supabase/supabase-js": "2.45.0"}}\n'

TABLE_NO_RLS = """create table public.profiles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users not null
);
"""

TABLE_WITH_RLS = """create table public.notes (
  id uuid primary key,
  user_id uuid references auth.users not null,
  body text
);
alter table public.notes enable row level security;
create policy "own notes" on public.notes
  for all to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
"""


class DataCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, content: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def supabase(self) -> None:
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


class RlsTests(DataCase):
    def test_internal_schema_is_counted_but_not_reported(self) -> None:
        self.supabase()
        self.write("schema.sql", "create table auth.users (id uuid);\n"
                   "create table app.chat_messages (id uuid);\n")
        _, payload = self.run_scan()
        coverage = payload["summary"]["coverage"]
        self.assertEqual(coverage["internal_schema_tables"], 1)
        self.assertEqual(coverage["tables_without_rls"], 1)
        titles = [item["title"] for item in payload["findings"]]
        self.assertTrue(any("app.chat_messages" in title for title in titles))
        self.assertFalse(any("auth.users" in title for title in titles))

    def test_quoted_sql_identifiers_and_dynamic_names(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001.sql",
                   'create table if not exists "public"."profiles" (id uuid);\n'
                   'alter table "public"."profiles" enable row level security;\n'
                   'create table if not exists app."chats_%1$s" (id uuid);\n'
                   'create table if not exists "Profiles" (id uuid);\n'
                   'create policy "p" on "public"."profiles" for select to anon using (true);\n')
        _, payload = self.run_scan()
        coverage = payload["summary"]["coverage"]
        self.assertEqual(coverage["tables_created"], 2)
        self.assertEqual(coverage["tables_without_rls"], 0)
        self.assertEqual(coverage["dynamic_table_names"], 1)
        self.assertTrue(any("anonymous public" in item["title"] for item in payload["findings"]))

    def test_table_without_rls_is_high(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001_init.sql", TABLE_NO_RLS)
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 3, completed.stderr)
        finding = payload["findings"][0]
        self.assertEqual(finding["category"], "code/data-exposure")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["origin"], "script")
        self.assertIn("profiles", finding["title"])
        self.assertNotIn("disable row level security", finding["title"])

    def test_table_with_rls_and_scoped_policy_is_clean(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001_init.sql", TABLE_WITH_RLS)
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["summary"]["coverage"]["tables_without_rls"], 0)

    def test_rls_enabled_in_a_later_migration_is_recognized(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001_tables.sql",
                   "create table public.posts (id uuid primary key, user_id uuid);\n")
        self.write("supabase/migrations/002_rls.sql",
                   "alter table public.posts enable row level security;\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])

    def test_force_rls_counts_as_protection(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001.sql",
                   "create table public.posts (id uuid primary key);\n"
                   "alter table public.posts force row level security;\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])

    def test_explicit_disable_is_high_and_names_the_table(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001.sql",
                   "alter table public.posts disable row level security;\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 3)
        finding = payload["findings"][0]
        self.assertEqual(finding["category"], "code/insecure-config")
        self.assertIn("explicitly disabled", finding["title"])

    def test_policy_open_to_anon_is_high(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001.sql",
                   "create table public.posts (id uuid primary key);\n"
                   "alter table public.posts enable row level security;\n"
                   'create policy "public read" on public.posts for select to anon using (true);\n')
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 3)
        titles = [item["title"] for item in payload["findings"]]
        self.assertTrue(any("anonymous public" in title for title in titles), titles)
        self.assertEqual(payload["summary"]["coverage"]["permissive_policies"], 1)

    def test_using_true_for_authenticated_users_is_not_flagged(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001.sql",
                   "create table public.posts (id uuid primary key);\n"
                   "alter table public.posts enable row level security;\n"
                   'create policy "all members" on public.posts for select to authenticated '
                   "using (true);\n")
        _, payload = self.run_scan()
        self.assertEqual(payload["findings"], [])


class ClientKeyTests(DataCase):
    def test_service_role_in_a_client_component_is_high(self) -> None:
        self.supabase()
        self.write("app/components/Admin.tsx",
                   "'use client'\n\n"
                   "const key = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\n"
                   "export function Admin() { return <div>{Boolean(key)}</div> }\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 3)
        finding = payload["findings"][0]
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["confidence"], "medium")
        self.assertIn("service role", finding["title"])

    def test_service_role_in_a_server_route_is_not_flagged(self) -> None:
        self.supabase()
        self.write("app/api/admin/route.ts",
                   "import { createClient } from '@supabase/supabase-js'\n"
                   "export async function GET() {\n"
                   "  const key = process.env.SUPABASE_SERVICE_ROLE_KEY\n"
                   "  return Response.json({ configured: Boolean(key) })\n"
                   "}\n")
        completed, payload = self.run_scan()
        self.assertEqual(completed.returncode, 0, payload["findings"])


class ScopeTests(DataCase):
    def test_test_directory_findings_are_downgraded_only_when_included(self) -> None:
        self.supabase()
        self.write("test/migrations/001.sql", "create table test_records (id uuid);\n")
        _, excluded = self.run_scan()
        self.assertEqual(excluded["findings"], [])
        _, included = self.run_scan("--include-tests")
        finding = included["findings"][0]
        self.assertEqual(finding["severity"], "low")
        self.assertIn("outside the application scope", finding["false_positive_notes"])

    def test_plain_postgres_without_supabase_is_not_evaluated(self) -> None:
        self.write("schema.sql", "create table users (id serial primary key);\n")
        completed, payload = self.run_scan()

        self.assertEqual(completed.returncode, 0, payload["findings"])
        self.assertEqual(payload["findings"], [])
        self.assertFalse(payload["summary"]["coverage"]["supabase_detected"])
        self.assertIn("no Supabase project detected",
                      payload["summary"]["coverage"]["not_evaluated"][0])

    def test_auth_uid_in_sql_is_enough_to_detect_supabase(self) -> None:
        self.write("db/policies.sql",
                   "create policy p on public.t using (auth.uid() = user_id);\n")
        _, payload = self.run_scan()
        self.assertTrue(payload["summary"]["coverage"]["supabase_detected"])

    def test_clean_supabase_project_does_not_claim_safety(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001.sql", TABLE_WITH_RLS)
        completed, payload = self.run_scan("--format", "md")
        self.assertEqual(completed.returncode, 0)
        text = completed.stdout.lower()
        self.assertIn("does not mean the database is protected", text)
        for claim in ("is secure", "is safe", "no risk", "all clear"):
            self.assertNotIn(claim, text)

    def test_output_passes_the_report_validator(self) -> None:
        self.supabase()
        self.write("supabase/migrations/001.sql", TABLE_NO_RLS)
        self.write("app/components/Admin.tsx",
                   "'use client'\nconst key = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\n")
        _, payload = self.run_scan()
        errors, _ = vr.validate_report(payload)
        self.assertEqual(errors, [])

    def test_every_finding_uses_a_registered_category(self) -> None:
        self.assertTrue(dx.ALLOWED_CATEGORIES <= vr.CLOSED_CATEGORIES)


if __name__ == "__main__":
    unittest.main()
