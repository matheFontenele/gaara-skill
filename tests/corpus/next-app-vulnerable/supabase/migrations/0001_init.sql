-- Fixture: the shape a generated Supabase project ships with.
-- `profiles` is created and never protected, which is the common case:
-- the table works in the app, so nothing looks broken.

create extension if not exists "pgcrypto";

create table if not exists public.profiles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users not null,
  email text
);

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users not null,
  total numeric(10, 2)
);

alter table public.orders enable row level security;

-- Intended as "everyone can read reviews". Written as a policy on an owned
-- table, it grants every row to the anonymous public.
create policy "orders readable by anyone"
  on public.orders for select
  to anon
  using (true);
