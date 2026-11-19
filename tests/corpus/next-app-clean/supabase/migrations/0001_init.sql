-- Fixture: the same two tables as the vulnerable corpus, protected.
-- Each policy is scoped to the row's owner and granted to authenticated
-- users only; the anonymous role gets nothing.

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

alter table public.profiles enable row level security;
alter table public.orders enable row level security;

create policy "profiles owner" on public.profiles
  for all to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create policy "orders owner" on public.orders
  for all to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
