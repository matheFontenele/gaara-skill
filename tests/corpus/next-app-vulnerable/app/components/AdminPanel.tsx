'use client'

import { createClient } from '@supabase/supabase-js'

// Fixture: this file runs in the browser. Any NEXT_PUBLIC_ value here is
// compiled into the JavaScript that every visitor downloads.
const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL ?? '',
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY ?? '',
)

export function AdminPanel({ orders }: { orders: string[] }) {
  return <ul>{orders.map((id) => <li key={id}>{id}</li>)}</ul>
}
