import { createClient } from '@supabase/supabase-js'

// Fixture: a handler that changes data and never establishes who is calling.
export async function POST(request: Request) {
  const body = await request.json()
  const supabase = createClient(process.env.SUPABASE_URL ?? '', process.env.SUPABASE_KEY ?? '')
  const { error } = await supabase.from('orders').insert(body)
  return Response.json({ ok: !error })
}
