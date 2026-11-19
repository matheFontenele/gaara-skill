import { createClient } from '@supabase/supabase-js'
import { getServerSession } from 'next-auth'

// Fixture: the same handler as the vulnerable corpus, with the caller
// identified before anything is written, and the row scoped to that user.
export async function POST(request: Request) {
  const session = await getServerSession()
  if (!session?.user?.id) {
    return new Response('unauthorized', { status: 401 })
  }

  const body = await request.json()
  const supabase = createClient(process.env.SUPABASE_URL ?? '', process.env.SUPABASE_ANON_KEY ?? '', {
    global: { headers: { Authorization: `Bearer ${session.accessToken}` } },
  })
  const { error } = await supabase.from('orders').insert({ ...body, user_id: session.user.id })
  return Response.json({ ok: !error })
}
