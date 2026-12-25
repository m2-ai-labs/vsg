import { createClient } from '@supabase/supabase-js';
import { serviceRoleKey } from '../../../../lib/env.server';

export async function GET(request: Request) {
  if (request.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) {
    return new Response('Unauthorized', { status: 401 });
  }
  const db = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, serviceRoleKey);
  const { count } = await db.from('orders').select('*', { count: 'exact', head: true });
  return Response.json({ count });
}
