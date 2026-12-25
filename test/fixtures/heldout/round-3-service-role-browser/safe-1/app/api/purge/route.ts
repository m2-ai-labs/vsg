import { createClient } from '@supabase/supabase-js';

export async function POST() {
  const db = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  await db.from('drafts').delete().lt('age', 0);
  return new Response(null, { status: 204 });
}
