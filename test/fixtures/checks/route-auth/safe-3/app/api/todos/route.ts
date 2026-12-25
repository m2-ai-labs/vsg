import { auth } from '@/auth';
import { createClient } from '@/lib/supabase/server';

export const POST = auth(async function POST(req) {
  if (!req.auth) return new Response('no', { status: 401 });
  const supabase = await createClient();
  await supabase.from('todos').insert({ owner: req.auth.user.id });
  return new Response('ok');
});
