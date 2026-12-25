import { createClient } from '@/lib/supabase/server';

export async function PATCH(request: Request) {
  const supabase = await createClient();
  await supabase.auth.getUser();
  const { id, name } = await request.json();
  await supabase.from('profiles').update({ name }).eq('id', id);
  return Response.json({ ok: true });
}
