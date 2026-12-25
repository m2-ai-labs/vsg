import { createClient } from '@/lib/supabase/server';

export async function DELETE(request: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  await supabase.from('cart').delete().eq('user_id', user?.id);
  return Response.json({ ok: true });
}
