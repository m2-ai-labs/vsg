import { createClient } from '@/lib/supabase/server';

export async function DELETE(request: Request) {
  const supabase = await createClient();
  await supabase.from('posts').delete().eq('id', new URL(request.url).pathname);
  return Response.json({ ok: true });
}
