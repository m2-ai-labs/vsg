import { createClient } from '@/lib/supabase/server';

export async function GET(request: Request) {
  const supabase = await createClient();
  await supabase.from('sessions').delete().lt('expires_at', new Date().toISOString());
  return Response.json({ ok: true });
}
