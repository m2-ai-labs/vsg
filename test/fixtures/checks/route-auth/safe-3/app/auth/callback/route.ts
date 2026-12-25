import { createClient } from '@/lib/supabase/server';

export async function GET(request: Request) {
  const supabase = await createClient();
  const code = new URL(request.url).searchParams.get('code');
  const { data, error } = await supabase.auth.exchangeCodeForSession(code!);
  if (error) return new Response('bad code', { status: 400 });
  await supabase.from('profiles').upsert({ id: data.user.id });
  return Response.json({ ok: true });
}
