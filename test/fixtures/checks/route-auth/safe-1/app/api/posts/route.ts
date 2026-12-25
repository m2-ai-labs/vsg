import { createClient } from '@/lib/supabase/server';

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response('Not signed in', { status: 401 });
  await supabase.from('posts').insert({ author: user.id });
  return Response.json({ ok: true });
}

export async function GET() {
  const supabase = await createClient();
  return Response.json(await supabase.from('posts').select('*'));
}
