import { createClient } from '@/lib/supabase/server';

export async function POST(request: Request) {
  const supabase = await createClient();
  const { email } = await request.json();
  await supabase.from('waitlist').insert({ email });
  return Response.json({ ok: true });
}
