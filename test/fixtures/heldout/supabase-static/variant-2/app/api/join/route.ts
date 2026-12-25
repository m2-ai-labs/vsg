import { createClient } from '@supabase/supabase-js';

const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export async function POST(request: Request) {
  const { email } = await request.json();
  await admin.from('waitlist').insert({ email });
  return Response.json({ ok: true });
}
