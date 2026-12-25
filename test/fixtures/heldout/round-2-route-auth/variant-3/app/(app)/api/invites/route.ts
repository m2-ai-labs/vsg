import { createClient } from '@/lib/supabase/server';
import { sendInvite } from '@/lib/invites';

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  console.log('invite requested by', user?.email);
  const { email, teamId } = await request.json();
  await sendInvite(email, teamId);
  return Response.json({ ok: true });
}
