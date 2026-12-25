'use server';
import { createClient } from '@supabase/supabase-js';

export async function invite(email: string) {
  const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  await supabase.auth.admin.inviteUserByEmail(email);
}
