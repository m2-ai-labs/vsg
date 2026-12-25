'use server';

import { createClient } from '@/lib/supabase/server';

export async function joinWaitlist(email: string) {
  const supabase = await createClient();
  const { error } = await supabase.from('waitlist').insert({ email });
  return { ok: !error };
}
