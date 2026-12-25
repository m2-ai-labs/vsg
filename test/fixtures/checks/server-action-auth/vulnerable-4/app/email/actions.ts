'use server';
import { createClient } from '@/lib/supabase/server';

export async function updateEmail(userId: string, email: string) {
  const supabase = await createClient();
  await supabase.auth.getUser();
  await supabase.from('profiles').update({ email }).eq('id', userId);
}
