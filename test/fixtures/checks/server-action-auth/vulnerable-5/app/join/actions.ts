'use server';
import { createClient } from '@/lib/supabase/server';

export async function joinAndPromote(email: string, password: string, targetId: string) {
  const supabase = await createClient();
  const { error } = await supabase.auth.signUp({ email, password });
  if (error) throw error;
  await supabase.from('profiles').update({ role: 'admin' }).eq('id', targetId);
}
