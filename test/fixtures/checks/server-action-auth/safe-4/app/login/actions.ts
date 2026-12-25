'use server';
import { createClient } from '@/lib/supabase/server';

export async function login(email: string, password: string) {
  const supabase = await createClient();
  const { data, error } = await supabase.auth.signInWithPassword({ email, password });
  if (error) return { error: error.message };
  await supabase.from('profiles').update({ last_login: new Date().toISOString() }).eq('id', data.user.id);
}
