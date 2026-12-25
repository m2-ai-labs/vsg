'use server';
import { createClient } from '@/lib/supabase/server';

export async function signup(email: string, password: string) {
  const supabase = await createClient();
  const { data, error } = await supabase.auth.signUp({ email, password });
  if (error || !data.user) throw new Error('failed');
  await supabase.from('profiles').insert({ id: data.user.id });
}
