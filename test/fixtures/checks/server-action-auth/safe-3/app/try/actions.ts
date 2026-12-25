'use server';
import { createClient } from '@/lib/supabase/server';

export async function saveNote(text: string) {
  const supabase = await createClient();
  let user;
  try {
    const result = await supabase.auth.getUser();
    user = result.data.user;
  } catch {
    throw new Error('auth failed');
  }
  if (!user) throw new Error('Not signed in');
  await supabase.from('notes').insert({ text, user_id: user.id });
}
