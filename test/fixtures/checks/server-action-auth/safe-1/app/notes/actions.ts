'use server';

import { createClient } from '../../lib/supabase/server';

export async function addNote(body: string) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Not signed in');
  await supabase.from('notes').insert({ body, user_id: user.id });
}

export const listNotes = async () => {
  const supabase = await createClient();
  return supabase.from('notes').select('*');
};

async function purge() {
  const supabase = await createClient();
  await supabase.from('notes').delete().lt('created_at', '2000-01-01');
}
