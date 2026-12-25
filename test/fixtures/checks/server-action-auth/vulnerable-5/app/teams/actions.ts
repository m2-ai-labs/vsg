'use server';
import { createClient } from '@/lib/supabase/server';
import { withLogging } from '@/lib/with-logging';

export const deleteTeam = withLogging(async (id) => {
  const supabase = await createClient();
  await supabase.from('teams').delete().eq('id', id);
});
