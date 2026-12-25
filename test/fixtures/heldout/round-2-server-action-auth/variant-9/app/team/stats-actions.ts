'use server';

import { createClient } from '@/lib/supabase/server';

export async function loadTeamStats(teamId: string) {
  const supabase = await createClient();
  const { data } = await supabase.rpc('get_team_stats', { team_id: teamId });
  return data;
}
