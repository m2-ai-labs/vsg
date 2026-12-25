'use server';

import { enhanceAction } from '@kit/next/actions';
import { createClient } from '@/lib/supabase/server';

export const removeMember = enhanceAction(async (data: { memberId: string }) => {
  const supabase = await createClient();
  await supabase.from('team_members').delete().eq('id', data.memberId);
});
