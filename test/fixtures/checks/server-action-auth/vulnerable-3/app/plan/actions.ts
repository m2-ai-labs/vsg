'use server';
import { createClient } from '@/lib/supabase/server';

export async function updatePlan(userId: string, plan: string) {
  const supabase = await createClient();
  const profiles = supabase.from('profiles');
  await profiles.update({ plan }).eq('id', userId);
}
