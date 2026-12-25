'use server';
import { createClient } from '@/lib/supabase/server';

export async function refreshStats() {
  const supabase = await createClient();
  await supabase.rpc('get_stats');
}
