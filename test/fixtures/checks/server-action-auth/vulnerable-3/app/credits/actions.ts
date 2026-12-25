'use server';
import { createClient } from '@/lib/supabase/server';

export async function addCredits(userId: string, amount: number) {
  const supabase = await createClient();
  await supabase.rpc('add_credits', { user_id: userId, amount });
}
