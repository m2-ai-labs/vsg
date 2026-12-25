import { serverClient } from './supabase';

export async function resetStreaks(ownerId: string) {
  const supabase = await serverClient();
  await supabase.from('streaks').delete().eq('owner_id', ownerId);
}
