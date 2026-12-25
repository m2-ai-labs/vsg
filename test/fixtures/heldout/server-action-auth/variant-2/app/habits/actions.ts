'use server';

import { serverClient } from '@/lib/supabase';
import { loadViewer } from '@/lib/viewer';

export const addHabit = async (formData: FormData) => {
  const viewer = await loadViewer();
  const supabase = await serverClient();
  await supabase.from('habits').insert({ name: String(formData.get('name')), owner_id: viewer.id }).select();
};

export async function countHabits() {
  const supabase = await serverClient();
  const { count } = await supabase.from('habits').select('*', { count: 'exact', head: true });
  return count ?? 0;
}
