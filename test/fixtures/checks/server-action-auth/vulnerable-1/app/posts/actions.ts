'use server';

import { supabase } from '@/lib/supabase';

export async function deletePost(id: string) {
  await supabase.from('posts').delete().eq('id', id);
}
