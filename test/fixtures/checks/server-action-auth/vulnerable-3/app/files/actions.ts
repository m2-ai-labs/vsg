'use server';
import { createClient } from '@/lib/supabase/server';

export async function removeFile(path: string) {
  const supabase = await createClient();
  await supabase.storage.from('docs').remove([path]);
}
